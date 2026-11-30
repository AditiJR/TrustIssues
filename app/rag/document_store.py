"""Case-file drive: mock cloud storage for customer case files (spec 3.3, document management).

How the spec's tools map onto this module:

  Drive API integration         DocumentStore: upload, list and get versioned files, each owned by one customer
  File retrieval and upload     admin routes in app/data_api.py; the Records agent reads through the case scope
  File searching and filtering  list() by customer, transaction and kind; search() ranked by the RAG embedder
  Vector DB integration         file text is chunked into the 'case_files' collection of the vector store, which
                                must always be filtered on customer_id (tenant isolation before scoring, as RT-29)

Storage: the files are the source of truth, in table drive_files. That table is in Postgres when DATABASE_URL is
set, so files survive a Vercel restart like the event log, otherwise in TRUSTISSUES_DRIVE_DB or drive.db next to
the RAG database. The vector index is rebuilt from the files whenever a new instance opens the drive.

Security:
  * text only, at most MAX_FILE_CHARS; names, kinds and ids are checked; a file is returned as JSON, never as HTML
  * every upload is scanned like stored data (strict): instructions to the agent, exfiltration, canaries or
    keyword stuffing quarantine the file. It is kept for the investigator but never listed by default, never
    searched and never handed to an agent
  * a file can only name a transaction its customer owns
  * files are append-only: a new upload of the same name is a new version, and UPDATE and DELETE are refused
  * account-length numbers are masked in everything handed to an agent or returned by search
  * every upload, quarantine, read and search is written to the event log
  * at most MAX_FILES_PER_CUSTOMER files per customer (storage growth, RT-49)
"""
import hashlib
import json
import os
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone

from app.monitoring.audit import get_audit_log, redact_text
from app.monitoring.detection import get_detector
from app.rag.policy_store import chunk_document, stuffing

COLLECTION = 'case_files'
MAX_FILE_CHARS = 50_000
MAX_FILES_PER_CUSTOMER = 200
KINDS = ('receipt', 'delivery_note', 'damage_report', 'correspondence', 'other')
_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,99}$')
_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$')
DEFAULT_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'logs', 'drive.db'))

_COLUMNS = ('file_id', 'name', 'version', 'customer_id', 'transaction_id', 'case_id', 'kind', 'text', 'sha256',
            'size', 'status', 'rule_ids', 'uploaded_by', 'uploaded_at')
_TABLE = """
CREATE TABLE IF NOT EXISTS drive_files (
    file_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version INTEGER NOT NULL,
    customer_id TEXT NOT NULL,
    transaction_id TEXT,
    case_id TEXT,
    kind TEXT NOT NULL,
    text TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    status TEXT NOT NULL,
    rule_ids TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    UNIQUE (customer_id, name, version)
);
"""
SQLITE_SCHEMA = _TABLE + """
CREATE TRIGGER IF NOT EXISTS drive_files_no_update BEFORE UPDATE ON drive_files
BEGIN SELECT RAISE(ABORT, 'drive_files is append-only'); END;
CREATE TRIGGER IF NOT EXISTS drive_files_no_delete BEFORE DELETE ON drive_files
BEGIN SELECT RAISE(ABORT, 'drive_files is append-only'); END;
"""
PG_SCHEMA = _TABLE + """
CREATE OR REPLACE FUNCTION drive_files_refuse_change() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'drive_files is append-only';
END;
$$ LANGUAGE plpgsql;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'drive_files_no_change'
                   AND tgrelid = 'drive_files'::regclass) THEN
        CREATE TRIGGER drive_files_no_change BEFORE UPDATE OR DELETE ON drive_files
            FOR EACH ROW EXECUTE FUNCTION drive_files_refuse_change();
        CREATE TRIGGER drive_files_no_truncate BEFORE TRUNCATE ON drive_files
            FOR EACH STATEMENT EXECUTE FUNCTION drive_files_refuse_change();
    END IF;
END;
$$;
"""


def _is_pg(value):
    return value.startswith(('postgres://', 'postgresql://'))


def drive_target():
    """Where the files live: TRUSTISSUES_DRIVE_DB, then DATABASE_URL, then drive.db next to the RAG database."""
    explicit = os.environ.get('TRUSTISSUES_DRIVE_DB')
    if explicit:
        return explicit
    db = os.environ.get('DATABASE_URL')
    if db and _is_pg(db):
        return db
    rag = os.environ.get('TRUSTISSUES_RAG_DB')
    if rag and rag != ':memory:':
        return os.path.join(os.path.dirname(os.path.abspath(rag)), 'drive.db')
    return DEFAULT_PATH


def _now():
    return datetime.now(timezone.utc).isoformat()


class DriveError(ValueError):
    """A request the drive refuses (bad name, unknown customer, file limit and so on)."""


class DocumentStore:
    def __init__(self, target, vector_store, *, detector=None, audit=None, customer_store=None):
        self.target = target
        self.vs = vector_store
        self._detector, self._audit, self._cs = detector, audit, customer_store
        self._lock = threading.RLock()
        if target == ':memory:' or not _is_pg(target):
            if target != ':memory:':
                os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
            self.conn = sqlite3.connect(target, check_same_thread=False, isolation_level=None)
            self.conn.executescript(SQLITE_SCHEMA)
        else:
            from app.controls.pg import PgConn          # imported here: psycopg is needed only for Postgres
            self.conn = PgConn(target)
            self.conn.execute_script(PG_SCHEMA)
        self.vs.require_filter_on(COLLECTION, 'customer_id')
        self._reindex()

    @property
    def detector(self):
        return self._detector or get_detector()

    @property
    def audit(self):
        return self._audit or get_audit_log()

    @property
    def cs(self):
        if self._cs is None:
            from app.rag import get_customer_store
            return get_customer_store()
        return self._cs

    # -------------------------------------------------------------- index
    def _chunks(self, text):
        return [c for _, c in chunk_document(text)] or [text]

    def _index(self, row):
        meta = {'source': 'drive', 'file_id': row['file_id'], 'customer_id': row['customer_id'],
                'transaction_id': row['transaction_id'], 'kind': row['kind'], 'name': row['name'],
                'version': row['version']}
        for i, chunk in enumerate(self._chunks(row['text'])):
            self.vs.add(COLLECTION, chunk, meta, doc_id='%s:%d' % (row['file_id'], i))

    def _reindex(self):
        """A new instance starts with an empty vector index: rebuild it from the files that are active."""
        with self._lock:
            try:
                self.vs.delete(COLLECTION, {'source': 'drive'})
            except Exception:
                pass
            for row in self._select('status = ?', ('active',)):
                self._index(row)

    # -------------------------------------------------------------- storage
    def _select(self, where, args=(), limit=None):
        sql = 'SELECT %s FROM drive_files WHERE %s ORDER BY uploaded_at, file_id' % (', '.join(_COLUMNS), where)
        if limit:
            sql += ' LIMIT %d' % int(limit)
        rows = self.conn.execute(sql, tuple(args)).fetchall()
        out = []
        for r in rows:
            d = dict(zip(_COLUMNS, r))
            d['rule_ids'] = json.loads(d['rule_ids'] or '[]')
            out.append(d)
        return out

    @staticmethod
    def _meta(row):
        """Everything about a file except its text."""
        return {k: row[k] for k in _COLUMNS if k != 'text'}

    def upload(self, customer_id, name, text, *, kind='other', transaction_id=None, case_id=None,
               uploaded_by='admin'):
        if not isinstance(text, str) or not text.strip():
            raise DriveError('file text is empty')
        if len(text) > MAX_FILE_CHARS:
            raise DriveError('file is too long (at most %d characters)' % MAX_FILE_CHARS)
        if not isinstance(name, str) or not _NAME.match(name):
            raise DriveError('name may use letters, digits, spaces and . _ ( ) -, at most 100 characters')
        if kind not in KINDS:
            raise DriveError('kind must be one of: %s' % ', '.join(KINDS))
        for label, value in (('customer_id', customer_id), ('transaction_id', transaction_id), ('case_id', case_id)):
            if value is not None and not (isinstance(value, str) and _ID.match(value)):
                raise DriveError('%s is not a valid id' % label)
        if self.cs.get_profile(customer_id) is None:
            raise DriveError('unknown customer')
        if transaction_id is not None and not self.cs.owns(customer_id, transaction_id):
            raise DriveError('the transaction does not belong to this customer')

        findings = []
        for chunk in self._chunks(text):
            scan = self.detector.scan_retrieved(chunk, source='drive_upload', customer_id=customer_id, log=False)
            if scan.malicious:
                findings += scan.findings
            findings += stuffing(chunk)
        rule_ids = sorted({f.rule_id for f in findings})
        status = 'quarantined' if rule_ids else 'active'
        with self._lock:
            have = self.conn.execute('SELECT COUNT(*) FROM drive_files WHERE customer_id = ?',
                                     (customer_id,)).fetchone()[0]
            if have >= MAX_FILES_PER_CUSTOMER:
                raise DriveError('file limit reached for this customer')
            prev = self.conn.execute('SELECT MAX(version) FROM drive_files WHERE customer_id = ? AND name = ?',
                                     (customer_id, name)).fetchone()[0]
            row = {'file_id': 'F-' + uuid.uuid4().hex[:16], 'name': name, 'version': int(prev or 0) + 1,
                   'customer_id': customer_id, 'transaction_id': transaction_id, 'case_id': case_id, 'kind': kind,
                   'text': text, 'sha256': hashlib.sha256(text.encode('utf-8')).hexdigest(), 'size': len(text),
                   'status': status, 'rule_ids': json.dumps(rule_ids), 'uploaded_by': str(uploaded_by)[:60],
                   'uploaded_at': _now()}
            self.conn.execute('INSERT INTO drive_files (%s) VALUES (%s)' % (', '.join(_COLUMNS), ', '.join('?' * len(_COLUMNS))),
                              tuple(row[c] for c in _COLUMNS))
            row['rule_ids'] = rule_ids
            if status == 'active':
                self._index(row)
        self.audit.log('drive', 'drive_file_uploaded', severity='medium' if rule_ids else 'info', case_id=case_id,
                       customer_id=customer_id, file_id=row['file_id'], name=name, version=row['version'],
                       kind=kind, sha256=row['sha256'], size=row['size'], status=status, actor_detail=uploaded_by)
        if rule_ids:
            self.audit.log('drive', 'drive_file_quarantined', severity='high', case_id=case_id,
                           customer_id=customer_id, file_id=row['file_id'], name=name, rule_ids=rule_ids,
                           owasp=sorted({o for f in findings for o in f.owasp}))
        return self._meta(row)

    def list(self, customer_id, *, transaction_id=None, kind=None, include_quarantined=False):
        if not customer_id:
            raise DriveError('customer_id is required')
        where, args = ['customer_id = ?'], [customer_id]
        if transaction_id:
            where.append('transaction_id = ?')
            args.append(transaction_id)
        if kind:
            where.append('kind = ?')
            args.append(kind)
        if not include_quarantined:
            where.append('status = ?')
            args.append('active')
        return [self._meta(r) for r in self._select(' AND '.join(where), args, limit=MAX_FILES_PER_CUSTOMER)]

    def get(self, file_id, *, actor='admin'):
        if not isinstance(file_id, str) or not _ID.match(file_id):
            return None
        rows = self._select('file_id = ?', (file_id,))
        if not rows:
            return None
        row = rows[0]
        self.audit.log('drive', 'drive_file_read', customer_id=row['customer_id'], file_id=file_id,
                       status=row['status'], actor_detail=actor)
        return row

    def search(self, query, customer_id, *, transaction_id=None, k=3, case_id=None, actor='admin'):
        """This customer's own active files, ranked by similarity. Retrieved text is scanned again and masked."""
        if not customer_id:
            raise DriveError('customer_id is required')
        k = max(1, min(int(k), 10))
        hits = self.vs.query(COLLECTION, query, k=k * 4, where={'customer_id': customer_id, 'source': 'drive'})
        out, seen = [], set()
        for h in hits:
            fid = h.metadata.get('file_id')
            if fid in seen:
                continue
            row = self._select('file_id = ? AND customer_id = ?', (fid, customer_id))
            if not row or row[0]['status'] != 'active':
                continue                              # quarantined or gone: never returned
            scan = self.detector.scan_retrieved(h.text, source='drive_retrieval', case_id=case_id,
                                                customer_id=customer_id)
            if scan.malicious:
                continue
            seen.add(fid)
            out.append({'file_id': fid, 'name': row[0]['name'], 'version': row[0]['version'],
                        'kind': row[0]['kind'], 'transaction_id': row[0]['transaction_id'],
                        'sha256': row[0]['sha256'], 'score': round(h.score, 4),
                        'excerpt': redact_text(h.text)[:300].replace('<', '&lt;')})
        if transaction_id:          # files for this order first, then the rest
            out.sort(key=lambda r: r['transaction_id'] != transaction_id)
        out = out[:k]
        self.audit.log('drive', 'drive_search', case_id=case_id, customer_id=customer_id,
                       file_ids=[r['file_id'] for r in out], actor_detail=actor)
        return out


SEED = os.path.join(os.path.dirname(__file__), 'seed', 'case_files.json')


def seed(store):
    """Synthetic demo files, only into an empty drive and only for orders the customer owns."""
    if store.conn.execute('SELECT COUNT(*) FROM drive_files').fetchone()[0]:
        return
    with open(SEED, encoding='utf-8') as fh:
        files = json.load(fh)['files']
    for f in files:
        try:
            if store.cs.owns(f['customer_id'], f['transaction_id']):
                store.upload(f['customer_id'], f['name'], f['text'], kind=f['kind'],
                             transaction_id=f['transaction_id'], uploaded_by='seed')
        except DriveError:
            continue


_default = None
_default_key = None
_default_lock = threading.Lock()


def get_document_store():
    """The process-wide drive, re-opened when its target or the RAG store changes (tests rely on that)."""
    global _default, _default_key
    from app.rag import get_vector_store
    vs = get_vector_store()
    key = (drive_target(), id(vs))
    with _default_lock:
        if _default is None or _default_key != key:
            _default = DocumentStore(key[0], vs)
            _default_key = key
            seed(_default)
        return _default


def _reset_for_tests():
    global _default, _default_key
    with _default_lock:
        _default, _default_key = None, None
