"""Policy journal: every admin change to the policies, kept in Postgres so it outlives the instance.

Why: the policy store lives in the vector store, which is SQLite. On Vercel that file is in /tmp, which belongs
to one instance and is wiped when the instance restarts. Without this, an uploaded or approved policy came back
as the seed policy after a restart, another instance never saw it, and the quarantine record of a poisoned upload
was lost with it.

How: upload, approve and reject are written here first (append-only, in order). Each instance's policy store then
replays the entries it has not applied yet, in journal order, from the same seed. So every instance ends up with
the same versions, and a restart rebuilds them. The store remembers the last entry it applied, so a store whose
file did survive (a local run) never applies an entry twice.

Where: TRUSTISSUES_POLICY_JOURNAL (a file path or a postgres:// URL), else DATABASE_URL. Without either there is
no journal and the policy store works as before, on its own file.
"""
import hashlib
import os
import sqlite3
import threading
from datetime import datetime, timezone

_COLUMNS = ('id', 'action', 'doc_name', 'version', 'title', 'text', 'approve', 'actor', 'sha256', 'at')
SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS policy_journal (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL CHECK (action IN ('upload', 'approve', 'reject')),
    doc_name TEXT NOT NULL,
    version INTEGER,
    title TEXT,
    text TEXT,
    approve INTEGER,
    actor TEXT NOT NULL,
    sha256 TEXT,
    at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS policy_journal_no_update BEFORE UPDATE ON policy_journal
BEGIN SELECT RAISE(ABORT, 'policy_journal is append-only'); END;
CREATE TRIGGER IF NOT EXISTS policy_journal_no_delete BEFORE DELETE ON policy_journal
BEGIN SELECT RAISE(ABORT, 'policy_journal is append-only'); END;
"""
PG_SCHEMA = """
CREATE TABLE IF NOT EXISTS policy_journal (
    id BIGSERIAL PRIMARY KEY,
    action TEXT NOT NULL CHECK (action IN ('upload', 'approve', 'reject')),
    doc_name TEXT NOT NULL,
    version INTEGER,
    title TEXT,
    text TEXT,
    approve INTEGER,
    actor TEXT NOT NULL,
    sha256 TEXT,
    at TEXT NOT NULL
);
CREATE OR REPLACE FUNCTION policy_journal_refuse_change() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'policy_journal is append-only';
END;
$$ LANGUAGE plpgsql;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'policy_journal_no_change'
                   AND tgrelid = 'policy_journal'::regclass) THEN
        CREATE TRIGGER policy_journal_no_change BEFORE UPDATE OR DELETE ON policy_journal
            FOR EACH ROW EXECUTE FUNCTION policy_journal_refuse_change();
        CREATE TRIGGER policy_journal_no_truncate BEFORE TRUNCATE ON policy_journal
            FOR EACH STATEMENT EXECUTE FUNCTION policy_journal_refuse_change();
    END IF;
END;
$$;
"""


class PolicyJournalError(RuntimeError):
    """The journal could not be written, so the change is refused rather than kept only until the next restart."""


def _is_pg(value):
    return value.startswith(('postgres://', 'postgresql://'))


def journal_target():
    explicit = os.environ.get('TRUSTISSUES_POLICY_JOURNAL')
    if explicit:
        return explicit
    db = os.environ.get('DATABASE_URL')
    return db if db and _is_pg(db) else None


class PolicyJournal:
    def __init__(self, target):
        self.target = target
        self._lock = threading.Lock()
        if _is_pg(target):
            from app.controls.pg import PgConn          # imported here: psycopg is needed only for Postgres
            self.conn = PgConn(target)
            self.conn.execute_script(PG_SCHEMA)
        else:
            os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
            self.conn = sqlite3.connect(target, check_same_thread=False, isolation_level=None, timeout=10)
            self.conn.executescript(SQLITE_SCHEMA)

    def record(self, action, doc_name, *, actor, version=None, title=None, text=None, approve=None):
        """Append one change and return its id. Raises PolicyJournalError if it cannot be written."""
        sha = hashlib.sha256(text.encode('utf-8')).hexdigest() if text is not None else None
        try:
            with self._lock:
                row = self.conn.execute(
                    'INSERT INTO policy_journal (action, doc_name, version, title, text, approve, actor, sha256, at) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id',
                    (action, doc_name, version, title, text, None if approve is None else int(bool(approve)),
                     str(actor)[:60], sha, datetime.now(timezone.utc).isoformat())).fetchone()
            return int(row[0])
        except Exception as exc:
            raise PolicyJournalError('policy change not saved: %s' % type(exc).__name__) from exc

    def latest_id(self):
        row = self.conn.execute('SELECT MAX(id) FROM policy_journal').fetchone()
        return int(row[0] or 0)

    def entries(self, after=0):
        rows = self.conn.execute('SELECT %s FROM policy_journal WHERE id > ? ORDER BY id' % ', '.join(_COLUMNS),
                                 (int(after),)).fetchall()
        return [dict(zip(_COLUMNS, r)) for r in rows]


def journal_from_env():
    """The journal for this process, or None if none is configured. A journal that cannot be opened is reported
    by the caller (the policy store then refuses changes instead of keeping them only until a restart)."""
    target = journal_target()
    return PolicyJournal(target) if target else None
