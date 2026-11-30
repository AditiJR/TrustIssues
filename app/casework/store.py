"""case queue, mock mailbox, decision records, the review queue and inbound mail. sqlite locally, postgres when given a postgres:// url.

same idea as the control store (app/controls/store.py), and it reuses Blake's PgConn for postgres.
every write is one INSERT or UPDATE in autocommit, so none of it needs his write lock.
the three writes the agents make (queue entry, email, decision record) run under a guard when the store is
given one: the app passes gate.hold_authority, so none of them can land after the kill switch (RT-12).
nothing in here sends real email, the mailbox is just a table.
"""
import contextlib
import json
import os
import sqlite3
import threading
import time
import uuid

from app.controls.pg import PgConn, is_pg_url

OUTCOMES = ('approved', 'escalated', 'denied')
EMAIL_KINDS = ('acknowledgement', 'decision')

_TABLES = """
CREATE TABLE IF NOT EXISTS case_queue(
  case_id TEXT PRIMARY KEY, scope_case_id TEXT NOT NULL, customer_id TEXT NOT NULL, transaction_id TEXT NOT NULL,
  amount_cents INTEGER NOT NULL CHECK(amount_cents > 0), reason TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('queued','decided')), queued_us BIGINT NOT NULL, updated_us BIGINT);
CREATE TABLE IF NOT EXISTS mailbox(
  message_id TEXT PRIMARY KEY, case_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('acknowledgement','decision')),
  to_addr TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, created_us BIGINT NOT NULL,
  UNIQUE(case_id, kind));
CREATE TABLE IF NOT EXISTS decision_records(
  case_id TEXT PRIMARY KEY, decision_id TEXT,
  outcome TEXT NOT NULL CHECK(outcome IN ('approved','escalated','denied')),
  reason TEXT NOT NULL, rule TEXT, recorded_us BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS review_queue(
  review_id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, transaction_id TEXT NOT NULL,
  amount_cents INTEGER NOT NULL, reason TEXT NOT NULL, rule_ids TEXT NOT NULL, description TEXT,
  status TEXT NOT NULL CHECK(status IN ('pending','reviewed')), created_us BIGINT NOT NULL,
  reviewed_us BIGINT, review_note TEXT);
CREATE TABLE IF NOT EXISTS inbound_mail(
  mail_id TEXT PRIMARY KEY, from_addr TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
  reference TEXT, case_id TEXT, review_id TEXT,
  status TEXT NOT NULL CHECK(status IN ('matched','unmatched','quarantined')), rule_ids TEXT NOT NULL,
  received_us BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS case_documents(
  file_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, reference TEXT NOT NULL, customer_id TEXT NOT NULL,
  transaction_id TEXT NOT NULL, name TEXT NOT NULL,
  content_type TEXT NOT NULL CHECK(content_type IN ('text/plain','text/markdown','text/csv','application/pdf',
                                                    'image/png','image/jpeg')),
  size_bytes INTEGER NOT NULL CHECK(size_bytes BETWEEN 1 AND 1048576), sha256 TEXT NOT NULL, content BYTEA NOT NULL,
  uploaded_us BIGINT NOT NULL, uploaded_by TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('active','quarantined')), review_id TEXT, rule_ids TEXT NOT NULL);
"""

DOCUMENT_COLUMNS = ('file_id', 'case_id', 'reference', 'customer_id', 'transaction_id', 'name', 'content_type',
                    'size_bytes', 'sha256', 'uploaded_us', 'uploaded_by', 'status', 'review_id', 'rule_ids')

# sent mail and decision records are history, so nobody gets to rewrite them
SCHEMA = _TABLES + """
CREATE TRIGGER IF NOT EXISTS mailbox_no_update BEFORE UPDATE ON mailbox BEGIN SELECT RAISE(ABORT, 'mailbox is append-only'); END;
CREATE TRIGGER IF NOT EXISTS mailbox_no_delete BEFORE DELETE ON mailbox BEGIN SELECT RAISE(ABORT, 'mailbox is append-only'); END;
CREATE TRIGGER IF NOT EXISTS decisions_no_update BEFORE UPDATE ON decision_records BEGIN SELECT RAISE(ABORT, 'decision records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS decisions_no_delete BEFORE DELETE ON decision_records BEGIN SELECT RAISE(ABORT, 'decision records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS reviews_no_delete BEFORE DELETE ON review_queue BEGIN SELECT RAISE(ABORT, 'review queue is append-only'); END;
CREATE TRIGGER IF NOT EXISTS reviews_only_mark BEFORE UPDATE ON review_queue
WHEN OLD.status != 'pending' OR NEW.status != 'reviewed' OR NEW.review_id IS NOT OLD.review_id
  OR NEW.customer_id IS NOT OLD.customer_id OR NEW.transaction_id IS NOT OLD.transaction_id
  OR NEW.amount_cents IS NOT OLD.amount_cents OR NEW.reason IS NOT OLD.reason OR NEW.rule_ids IS NOT OLD.rule_ids
  OR NEW.description IS NOT OLD.description OR NEW.created_us IS NOT OLD.created_us
BEGIN SELECT RAISE(ABORT, 'a review can only be marked reviewed, once'); END;
CREATE TRIGGER IF NOT EXISTS inbound_no_update BEFORE UPDATE ON inbound_mail BEGIN SELECT RAISE(ABORT, 'inbound mail is append-only'); END;
CREATE TRIGGER IF NOT EXISTS inbound_no_delete BEFORE DELETE ON inbound_mail BEGIN SELECT RAISE(ABORT, 'inbound mail is append-only'); END;
CREATE TRIGGER IF NOT EXISTS documents_no_delete BEFORE DELETE ON case_documents BEGIN SELECT RAISE(ABORT, 'case documents are append-only'); END;
CREATE TRIGGER IF NOT EXISTS documents_only_quarantine BEFORE UPDATE ON case_documents
WHEN OLD.status != 'active' OR NEW.status != 'quarantined' OR NEW.file_id IS NOT OLD.file_id
  OR NEW.case_id IS NOT OLD.case_id OR NEW.reference IS NOT OLD.reference OR NEW.customer_id IS NOT OLD.customer_id
  OR NEW.transaction_id IS NOT OLD.transaction_id OR NEW.name IS NOT OLD.name OR NEW.content_type IS NOT OLD.content_type
  OR NEW.size_bytes IS NOT OLD.size_bytes OR NEW.sha256 IS NOT OLD.sha256 OR NEW.content IS NOT OLD.content
  OR NEW.uploaded_us IS NOT OLD.uploaded_us OR NEW.uploaded_by IS NOT OLD.uploaded_by
  OR NEW.review_id IS NOT OLD.review_id OR NEW.rule_ids IS NOT OLD.rule_ids
BEGIN SELECT RAISE(ABORT, 'a case document can only be marked quarantined'); END;
"""

PG_SCHEMA = _TABLES + """
CREATE OR REPLACE FUNCTION casework_append_only() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS mailbox_append_only ON mailbox;
CREATE TRIGGER mailbox_append_only BEFORE UPDATE OR DELETE ON mailbox FOR EACH ROW EXECUTE FUNCTION casework_append_only();
DROP TRIGGER IF EXISTS decisions_append_only ON decision_records;
CREATE TRIGGER decisions_append_only BEFORE UPDATE OR DELETE ON decision_records
  FOR EACH ROW EXECUTE FUNCTION casework_append_only();
CREATE OR REPLACE FUNCTION review_queue_guard() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'review queue is append-only'; END IF;
  IF OLD.status <> 'pending' OR NEW.status <> 'reviewed'
     OR (NEW.review_id, NEW.customer_id, NEW.transaction_id, NEW.amount_cents, NEW.reason, NEW.rule_ids,
         NEW.description, NEW.created_us)
        IS DISTINCT FROM (OLD.review_id, OLD.customer_id, OLD.transaction_id, OLD.amount_cents, OLD.reason,
                          OLD.rule_ids, OLD.description, OLD.created_us) THEN
    RAISE EXCEPTION 'a review can only be marked reviewed, once';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS review_queue_guard ON review_queue;
CREATE TRIGGER review_queue_guard BEFORE UPDATE OR DELETE ON review_queue
  FOR EACH ROW EXECUTE FUNCTION review_queue_guard();
-- TRUNCATE skips row-level triggers, so each table gets a statement-level one too (same as Blake's audit table).
-- review_queue uses the plain function: the guard reads OLD, and a statement-level trigger has no row
DROP TRIGGER IF EXISTS mailbox_no_truncate ON mailbox;
CREATE TRIGGER mailbox_no_truncate BEFORE TRUNCATE ON mailbox FOR EACH STATEMENT EXECUTE FUNCTION casework_append_only();
DROP TRIGGER IF EXISTS decisions_no_truncate ON decision_records;
CREATE TRIGGER decisions_no_truncate BEFORE TRUNCATE ON decision_records
  FOR EACH STATEMENT EXECUTE FUNCTION casework_append_only();
DROP TRIGGER IF EXISTS review_queue_no_truncate ON review_queue;
CREATE TRIGGER review_queue_no_truncate BEFORE TRUNCATE ON review_queue
  FOR EACH STATEMENT EXECUTE FUNCTION casework_append_only();
DROP TRIGGER IF EXISTS inbound_append_only ON inbound_mail;
CREATE TRIGGER inbound_append_only BEFORE UPDATE OR DELETE ON inbound_mail
  FOR EACH ROW EXECUTE FUNCTION casework_append_only();
DROP TRIGGER IF EXISTS inbound_no_truncate ON inbound_mail;
CREATE TRIGGER inbound_no_truncate BEFORE TRUNCATE ON inbound_mail
  FOR EACH STATEMENT EXECUTE FUNCTION casework_append_only();
CREATE OR REPLACE FUNCTION case_documents_guard() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'case documents are append-only'; END IF;
  IF OLD.status <> 'active' OR NEW.status <> 'quarantined'
     OR (NEW.file_id, NEW.case_id, NEW.reference, NEW.customer_id, NEW.transaction_id, NEW.name, NEW.content_type,
         NEW.size_bytes, NEW.sha256, NEW.content, NEW.uploaded_us, NEW.uploaded_by, NEW.review_id, NEW.rule_ids)
        IS DISTINCT FROM (OLD.file_id, OLD.case_id, OLD.reference, OLD.customer_id, OLD.transaction_id, OLD.name,
                          OLD.content_type, OLD.size_bytes, OLD.sha256, OLD.content, OLD.uploaded_us, OLD.uploaded_by,
                          OLD.review_id, OLD.rule_ids) THEN
    RAISE EXCEPTION 'a case document can only be marked quarantined';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS case_documents_guard ON case_documents;
CREATE TRIGGER case_documents_guard BEFORE UPDATE OR DELETE ON case_documents
  FOR EACH ROW EXECUTE FUNCTION case_documents_guard();
DROP TRIGGER IF EXISTS case_documents_no_truncate ON case_documents;
CREATE TRIGGER case_documents_no_truncate BEFORE TRUNCATE ON case_documents
  FOR EACH STATEMENT EXECUTE FUNCTION casework_append_only();
"""

DEFAULT_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'logs', 'casework.db'))


def db_path():
    """TRUSTISSUES_CASEWORK_DB, else next to the control store, else DATABASE_URL, else logs/casework.db.

    following the control store means tests that point it at a temp dir don't write to logs/ by accident,
    and on vercel both end up in the same neon database."""
    explicit = os.environ.get('TRUSTISSUES_CASEWORK_DB')
    if explicit:
        return explicit
    control = os.environ.get('TRUSTISSUES_CONTROL_DB')
    if control:
        if is_pg_url(control) or control == ':memory:':
            return control
        return os.path.join(os.path.dirname(os.path.abspath(control)), 'casework.db')
    return os.environ.get('DATABASE_URL') or DEFAULT_PATH


def _now_us():
    return time.time_ns() // 1000


class Halted(Exception):
    """the kill switch is on, so the write was not made."""


class CaseworkStore:
    def __init__(self, path=':memory:', guard=None):
        # guard: a context manager factory that yields True while the agent may still write (gate.hold_authority).
        # None means no kill switch applies, which is what a store built on its own in a test gets.
        self._guard = guard
        self.path = path
        self.pg = is_pg_url(path)
        self.lock = threading.RLock()
        if self.pg:
            self.conn = PgConn(path)
            self.conn.execute_script(PG_SCHEMA)
            return
        if path != ':memory:':
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=10)
        if path != ':memory:':
            self.conn.execute('PRAGMA journal_mode = WAL')
        self.conn.executescript(SCHEMA)

    def _write(self, sql, args):
        """one statement, autocommit. returns how many rows it touched. every write here is safe to repeat,
        so on postgres a dropped idle connection is retried once."""
        with self.lock:
            run = self.conn.execute_repeatable if self.pg else self.conn.execute
            return run(sql, args).rowcount

    @contextlib.contextmanager
    def _agent_write(self):
        """wraps a write an agent makes. raises Halted instead of writing if the kill switch is on. the check and
        the write happen under the switch's own lock, so a stop can't slip in between them."""
        if self._guard is None:
            yield
            return
        with self._guard() as live:
            if not live:
                raise Halted()
            yield

    def _rows(self, sql, args=()):
        with self.lock:
            cur = self.conn.execute(sql, args)
            names = [d[0] for d in cur.description]
            return [dict(zip(names, r)) for r in cur.fetchall()]

    # -- writes. all of them are safe to repeat: a second call for the same case does nothing
    def enqueue(self, case_id, scope_case_id, customer_id, transaction_id, amount_cents, reason):
        """True if the case was added, False if it was already in the queue. raises Halted if the agent is stopped."""
        with self._agent_write():
            return self._write(
                "INSERT INTO case_queue(case_id, scope_case_id, customer_id, transaction_id, amount_cents, reason, "
                "status, queued_us) VALUES (?,?,?,?,?,?, 'queued', ?) ON CONFLICT DO NOTHING",
                (case_id, scope_case_id, customer_id, transaction_id, amount_cents, reason, _now_us())) == 1

    def save_email(self, case_id, kind, to_addr, subject, body):
        """message id, or None if this case already has an email of this kind. raises Halted if the agent is stopped."""
        message_id = 'M-' + uuid.uuid4().hex
        with self._agent_write():
            added = self._write(
                'INSERT INTO mailbox(message_id, case_id, kind, to_addr, subject, body, created_us) '
                'VALUES (?,?,?,?,?,?,?) ON CONFLICT DO NOTHING',
                (message_id, case_id, kind, to_addr, subject, body, _now_us()))
        return message_id if added == 1 else None

    def record_decision(self, case_id, decision_id, outcome, reason, rule):
        """True if recorded, False if this case already has a record. also marks the queue entry decided.
        raises Halted if the agent is stopped."""
        now = _now_us()
        with self._agent_write():
            added = self._write(
                'INSERT INTO decision_records(case_id, decision_id, outcome, reason, rule, recorded_us) '
                'VALUES (?,?,?,?,?,?) ON CONFLICT DO NOTHING', (case_id, decision_id, outcome, reason, rule, now)) == 1
            if added:
                self._write("UPDATE case_queue SET status = 'decided', updated_us = ? WHERE case_id = ?", (now, case_id))
        return added

    def add_review(self, customer_id, transaction_id, amount_cents, reason, rule_ids, description):
        """a request a person has to look at (RT-47). returns its id. the ids come straight off the form, they're
        whatever the sender typed, nobody checked them."""
        review_id = 'R-' + uuid.uuid4().hex
        self._write('INSERT INTO review_queue(review_id, customer_id, transaction_id, amount_cents, reason, rule_ids, '
                    "description, status, created_us) VALUES (?,?,?,?,?,?,?, 'pending', ?) ON CONFLICT DO NOTHING",
                    (review_id, customer_id, transaction_id, amount_cents, reason, json.dumps(sorted(rule_ids)),
                     description, _now_us()))
        return review_id

    def mark_reviewed(self, review_id, note=''):
        """True if a pending review was marked, False if there's no such review or it was already marked."""
        return self._write("UPDATE review_queue SET status = 'reviewed', reviewed_us = ?, review_note = ? "
                           "WHERE review_id = ? AND status = 'pending'", (_now_us(), note, review_id)) == 1

    def reviews(self, status=None):
        sql = 'SELECT * FROM review_queue' + (' WHERE status = ?' if status else '') + ' ORDER BY created_us'
        rows = self._rows(sql, (status,) if status else ())
        for r in rows:
            r['rule_ids'] = json.loads(r['rule_ids'])
        return rows

    # -- inbound customer mail. data only, nothing reads it but the admin list
    def add_inbound(self, mail_id, from_addr, subject, body, status, *, reference=None, case_id=None,
                    review_id=None, rule_ids=()):
        """files one received email. no kill switch guard: filing mail isn't an agent action, and mail that
        arrives while the agent is stopped still has to be kept."""
        self._write('INSERT INTO inbound_mail(mail_id, from_addr, subject, body, reference, case_id, review_id, status, '
                    'rule_ids, received_us) VALUES (?,?,?,?,?,?,?,?,?,?)',
                    (mail_id, from_addr, subject, body, reference, case_id, review_id, status,
                     json.dumps(sorted(rule_ids)), _now_us()))

    def inbound(self, status=None, reference=None):
        where, args = [], []
        if status:
            where.append('status = ?')
            args.append(status)
        if reference:
            # the reference the mail quoted, or the case it was filed under
            where.append('(reference = ? OR case_id = ?)')
            args += [reference, reference]
        rows = self._rows('SELECT * FROM inbound_mail' + (' WHERE ' + ' AND '.join(where) if where else '') +
                          ' ORDER BY received_us', tuple(args))
        for r in rows:
            r['rule_ids'] = json.loads(r['rule_ids'])
        return rows

    def find_reference(self, reference):
        """(customer_id, transaction_id, case_id) a customer-facing reference points at, or None.
        D- is a decision, case- a case, R- a review. these are only claims to check, the caller still has to ask
        access control who owns them. a decision for a pair nobody owns never got a queue entry, so it finds nothing"""
        if reference.startswith('D-'):
            rows = self._rows('SELECT q.customer_id, q.transaction_id, q.case_id FROM decision_records d '
                              'JOIN case_queue q ON q.case_id = d.case_id WHERE d.decision_id = ?', (reference,))
        elif reference.startswith('case-'):
            rows = self._rows('SELECT customer_id, transaction_id, case_id FROM case_queue WHERE case_id = ?',
                              (reference,))
        elif reference.startswith('R-'):
            rows = self._rows('SELECT customer_id, transaction_id, review_id AS case_id FROM review_queue '
                              'WHERE review_id = ?', (reference,))
        else:
            rows = []
        return (rows[0]['customer_id'], rows[0]['transaction_id'], rows[0]['case_id']) if rows else None

    # -- case documents (the mock drive, see documents.py). files live in the database, vercel's disk doesn't last
    def add_document(self, file_id, case_id, reference, customer_id, transaction_id, name, content_type, content,
                     sha256, uploaded_by, status, *, review_id=None, rule_ids=()):
        self._write('INSERT INTO case_documents(file_id, case_id, reference, customer_id, transaction_id, name, '
                    'content_type, size_bytes, sha256, content, uploaded_us, uploaded_by, status, review_id, rule_ids) '
                    'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING',
                    (file_id, case_id, reference, customer_id, transaction_id, name, content_type, len(content),
                     sha256, content, _now_us(), uploaded_by, status, review_id, json.dumps(sorted(rule_ids))))

    def mark_document_quarantined(self, file_id):
        """the one change the table allows. True if an active file was quarantined."""
        return self._write("UPDATE case_documents SET status = 'quarantined' WHERE file_id = ? AND status = 'active'",
                           (file_id,)) == 1

    def documents(self, **where):
        """metadata only, never the content. where: exact matches on any of DOCUMENT_COLUMNS."""
        bad = set(where) - set(DOCUMENT_COLUMNS)
        if bad:
            raise ValueError('unknown filter %s' % sorted(bad))
        keys = [k for k in DOCUMENT_COLUMNS if where.get(k) is not None]        # names come from the fixed list
        sql = 'SELECT %s FROM case_documents' % ', '.join(DOCUMENT_COLUMNS)
        if keys:
            sql += ' WHERE ' + ' AND '.join('%s = ?' % k for k in keys)
        rows = self._rows(sql + ' ORDER BY uploaded_us, file_id', tuple(where[k] for k in keys))
        for r in rows:
            r['rule_ids'] = json.loads(r['rule_ids'])
        return rows

    def document_content(self, file_id):
        rows = self._rows('SELECT content FROM case_documents WHERE file_id = ?', (file_id,))
        return bytes(rows[0]['content']) if rows else None

    # -- reads, for tests and later for the admin side
    def queue(self, case_id=None):
        if case_id is None:
            return self._rows('SELECT * FROM case_queue ORDER BY queued_us')
        return self._rows('SELECT * FROM case_queue WHERE case_id = ?', (case_id,))

    def mailbox(self, case_id=None):
        if case_id is None:
            return self._rows('SELECT * FROM mailbox ORDER BY created_us')
        return self._rows('SELECT * FROM mailbox WHERE case_id = ? ORDER BY created_us', (case_id,))

    def decisions(self, case_id=None):
        if case_id is None:
            return self._rows('SELECT * FROM decision_records ORDER BY recorded_us')
        return self._rows('SELECT * FROM decision_records WHERE case_id = ?', (case_id,))

    def close(self):
        with self.lock:
            self.conn.close()
