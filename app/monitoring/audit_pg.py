"""Postgres-backed audit log: the same events, hash chain and methods as AuditLog, stored in table event_log.

Why: the file log lives in /tmp on Vercel, so every instance starts with an empty log and a restart erases
detections (RT-46). get_audit_log() picks this store when DATABASE_URL (or a postgres:// TRUSTISSUES_EVENT_LOG)
is set. The file store stays the default for local runs and tests.

Chain safety: each write runs in one transaction that takes a transaction-scoped advisory lock (its own lock id,
not the control store's write lock, so logging never waits behind a casework write), reads the last hash and
inserts the next row. Two instances therefore cannot both claim the same seq. A transaction-scoped lock is also
safe on a pooled (PgBouncer) connection, where a session lock could leak.

Size (RT-49): the table grows with every request and nothing is deleted from it, so a row holds each value
once. seq, prev_hash and hash live only in their columns, the hashes as 32 raw bytes instead of 64 hex
characters. action, severity and case_id are copied into columns so the admin routes can filter in SQL;
verify() checks those copies against the hashed body, so editing them to hide a row is caught.

The table refuses UPDATE, DELETE and TRUNCATE. verify() still recomputes every hash, so a copy of the database
that someone edited outside the application is detected too.

If a write fails (the database dropped the connection, say), the event goes to the fallback file instead of
being lost, with pg_write_error saying why.
"""
import json
import threading
import uuid

from app.controls.pg import PgConn
from app.monitoring.audit import (ANCHOR_EVERY, GENESIS, SEVERITY_RANK, _RESERVED, _entry_hash, _now_iso, anchor_key,
                                  check_anchors, make_anchor, redact)

AUDIT_LOCK_ID = 7305_2026_13       # its own constant, separate from the control store's locks
_IN_COLUMNS = ('seq', 'prev_hash', 'hash')

SCHEMA = """
CREATE TABLE IF NOT EXISTS event_log (
    seq BIGINT PRIMARY KEY,
    action TEXT NOT NULL,
    severity SMALLINT NOT NULL,
    case_id TEXT,
    prev_hash BYTEA NOT NULL,
    hash BYTEA NOT NULL,
    body TEXT NOT NULL
);
-- signed checkpoints of the head (see audit.py): rows cut from the end, or a rewritten history, fail verify()
CREATE TABLE IF NOT EXISTS event_log_anchors (
    seq BIGINT PRIMARY KEY,
    hash TEXT NOT NULL,
    at TEXT NOT NULL,
    mac TEXT NOT NULL
);
CREATE OR REPLACE FUNCTION event_log_refuse_change() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'event_log is append-only';
END;
$$ LANGUAGE plpgsql;
DO $$
BEGIN
    -- created once, not dropped and re-created on every cold start (that would lock the table each time)
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'event_log_no_update_delete'
                   AND tgrelid = 'event_log'::regclass) THEN
        CREATE TRIGGER event_log_no_update_delete BEFORE UPDATE OR DELETE ON event_log
            FOR EACH ROW EXECUTE FUNCTION event_log_refuse_change();
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'event_log_no_truncate'
                   AND tgrelid = 'event_log'::regclass) THEN
        CREATE TRIGGER event_log_no_truncate BEFORE TRUNCATE ON event_log
            FOR EACH STATEMENT EXECUTE FUNCTION event_log_refuse_change();
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'event_log_anchors_no_change'
                   AND tgrelid = 'event_log_anchors'::regclass) THEN
        CREATE TRIGGER event_log_anchors_no_change BEFORE UPDATE OR DELETE ON event_log_anchors
            FOR EACH ROW EXECUTE FUNCTION event_log_refuse_change();
        CREATE TRIGGER event_log_anchors_no_truncate BEFORE TRUNCATE ON event_log_anchors
            FOR EACH STATEMENT EXECUTE FUNCTION event_log_refuse_change();
    END IF;
END;
$$;
"""


def _body(entry):
    return json.dumps({k: v for k, v in entry.items() if k not in _IN_COLUMNS},
                      ensure_ascii=True, separators=(',', ':'), default=str)


def _entry(seq, prev_hash, hash_, body):
    e = json.loads(body)
    if not isinstance(e, dict):
        raise ValueError('body is not an object')
    e['seq'] = int(seq)
    e['prev_hash'] = bytes(prev_hash).hex()
    e['hash'] = bytes(hash_).hex()
    return e


class PgAuditLog:
    """Same contract as AuditLog (log, read, verify), backed by Postgres."""

    is_postgres = True

    def __init__(self, url, *, fallback=None):
        self.path = url
        self.fallback = fallback
        self._lock = threading.Lock()
        self._conn = PgConn(url)
        self._conn.execute_script(SCHEMA)

    # -------------------------------------------------------------- writing
    def log(self, actor, action, *, severity='info', case_id=None, decision_id=None, **fields):
        """Write one event and return it (already redacted). Never raises: logging must not break a request."""
        if severity not in SEVERITY_RANK:
            severity = 'info'
        extra = {k: v for k, v in fields.items() if k not in _RESERVED}
        entry = {
            'timestamp': _now_iso(),
            'event_id': 'EV-' + uuid.uuid4().hex[:16],
            'actor': redact(str(actor))[:60],
            'action': redact(str(action))[:80],
            'severity': severity,
        }
        if case_id is not None:
            entry['case_id'] = redact(str(case_id))[:80]
        if decision_id is not None:
            entry['decision_id'] = redact(str(decision_id))[:80]
        entry.update(redact(extra))
        with self._lock:
            conn = self._conn
            try:
                conn.execute('BEGIN ISOLATION LEVEL READ COMMITTED')
                conn.execute('SELECT pg_advisory_xact_lock(?)', (AUDIT_LOCK_ID,))
                row = conn.execute('SELECT seq, hash FROM event_log ORDER BY seq DESC LIMIT 1').fetchone()
                seq, prev = (int(row[0]), bytes(row[1]).hex()) if row else (0, GENESIS)
                entry['seq'] = seq + 1
                entry['prev_hash'] = prev
                entry['hash'] = _entry_hash(prev, entry)
                conn.execute(
                    'INSERT INTO event_log (seq, action, severity, case_id, prev_hash, hash, body) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?)',
                    (entry['seq'], entry['action'], SEVERITY_RANK[severity], entry.get('case_id'),
                     bytes.fromhex(prev), bytes.fromhex(entry['hash']), _body(entry)))
                if entry['seq'] % ANCHOR_EVERY == 0:
                    self._anchor(entry['seq'], entry['hash'])        # same transaction as the row it signs
                conn.execute('COMMIT')
            except Exception as exc:
                try:
                    if conn.in_transaction:
                        conn.execute('ROLLBACK')
                except Exception:
                    pass
                for k in _IN_COLUMNS:
                    entry.pop(k, None)
                if self.fallback is None:
                    entry['write_error'] = type(exc).__name__
                    return entry
                kept = {k: v for k, v in entry.items() if k not in _RESERVED}
                return self.fallback.log(entry['actor'], entry['action'], severity=severity,
                                         pg_write_error=type(exc).__name__, **kept)
        return entry

    # -------------------------------------------------------------- checkpoints
    def _anchor(self, seq, head_hash):
        key = anchor_key()
        if key is not None:
            a = make_anchor(seq, head_hash, key)
            self._conn.execute('INSERT INTO event_log_anchors (seq, hash, at, mac) VALUES (?, ?, ?, ?) '
                               'ON CONFLICT (seq) DO NOTHING', (a['seq'], a['hash'], a['at'], a['mac']))

    def _verify_anchors(self, report, hashes):
        key = anchor_key()
        if key is None:
            return {**report, 'checkpoints': None}
        anchors = [{'seq': r[0], 'hash': r[1], 'at': r[2], 'mac': r[3]} for r in self._conn.execute(
            'SELECT seq, hash, at, mac FROM event_log_anchors ORDER BY seq').fetchall()]
        problem, seq = check_anchors(anchors, hashes.get, report['chained'], key)
        if problem:
            return {**report, 'ok': False, 'problem': problem, 'line': seq, 'checkpoints': len(anchors)}
        if report['chained'] and (not anchors or int(anchors[-1]['seq']) != report['chained']):
            with self._lock:
                self._anchor(report['chained'], report['head'])
            anchors.append(None)
        return {**report, 'checkpoints': len(anchors)}

    # -------------------------------------------------------------- reading
    def read(self, *, action=None, actor=None, case_id=None, min_severity=None, since=None, limit=None):
        """Events oldest first, optionally filtered. action may be a string or a collection of strings."""
        actions = [action] if isinstance(action, str) else (sorted(action) if action else None)
        where, params = [], []
        if actions:
            where.append('action IN (%s)' % ', '.join('?' * len(actions)))
            params += actions
        if case_id:
            where.append('case_id = ?')
            params.append(case_id)
        floor = SEVERITY_RANK.get(min_severity, 0)
        if floor:
            where.append('severity >= ?')
            params.append(floor)
        sql = 'SELECT seq, prev_hash, hash, body FROM event_log'
        if where:
            sql += ' WHERE ' + ' AND '.join(where)
        in_sql = limit and not actor and not since          # otherwise the limit applies after the Python filters
        if in_sql:
            sql += ' ORDER BY seq DESC LIMIT ?'
            params.append(int(limit))
        else:
            sql += ' ORDER BY seq'
        out = []
        for row in self._conn.execute(sql, tuple(params)).fetchall():
            try:
                e = _entry(*row)
            except (ValueError, TypeError):
                continue
            if actor and e.get('actor') != actor:
                continue
            if since and str(e.get('timestamp', '')) < since:
                continue
            out.append(e)
        if in_sql:
            return out[::-1]
        return out[-limit:] if limit else out

    def _quick_start(self):
        """(seq, hash) of the newest checkpoint to start a quick verify from, or None for a full verify. Every
        checkpoint must carry a valid signature, or the full verify runs (and reports the problem)."""
        key = anchor_key()
        if key is None:
            return None
        anchors = [{'seq': r[0], 'hash': r[1], 'at': r[2], 'mac': r[3]} for r in self._conn.execute(
            'SELECT seq, hash, at, mac FROM event_log_anchors ORDER BY seq').fetchall()]
        if not anchors or check_anchors(anchors, lambda seq: next((a['hash'] for a in anchors if a['seq'] == seq), None),
                                        anchors[-1]['seq'], key)[0]:
            return None
        return int(anchors[-1]['seq']), anchors[-1]['hash'], len(anchors)

    def verify(self, quick=False):
        """Recompute the chain from the stored rows, and check the filter columns against each hashed body.

        quick=True starts at the newest signed checkpoint: that row must still hold the hash the checkpoint signed,
        and every row after it is checked as usual. Rows before it are not re-read, so use it for routine checks
        (the behaviour monitor), and the full verify (the default) for an investigation."""
        report = {'ok': True, 'entries': 0, 'chained': 0, 'legacy_unchained': 0, 'problem': None, 'line': None,
                  'head': GENESIS, 'store': 'postgres', 'mode': 'full'}
        prev, expected_seq, hashes = GENESIS, 1, {}
        start = self._quick_start() if quick else None
        if start is not None:
            first, signed, n_anchors = start
            head_seq = int(self._conn.execute('SELECT COALESCE(MAX(seq), 0) FROM event_log').fetchone()[0])
            if head_seq < first:
                return {**report, 'ok': False, 'mode': 'quick', 'problem': 'rows removed after a signed checkpoint',
                        'line': first, 'checkpoints': n_anchors}
            row = self._conn.execute('SELECT prev_hash, hash FROM event_log WHERE seq = ?', (first,)).fetchone()
            if row is None or bytes(row[1]).hex() != signed:
                return {**report, 'ok': False, 'mode': 'quick', 'problem': 'history rewritten before a signed checkpoint',
                        'line': first, 'checkpoints': n_anchors}
            prev, expected_seq = bytes(row[0]).hex(), first
            report.update(mode='quick', checked_from=first, entries=first - 1, chained=first - 1)
            rows = self._conn.execute('SELECT seq, prev_hash, hash, body, action, severity, case_id FROM event_log '
                                      'WHERE seq >= ? ORDER BY seq', (first,)).fetchall()
        else:
            rows = self._conn.execute(
                'SELECT seq, prev_hash, hash, body, action, severity, case_id FROM event_log ORDER BY seq').fetchall()
        for seq, row_prev, row_hash, body, action, severity, case_id in rows:
            report['entries'] += 1
            if int(seq) != expected_seq:
                return {**report, 'ok': False, 'problem': 'sequence gap', 'line': seq}
            try:
                e = _entry(seq, row_prev, row_hash, body)
            except (ValueError, TypeError):
                return {**report, 'ok': False, 'problem': 'unparseable row', 'line': seq}
            if e['prev_hash'] != prev:
                return {**report, 'ok': False, 'problem': 'broken link (row removed, inserted or reordered)',
                        'line': seq}
            if _entry_hash(prev, e) != e['hash']:
                return {**report, 'ok': False, 'problem': 'content changed after it was written', 'line': seq}
            if (action != e.get('action') or severity != SEVERITY_RANK.get(e.get('severity'))
                    or case_id != e.get('case_id')):
                return {**report, 'ok': False, 'problem': 'filter columns do not match the hashed row', 'line': seq}
            prev, expected_seq = e['hash'], expected_seq + 1
            hashes[int(seq)] = e['hash']
            report['chained'] += 1
        report['head'] = prev
        if report['mode'] == 'quick':
            return self._anchor_head(report)
        return self._verify_anchors(report, hashes)

    def _anchor_head(self, report):
        """After a quick verify: sign the head if it moved on since the last checkpoint."""
        latest = self._conn.execute('SELECT COALESCE(MAX(seq), 0) FROM event_log_anchors').fetchone()[0]
        if report['chained'] and int(latest) != report['chained']:
            with self._lock:
                self._anchor(report['chained'], report['head'])
        count = self._conn.execute('SELECT COUNT(*) FROM event_log_anchors').fetchone()[0]
        return {**report, 'checkpoints': int(count)}
