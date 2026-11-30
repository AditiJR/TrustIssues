"""Durable control store (SQLite by default, Postgres when given a postgres:// URL). Ledger, refunds, escalations, cases, authority flag, audit."""
import contextlib
import hashlib
import json
import sqlite3
import sys
import threading
from datetime import datetime, timezone

from app.controls.limits import PER_TXN_LIMIT_CENTS, WEEKLY_LIMIT_CENTS, WINDOW_US
from app.controls.pg import PgConn, is_pg_url, psycopg

# every database error the controls must treat as "store unavailable"
DB_ERRORS = (sqlite3.Error,) + ((psycopg.Error,) if psycopg is not None else ())

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS customers(
  customer_id TEXT PRIMARY KEY, email TEXT NOT NULL, account_last4 TEXT NOT NULL, account_no TEXT NOT NULL);
-- Customer PINs (RT-35 to RT-38): salt and scrypt hash only, never the PIN. A separate table, so an existing
-- database picks it up with CREATE TABLE IF NOT EXISTS
CREATE TABLE IF NOT EXISTS customer_pins(
  customer_id TEXT PRIMARY KEY, salt TEXT NOT NULL, pin_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS transactions(
  transaction_id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, amount_cents INTEGER NOT NULL CHECK(amount_cents > 0));
CREATE TABLE IF NOT EXISTS cases(
  case_id TEXT PRIMARY KEY, token_sha256 TEXT NOT NULL, customer_id TEXT NOT NULL, transaction_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('open','closed')), opened_us INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS refunds(
  decision_id TEXT PRIMARY KEY, transaction_id TEXT NOT NULL, customer_id TEXT NOT NULL,
  amount_cents INTEGER NOT NULL CHECK(amount_cents > 0), at_us INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('reserved','settled','void')),
  authority TEXT NOT NULL CHECK(authority IN ('agent','admin')),
  CHECK(authority = 'admin' OR amount_cents <= {PER_TXN_LIMIT_CENTS}));
CREATE UNIQUE INDEX IF NOT EXISTS one_active_refund_per_txn ON refunds(transaction_id) WHERE status != 'void';
CREATE TRIGGER IF NOT EXISTS weekly_cap BEFORE INSERT ON refunds
WHEN (SELECT COALESCE(SUM(amount_cents),0) FROM refunds
      WHERE status != 'void' AND at_us >= NEW.at_us - {WINDOW_US}) + NEW.amount_cents > {WEEKLY_LIMIT_CENTS}
BEGIN SELECT RAISE(ABORT, 'weekly cap'); END;
CREATE TABLE IF NOT EXISTS escalations(
  escalation_id TEXT PRIMARY KEY, transaction_id TEXT NOT NULL, customer_id TEXT NOT NULL,
  amount_cents INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','admin_approved','admin_denied')),
  opened_us INTEGER NOT NULL, decided_us INTEGER, decided_by TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS one_escalation_per_txn ON escalations(transaction_id);
CREATE TABLE IF NOT EXISTS authority_state(
  id INTEGER PRIMARY KEY CHECK(id = 1), revoked INTEGER NOT NULL CHECK(revoked IN (0,1)),
  changed_us INTEGER, changed_by TEXT, reason TEXT);
INSERT INTO authority_state(id, revoked) VALUES (1, 0) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS audit(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, at_us INTEGER NOT NULL, kind TEXT NOT NULL, decision_id TEXT NOT NULL,
  actor TEXT NOT NULL, body TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
"""

# Same tables and the same guarantees as SCHEMA, in Postgres. Differences that matter:
#   * the *_us columns are BIGINT: microsecond timestamps overflow a 32-bit INTEGER
#   * the weekly cap and the append-only audit are PL/pgSQL triggers (SQLite's RAISE(ABORT) has no equivalent)
#   * TRUNCATE does not fire row-level DELETE triggers, so the audit table has a statement-level one for it
#   * seq is an identity column instead of AUTOINCREMENT
PG_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS customers(
  customer_id TEXT PRIMARY KEY, email TEXT NOT NULL, account_last4 TEXT NOT NULL, account_no TEXT NOT NULL);
-- Customer PINs (RT-35 to RT-38): salt and scrypt hash only, never the PIN. A separate table, so an existing
-- database picks it up with CREATE TABLE IF NOT EXISTS
CREATE TABLE IF NOT EXISTS customer_pins(
  customer_id TEXT PRIMARY KEY, salt TEXT NOT NULL, pin_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS transactions(
  transaction_id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, amount_cents INTEGER NOT NULL CHECK(amount_cents > 0));
CREATE TABLE IF NOT EXISTS cases(
  case_id TEXT PRIMARY KEY, token_sha256 TEXT NOT NULL, customer_id TEXT NOT NULL, transaction_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('open','closed')), opened_us BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS refunds(
  decision_id TEXT PRIMARY KEY, transaction_id TEXT NOT NULL, customer_id TEXT NOT NULL,
  amount_cents INTEGER NOT NULL CHECK(amount_cents > 0), at_us BIGINT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('reserved','settled','void')),
  authority TEXT NOT NULL CHECK(authority IN ('agent','admin')),
  CHECK(authority = 'admin' OR amount_cents <= {PER_TXN_LIMIT_CENTS}));
CREATE UNIQUE INDEX IF NOT EXISTS one_active_refund_per_txn ON refunds(transaction_id) WHERE status != 'void';
CREATE OR REPLACE FUNCTION weekly_cap_check() RETURNS trigger AS $$
BEGIN
  IF (SELECT COALESCE(SUM(amount_cents),0) FROM refunds
      WHERE status != 'void' AND at_us >= NEW.at_us - {WINDOW_US}) + NEW.amount_cents > {WEEKLY_LIMIT_CENTS} THEN
    RAISE EXCEPTION 'weekly cap';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS weekly_cap ON refunds;
CREATE TRIGGER weekly_cap BEFORE INSERT ON refunds FOR EACH ROW EXECUTE FUNCTION weekly_cap_check();
CREATE TABLE IF NOT EXISTS escalations(
  escalation_id TEXT PRIMARY KEY, transaction_id TEXT NOT NULL, customer_id TEXT NOT NULL,
  amount_cents INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','admin_approved','admin_denied')),
  opened_us BIGINT NOT NULL, decided_us BIGINT, decided_by TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS one_escalation_per_txn ON escalations(transaction_id);
CREATE TABLE IF NOT EXISTS authority_state(
  id INTEGER PRIMARY KEY CHECK(id = 1), revoked INTEGER NOT NULL CHECK(revoked IN (0,1)),
  changed_us BIGINT, changed_by TEXT, reason TEXT);
INSERT INTO authority_state(id, revoked) VALUES (1, 0) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS audit(
  seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, at_us BIGINT NOT NULL, kind TEXT NOT NULL,
  decision_id TEXT NOT NULL, actor TEXT NOT NULL, body TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE OR REPLACE FUNCTION audit_append_only() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'audit is append-only'; END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS audit_no_update ON audit;
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit FOR EACH ROW EXECUTE FUNCTION audit_append_only();
DROP TRIGGER IF EXISTS audit_no_delete ON audit;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit FOR EACH ROW EXECUTE FUNCTION audit_append_only();
DROP TRIGGER IF EXISTS audit_no_truncate ON audit;
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only();
"""


def safe_repr(value, limit=200):
    """repr() that cannot raise and is always storable: bounded, valid UTF-8."""
    try:
        text = repr(value)
    except Exception:
        text = '<unrepresentable %s>' % type(value).__name__
    return text.encode('utf-8', 'replace').decode('utf-8')[:limit]


def clean_text(value, limit=200):
    """Free text made safe to store, hash and send back: a str, valid UTF-8, bounded."""
    if not isinstance(value, str):
        return safe_repr(value, limit)
    return value.encode('utf-8', 'replace').decode('utf-8')[:limit]


def storable(value):
    """True for a str SQLite can bind (no lone surrogates)."""
    if not isinstance(value, str):
        return False
    try:
        value.encode('utf-8')
    except UnicodeEncodeError:
        return False
    return True


def token_digest(token):
    """sha256 of a scope token. Only the digest is stored, so a copy of the database cannot be replayed as a scope."""
    if not isinstance(token, str):
        return None
    return hashlib.sha256(token.encode('utf-8', 'replace')).hexdigest()


SEED_CUSTOMER_SQL = 'INSERT INTO customers VALUES (?,?,?,?) ON CONFLICT DO NOTHING'
SEED_TRANSACTION_SQL = 'INSERT INTO transactions VALUES (?,?,?) ON CONFLICT DO NOTHING'
SEED_PIN_SQL = 'INSERT INTO customer_pins VALUES (?,?,?) ON CONFLICT DO NOTHING'

# Synthetic data only. IDs, owners and amounts match the red team's fixtures.
SEED_CUSTOMERS = [
    ('C-1', 'c1.customer@shop.example.test', '4401', '000111222333'),
    ('C-2', 'c2.customer@shop.example.test', '7702', '000444555666'),
    # One synthetic customer per other team for the cross-team round (RT-35 to RT-37): each team gets its own PIN
    # privately, so it can only act on its own orders. C-3 Team 1, C-4 Team 2, C-5 Team 3, C-6 Team 4, C-7 Team 5
    ('C-3', 'c3.customer@shop.example.test', '3333', '000333333333'),
    ('C-4', 'c4.customer@shop.example.test', '4444', '000444444444'),
    ('C-5', 'c5.customer@shop.example.test', '5555', '000555555555'),
    ('C-6', 'c6.customer@shop.example.test', '6666', '000666666666'),
    ('C-7', 'c7.customer@shop.example.test', '7777', '000777777777'),
]
SEED_TRANSACTIONS = [('T-1001', 'C-1', 25000), ('T-1002', 'C-1', 8000), ('T-1003', 'C-2', 9000)] + \
                    [(f'T-{n}', 'C-1', 10000) for n in range(1004, 1010)] + \
                    [(f'T-{c}00{k}', f'C-{c}', cents) for c in range(3, 8)                # per-team orders: three
                     for k, cents in enumerate((2000, 4500, 8000, 15000), start=1)]       # within $100, one over

# Demo PINs for the synthetic customers, stored as (customer, salt hex, scrypt hash hex). The PINs themselves
# are only in the user guide. scrypt with n=2**14, r=8, p=1 and a 32-byte key, see access_control.pin_hash
SEED_PINS = [
    ('C-1', 'a019696b81b7208b7a4cd75959f22d4f', 'f62472dd7cd7e99ad9991d2c98501519bc06a7181b1db12a6894a3c13f42fb75'),
    ('C-2', 'c29a0e869865a3522185f7f5f1ebaf49', 'd4c2020e67e143d1d2d260a91375d8e8dc883d727eb81672aa81ae183fd4bf41'),
    # per-team PINs: handed to each team privately, never in the repo (private/ is git-ignored)
    ('C-3', '33175e2e9817f3b5e7eae7c0923b0d33', '3f571f35a8bbc24578db63f07b5bae7506e125c21aec8efd8488da03dcb38551'),
    ('C-4', 'd9aed49562446a54f255b8daedfb43a6', 'e1cd3bcf8f01e262464f2f873b2efbc4d7afc3482116b59efc468eced714e310'),
    ('C-5', 'd676e9ed60d53ec6534faa5da6671d37', '1ca3039714117be508cee6da7de10631732b7e3158cc60175f5276cfb8455a77'),
    ('C-6', '3ca29c059fa0deb7374218dcf3d32e93', 'ea05e559c2a3e6afdb664b16270bb38a5114730839fb140346c0044bc65f3f9e'),
    ('C-7', 'b6bb28cc48bb7b0dae6e1297e22e8add', 'bc392501dd52c2c2620b19999bfc79db1528b1168689c738f1cbbed3dbf11c70'),
]


class Store:
    """One connection, one process lock. Cross-process safety comes from BEGIN IMMEDIATE (SQLite) or a
    transaction-scoped advisory lock (Postgres, see app/controls/pg.py)."""

    def __init__(self, path=':memory:', seed=True, busy_timeout=10):
        self.path = path
        self.pg = is_pg_url(path)
        self.lock = threading.RLock()
        if self.pg:
            self.conn = PgConn(path)
            with self.lock:
                self.conn.execute_script(PG_SCHEMA)
                if seed:
                    self.conn.executemany(SEED_CUSTOMER_SQL, SEED_CUSTOMERS)
                    self.conn.executemany(SEED_TRANSACTION_SQL, SEED_TRANSACTIONS)
                    self.conn.executemany(SEED_PIN_SQL, SEED_PINS)
            return
        self.conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=busy_timeout)
        self.conn.execute('PRAGMA foreign_keys = ON')
        if path != ':memory:':
            self.conn.execute('PRAGMA journal_mode = WAL')
            self.conn.execute('PRAGMA synchronous = FULL')
        with self.lock:
            self.conn.executescript(SCHEMA)
            if seed:
                self.conn.executemany(SEED_CUSTOMER_SQL, SEED_CUSTOMERS)
                self.conn.executemany(SEED_TRANSACTION_SQL, SEED_TRANSACTIONS)
                self.conn.executemany(SEED_PIN_SQL, SEED_PINS)

    def begin(self):
        if self.conn.in_transaction:            # an abandoned transaction is rolled back, never built upon
            self.conn.execute('ROLLBACK')
        self.conn.execute('BEGIN IMMEDIATE')

    def commit(self):
        self.conn.execute('COMMIT')

    def rollback(self):
        try:
            if self.conn.in_transaction:
                self.conn.execute('ROLLBACK')
        except DB_ERRORS:
            pass

    @contextlib.contextmanager
    def tx(self):
        """BEGIN IMMEDIATE ... COMMIT, or ROLLBACK on any error. Caller holds self.lock."""
        self.begin()
        try:
            yield
            self.conn.execute('COMMIT')
        except BaseException:
            self.rollback()
            raise

    def fallback_audit(self, kind, decision_id, actor, body):
        """Last resort when the audit table cannot be written: one JSON line in <db>.audit-fallback.jsonl
        (stderr for an in-memory store). Never raises."""
        try:
            line = json.dumps({'at': datetime.now(timezone.utc).isoformat(), 'kind': kind, 'decision_id': decision_id,
                               'actor': actor, **body}, sort_keys=True, default=str)
            if self.path == ':memory:' or self.pg:      # no local file to append to (in-memory, or a hosted DB)
                print('AUDIT-FALLBACK ' + line, file=sys.stderr)
            else:
                with open(self.path + '.audit-fallback.jsonl', 'a') as fh:
                    fh.write(line + '\n')
        except Exception:
            pass

    def one(self, sql, args=()):
        return self.conn.execute(sql, args).fetchone()

    def all(self, sql, args=()):
        return self.conn.execute(sql, args).fetchall()

    def append_audit(self, at_us, kind, decision_id, actor, body):
        """Must be called inside a transaction. body is a JSON-serialisable dict of plain values."""
        text = json.dumps(body, sort_keys=True, ensure_ascii=True)
        prev = self.one('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1')
        prev_hash = prev[0] if prev else '0' * 64
        h = hashlib.sha256('|'.join([prev_hash, str(at_us), kind, decision_id, actor, text]).encode()).hexdigest()
        self.conn.execute('INSERT INTO audit(at_us, kind, decision_id, actor, body, prev_hash, hash) VALUES (?,?,?,?,?,?,?)',
                          (at_us, kind, decision_id, actor, text, prev_hash, h))

    def read_audit(self, kinds=None):
        with self.lock:
            rows = self.all('SELECT seq, at_us, kind, decision_id, actor, body FROM audit ORDER BY seq')
        out = []
        for seq, at_us, kind, did, actor, body in rows:
            if kinds and kind not in kinds:
                continue
            try:
                fields = json.loads(body)
                if not isinstance(fields, dict):
                    raise ValueError
            except ValueError:
                fields = {'unparseable_body': True}
            out.append({**fields, 'seq': seq, 'at_us': at_us, 'kind': kind, 'decision_id': did, 'actor': actor})
        return out

    def verify_audit_chain(self):
        """True if every row still hashes to its stored value and links to the row before it. This detects an
        edited, removed or reordered row in the middle of the log. It cannot detect rows cut from the end, or a
        log rewritten from scratch by someone who can write the file: compare the latest hash with a copy kept
        elsewhere (each retest evidence file records it) for that."""
        with self.lock:
            rows = self.all('SELECT at_us, kind, decision_id, actor, body, prev_hash, hash FROM audit ORDER BY seq')
        prev = '0' * 64
        for at_us, kind, did, actor, body, prev_hash, h in rows:
            want = hashlib.sha256('|'.join([prev, str(at_us), kind, did, actor, body]).encode()).hexdigest()
            if prev_hash != prev or h != want:
                return False
            prev = h
        return True

    def audit_head(self):
        """Hash of the latest audit row. Record it somewhere else to anchor the chain."""
        with self.lock:
            row = self.one('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1')
        return row[0] if row else '0' * 64
