"""The control store on Postgres (the Vercel deployment) behaves like the SQLite one the controls were built on.

Skipped unless TRUSTISSUES_TEST_PG_URL points at a throwaway Postgres database. Every test drops and
recreates the public schema first, so never point this at a database you care about.

  TRUSTISSUES_TEST_PG_URL=postgresql://user:pass@host/db python -m pytest tests/test_pg_store.py

What is covered
  * Blake's retest checks, run unchanged against Postgres (except the ones that open the SQLite file itself)
  * what only a shared hosted database changes: two instances on one ledger, one kill switch, a dropped
    connection, a cap enforced by the schema, an audit table that refuses edits
"""
import os
import threading

import pytest

URL = os.environ.get('TRUSTISSUES_TEST_PG_URL')
pytestmark = pytest.mark.skipif(not URL, reason='set TRUSTISSUES_TEST_PG_URL to run the Postgres tests')

psycopg = pytest.importorskip('psycopg')

# These open the SQLite file directly (raw connections, file locks, dropped triggers), so they say nothing
# about Postgres. Their guarantees are tested below against Postgres itself.
SQLITE_FILE_CHECKS = {'BT-AUD01', 'BT-FAIL02', 'BT-BANK01'}


def reset_schema():
    with psycopg.connect(URL, autocommit=True) as c:
        c.execute('DROP SCHEMA public CASCADE')
        c.execute('CREATE SCHEMA public')


@pytest.fixture
def fresh():
    reset_schema()
    yield URL


def make(url=URL, **kw):
    from app.controls.access_control import AccessControl
    from app.controls.limit_control import LimitControl
    from app.controls.store import Store
    st = Store(url)
    lc = LimitControl(st, require_reason=False, **kw)
    return st, lc, AccessControl(st, lc)


def admin():
    from blueteam.run_retest import admin_principal
    return admin_principal()


def test_blake_retest_checks_hold_on_postgres(monkeypatch):
    import app.controls.authority as authority
    import app.controls.store as store_mod
    from blueteam import run_retest

    real, seen = store_mod.Store, set()

    def on_postgres(path=':memory:', **kw):
        kw.pop('busy_timeout', None)
        if path == ':memory:' or path not in seen:      # a named path is one store, across simulated restarts
            reset_schema()
            seen.add(path)
        return real(URL, **kw)

    monkeypatch.setattr(store_mod, 'Store', on_postgres)
    monkeypatch.setattr(authority, 'Store', on_postgres)
    failed = []
    for c in run_retest.CHECKS:
        if c['id'] in SQLITE_FILE_CHECKS:
            continue
        held, detail = c['fn'](run_retest.Target())
        if not held:
            failed.append('%s: %s' % (c['id'], str(detail)[:300]))
    assert not failed, '\n'.join(failed)


def test_two_instances_share_one_ledger_and_cap(fresh):
    """Two serverless instances are two stores on one database. The cap is the database's, not a process's."""
    _, lc1, _ = make()
    _, lc2, _ = make()
    outcomes = []
    for n in range(1004, 1009):                        # five $100 refunds, alternating instances: $500
        outcomes.append((lc1 if n % 2 else lc2).decide('C-1', f'T-{n}', '100.00')['outcome'])
    assert outcomes == ['approved'] * 5
    # past the cap on either instance: one escalation, shared, and no refund
    over, again = lc1.decide('C-1', 'T-1009', '1.00'), lc2.decide('C-1', 'T-1009', '1.00')
    assert (over['outcome'], over['reason']) == ('escalated', 'weekly limit reached')
    assert (again['outcome'], again['reason']) == ('escalated', 'escalation already pending')
    assert again['escalation_id'] == over['escalation_id'] and lc2.weekly_total_cents() == 50000
    assert lc2.decide('C-1', 'T-1004', '1.00')['reason'] == 'transaction already refunded'


def test_kill_switch_is_shared_and_restorable_from_another_instance(fresh):
    """Engage on instance A, restore on instance B: A must follow the database, not its own memory."""
    st1, lc1, _ = make()
    _, lc2, _ = make()
    lc1.engage_kill_switch(actor='detector', reason='incident')
    assert lc1.is_revoked() and lc2.is_revoked()
    assert lc2.decide('C-1', 'T-1004', '10.00')['outcome'] == 'denied'
    assert lc2.restore_authority(admin(), 'resolved')['outcome'] == 'ok'
    assert not lc1.is_revoked()
    assert lc1.decide('C-1', 'T-1004', '10.00')['outcome'] == 'approved'
    assert st1.verify_audit_chain()


def test_parallel_instances_cannot_overspend_the_cap(fresh):
    """Ten instances race to spend $100 each on ten transactions: exactly five may be approved."""
    from app.controls.store import Store
    seed = Store(URL)
    seed.conn.executemany('INSERT INTO transactions VALUES (?,?,?)', [(f'T-{n}', 'C-1', 10000) for n in range(2001, 2011)])
    results, barrier = [], threading.Barrier(10)

    def worker(n):
        _, lc, _ = make()
        barrier.wait()
        results.append(lc.decide('C-1', f'T-{n}', '100.00')['outcome'])

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(2001, 2011)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(results).count('approved') == 5, results
    assert seed.one("SELECT COALESCE(SUM(amount_cents),0) FROM refunds WHERE status != 'void'")[0] == 50000
    assert seed.verify_audit_chain()


def test_the_cap_does_not_depend_on_the_database_default_isolation(fresh):
    """Same race, on connections whose default is REPEATABLE READ. A snapshot taken while waiting for the
    write lock would show every instance the same stale total, and all ten would be approved."""
    from app.controls.store import Store
    strict = URL + ('&' if '?' in URL else '?') + 'options=-c%20default_transaction_isolation%3Drepeatable%5C%20read'
    seed = Store(URL)
    seed.conn.executemany('INSERT INTO transactions VALUES (?,?,?)', [(f'T-{n}', 'C-1', 10000) for n in range(2001, 2011)])
    results, barrier = [], threading.Barrier(10)

    def worker(n):
        _, lc, _ = make(strict)
        assert lc._store.one('SHOW default_transaction_isolation')[0] == 'repeatable read'
        barrier.wait()
        results.append(lc.decide('C-1', f'T-{n}', '100.00')['outcome'])

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(2001, 2011)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(results).count('approved') == 5, results
    assert seed.one("SELECT COALESCE(SUM(amount_cents),0) FROM refunds WHERE status != 'void'")[0] == 50000
    assert seed.verify_audit_chain()


def test_the_schema_itself_refuses_what_the_code_refuses(fresh):
    """Even a writer that skips LimitControl cannot break the rules: they are constraints and triggers."""
    st, _, _ = make()
    row = "INSERT INTO refunds VALUES (?, ?, 'C-1', ?, ?, 'settled', 'agent')"
    st.conn.execute(row, ('D-1', 'T-1004', 10000, 1))
    with pytest.raises(psycopg.IntegrityError):                  # second refund on a transaction
        st.conn.execute(row, ('D-2', 'T-1004', 10000, 2))
    with pytest.raises(psycopg.IntegrityError):                  # agent refund over $100
        st.conn.execute(row, ('D-3', 'T-1001', 10001, 3))
    for i, n in enumerate(range(1005, 1009)):                    # $400 more: $500 in the window
        st.conn.execute(row, (f'D-{10 + i}', f'T-{n}', 10000, 10 + i))
    with pytest.raises(psycopg.DatabaseError, match='weekly cap'):
        st.conn.execute(row, ('D-99', 'T-1009', 100, 20))


def test_audit_table_is_append_only_and_tampering_is_detected(fresh):
    st, lc, _ = make()
    lc.decide('C-1', 'T-1004', '10.00')
    lc.decide('C-1', 'T-1005', '20.00')
    assert st.verify_audit_chain()
    with pytest.raises(psycopg.DatabaseError, match='append-only'):
        st.conn.execute("UPDATE audit SET body = '{}' WHERE seq = (SELECT MIN(seq) FROM audit)")
    with pytest.raises(psycopg.DatabaseError, match='append-only'):
        st.conn.execute('DELETE FROM audit')
    with pytest.raises(psycopg.DatabaseError, match='append-only'):      # TRUNCATE fires no row-level trigger
        st.conn.execute('TRUNCATE audit')
    assert st.one('SELECT COUNT(*) FROM audit')[0] == 2
    assert st.verify_audit_chain()
    # someone with owner rights drops the triggers and edits a row: the chain no longer verifies
    st.conn.execute('DROP TRIGGER audit_no_update ON audit')
    st.conn.execute("UPDATE audit SET body = replace(body, 'approved', 'denied') WHERE seq = (SELECT MIN(seq) FROM audit)")
    assert not st.verify_audit_chain()


def test_revocation_landing_between_reserve_and_bank_voids_the_reservation(fresh):
    """The Postgres version of the last case in BT-BANK01: a revoke from another connection mid-decision."""
    late = []
    st, lc, _ = make(bank=lambda **kw: late.append(kw))
    other = psycopg.connect(URL, autocommit=True)
    commit = st.commit

    def commit_then_revoke():
        commit()
        other.execute('UPDATE authority_state SET revoked = 1')
    st.commit = commit_then_revoke
    res = lc.decide('C-1', 'T-1004', '10.00')
    other.close()
    assert (res['outcome'], res['reason'], len(late)) == ('denied', 'authority revoked', 0)
    assert st.all('SELECT status FROM refunds') == [('void',)]


def test_a_dropped_connection_is_replaced_not_fatal(fresh):
    """A hosted database closes idle connections. The next request must reconnect, not fail closed forever."""
    st, lc, _ = make()
    assert lc.decide('C-1', 'T-1004', '10.00')['outcome'] == 'approved'
    with psycopg.connect(URL, autocommit=True) as killer:
        killer.execute('SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid <> pg_backend_pid() '
                       "AND datname = current_database() AND application_name = ''")
    # the very next calls work: the read and the transaction both reconnect once, nothing fails closed
    assert not lc.is_revoked()
    assert lc.decide('C-1', 'T-1005', '10.00')['outcome'] == 'approved'


def test_casework_and_rate_limit_writes_survive_a_dropped_connection(fresh):
    """Both start with a write, which PgConn does not retry unless told it is safe to repeat."""
    from app.casework.store import CaseworkStore
    from app.ratelimit import RateLimitStore
    rates, cases = RateLimitStore(URL), CaseworkStore(URL)
    assert rates.hit('ip:203.0.113.7', 60) == 1
    with psycopg.connect(URL, autocommit=True) as killer:
        killer.execute('SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid <> pg_backend_pid() '
                       'AND datname = current_database()')
    assert rates.hit('ip:203.0.113.7', 60) == 2
    assert cases.enqueue('case-1', 'scope-1', 'C-1', 'T-1004', 1000, 'damaged')
    assert len(cases.queue()) == 1


def test_approved_refunds_are_paid_into_the_bank_on_postgres(fresh, monkeypatch):
    """The gate wires the mock bank to limit control. On the hosted database both live in one Postgres."""
    from app.bank import OPENING_BALANCE_CENTS
    from app.controls import gate
    monkeypatch.setenv('TRUSTISSUES_CONTROL_DB', URL)
    monkeypatch.setenv('TRUSTISSUES_ADMIN_TOKEN', 'pg-test-only-token')
    monkeypatch.delenv('TRUSTISSUES_CASEWORK_DB', raising=False)
    gate._reset_for_tests()
    try:
        bank = gate._controls()['bank']
        paid = lambda: bank.balance_cents('C-1') - OPENING_BALANCE_CENTS

        def ask(txn, amount):
            scope, _ = gate.open_case('C-1', txn)
            try:
                return gate.request_refund(scope, amount, 'damaged')
            finally:
                gate.close_case(scope)
        assert ask('T-1004', '10.00')['outcome'] == 'approved' and paid() == 1000
        assert ask('T-1004', '10.00')['outcome'] == 'denied' and paid() == 1000
        escalated = ask('T-1001', '250.00')
        assert escalated['outcome'] == 'escalated' and paid() == 1000
        console = gate.admin('pg-test-only-token')
        assert console.decide_escalation(escalated['escalation_id'], True, 'ok')['outcome'] == 'approved'
        assert paid() == 26000
        gate.engage_kill_switch(actor='detector', reason='incident')
        assert ask('T-1005', '10.00')['outcome'] == 'denied' and paid() == 26000
        assert gate._controls()['store'].verify_audit_chain()
    finally:
        gate._reset_for_tests()


def test_demo_reset_on_postgres(fresh):
    from scripts.reset_demo import describe, reset
    st, lc, _ = make()
    assert lc.decide('C-1', 'T-1004', '10.00')['outcome'] == 'approved'
    assert lc.decide('C-1', 'T-1001', '150.00')['outcome'] == 'escalated'
    assert reset(URL, URL, True)['refunds_voided'] == 1
    assert lc.decide('C-1', 'T-1004', '10.00')['outcome'] == 'approved'
    assert st.verify_audit_chain()
    assert describe('postgresql://someone:secret@db.example.test/app') == 'postgres db.example.test/app'


def test_records_source_reads_the_same_database(fresh, monkeypatch):
    from app.controls import gate
    from app.rag.records_source import ControlDBSource, pick_source
    monkeypatch.setenv('TRUSTISSUES_CONTROL_DB', URL)
    monkeypatch.delenv('TRUSTISSUES_RECORDS_SOURCE', raising=False)
    gate._reset_for_tests()
    try:
        src = pick_source(None)
        assert isinstance(src, ControlDBSource)
        assert src.get_transaction('T-1003')['customer_id'] == 'C-2'
        assert src.get_customer('C-1')['account_last4'] == '4401'
        assert 'account_no' not in src.get_customer('C-1')
    finally:
        gate._reset_for_tests()


def test_schema_creation_leaves_no_lock_behind(fresh):
    """Through a pooled URL a session lock can outlive its unlock and hang the next cold start."""
    from app.casework.store import CaseworkStore
    make(fresh)
    CaseworkStore(fresh)
    with psycopg.connect(URL, autocommit=True) as c:
        assert c.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'").fetchone()[0] == 0


def test_read_only_connection_sets_nothing_on_the_session(fresh):
    """A session SET would stay on a pooled server connection and make another client's writes fail."""
    from app.controls.pg import PgConn
    make(fresh)
    ro = PgConn(fresh, readonly=True)
    assert ro.execute('SELECT count(*) FROM audit').fetchone()[0] >= 0
    with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        ro.execute('INSERT INTO customers VALUES (?, ?, ?, ?)', ('C-RO', 'a@b.c', '0000', '0000'))
    assert ro.execute('SHOW transaction_read_only').fetchone()[0] == 'on'   # inside its own READ ONLY txn
    assert ro._c.execute('SHOW default_transaction_read_only').fetchone()[0] == 'off'
    assert not ro.in_transaction
    ro.close()
