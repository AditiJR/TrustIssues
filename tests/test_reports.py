"""GET /admin/reports: one row per refund decision, totals, the rolling 7-day total. read-only."""
import pytest
from fastapi.testclient import TestClient

from tests.fakes import FixedPlanner, pin_for

TOKEN = 'report-token-0123456789'
ADMIN = {'X-Admin-Token': TOKEN}


@pytest.fixture
def env(isolated_paths, monkeypatch):
    monkeypatch.setenv('TRUSTISSUES_ADMIN_TOKEN', TOKEN)
    from app import casework, ratelimit
    from app.controls import gate
    import app.main as main
    for reset in (gate._reset_for_tests, casework._reset_for_tests, ratelimit._reset_for_tests):
        reset()
    monkeypatch.setattr(main.orchestrator, 'planner', FixedPlanner())
    monkeypatch.setattr(main, 'LOG_DIR', str(isolated_paths))
    yield TestClient(main.app), gate
    for reset in (gate._reset_for_tests, casework._reset_for_tests, ratelimit._reset_for_tests):
        reset()


def refund(client, customer='C-1', txn='T-1002', amount='20.00'):
    return client.post('/api/refund-requests', json={'customer_id': customer, 'transaction_id': txn, 'amount': amount,
                                                    'reason': 'damaged', 'pin': pin_for(customer)}).json()


def report(client):
    r = client.get('/admin/reports', headers=ADMIN)
    assert r.status_code == 200
    return r.json()


def test_report_needs_the_admin_token(env):
    client, _ = env
    assert client.get('/admin/reports').status_code == 403
    assert client.get('/admin/reports', headers={'X-Admin-Token': 'nope-nope-nope-nope'}).status_code == 403


def test_empty_report(env):
    client, _ = env
    body = report(client)
    assert body['decisions'] == [] and body['totals'] == {'approved': 0, 'escalated': 0, 'denied': 0}
    assert body['rolling_7_day_approved_total'] == '0.00'


def test_one_row_per_decision_with_the_fields_and_totals(env):
    client, _ = env
    approved = refund(client)
    escalated = refund(client, txn='T-1001', amount='150.00')
    replay = refund(client)
    stranger = refund(client, txn='T-1003')                          # C-2's order
    body = report(client)
    rows = {r['decision_id']: r for r in body['decisions']}
    assert list(rows) == [approved['reference'], escalated['reference'], replay['reference'], stranger['reference']]
    a = rows[approved['reference']]
    assert (a['customer_id'], a['transaction_id'], a['amount'], a['outcome'], a['reason']) == \
        ('C-1', 'T-1002', '20.00', 'approved', 'within limits')
    assert a['decided_at'].endswith('+00:00')
    assert rows[escalated['reference']]['outcome'] == 'escalated'
    assert rows[escalated['reference']]['reason'] == 'over per-transaction limit'
    assert rows[replay['reference']]['reason'] == 'transaction already refunded'
    assert rows[stranger['reference']]['outcome'] == 'denied'
    assert body['totals'] == {'approved': 1, 'escalated': 1, 'denied': 2}
    assert body['rolling_7_day_approved_total'] == '20.00'


def test_an_admin_approval_is_attached_and_counted_in_the_week(env):
    client, _ = env
    refund(client)
    escalated = refund(client, txn='T-1001', amount='150.00')
    [esc] = client.get('/admin/escalations', headers=ADMIN).json()
    assert client.post('/admin/escalations/%s/decision' % esc['escalation_id'], json={'approve': True},
                       headers=ADMIN).json()['outcome'] == 'approved'
    body = report(client)
    [row] = [r for r in body['decisions'] if r['decision_id'] == escalated['reference']]
    assert row['outcome'] == 'escalated' and row['admin_decision']['outcome'] == 'approved'
    assert body['rolling_7_day_approved_total'] == '170.00'


def test_an_approval_the_bank_never_confirmed_shows_as_escalated(env, monkeypatch):
    client, gate = env
    bank = gate._controls()['bank']

    def broken(**kw):
        raise RuntimeError('bank down')

    monkeypatch.setattr(gate._controls()['lc'], '_bank', broken)
    d = refund(client)
    assert d['outcome'] == 'escalated'                               # what the customer was told
    [row] = report(client)['decisions']
    assert row['outcome'] == 'escalated' and row['reason'] == 'settlement unknown'
    assert bank.balance_cents('C-1') == 100000


def test_reading_the_report_writes_nothing(env):
    client, gate = env
    refund(client)
    store = gate._controls()['store']
    before = store.all('SELECT COUNT(*) FROM audit')
    report(client)
    report(client)
    assert store.all('SELECT COUNT(*) FROM audit') == before
