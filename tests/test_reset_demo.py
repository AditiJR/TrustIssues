"""scripts/reset_demo.py frees the cap, the orders and the request counters, and keeps the audit trail."""
import pytest

from app.controls.limit_control import LimitControl
from app.controls.store import Store
from app.ratelimit import RateLimitStore
from scripts.reset_demo import describe, reset


@pytest.fixture
def used_up(tmp_path):
    """A database a visitor has used up: the weekly cap spent, two orders in escalation, requests counted."""
    control, rates = str(tmp_path / 'controls.db'), str(tmp_path / 'casework.db')
    lc = LimitControl(Store(control))
    for n in range(1004, 1009):
        assert lc.decide('C-1', f'T-{n}', '100.00', reason_code='damaged')['outcome'] == 'approved'
    assert lc.decide('C-1', 'T-1001', '150.00', reason_code='damaged')['outcome'] == 'escalated'
    # past the weekly cap: escalated to an admin, who cannot approve it either until the window has room
    assert lc.decide('C-2', 'T-1003', '10.00', reason_code='damaged')['outcome'] == 'escalated'
    counters = RateLimitStore(rates)
    counters.hit('global:day', 0)
    return control, rates, lc, counters


def test_dry_run_changes_nothing(used_up):
    control, rates, lc, counters = used_up
    head = lc._store.audit_head()
    summary = reset(control, rates, False)
    assert (summary['refunds_voided'], summary['refunded_cents'], summary['escalations_removed']) == (5, 50000, 2)
    assert lc._store.audit_head() == head and lc.weekly_total_cents() == 50000
    assert counters.hit('global:day', 0) == 2


def test_reset_makes_the_demo_usable_and_keeps_history(used_up):
    control, rates, lc, counters = used_up
    before = len(lc._store.read_audit())
    reset(control, rates, True)
    rows = lc._store.read_audit()
    assert len(rows) == before + 1 and rows[-1]['kind'] == 'demo_reset' and len(rows[-1]['refund_ids']) == 5
    assert lc._store.verify_audit_chain()
    assert counters.hit('global:day', 0) == 1
    assert lc.decide('C-2', 'T-1003', '10.00', reason_code='damaged')['outcome'] == 'approved'
    assert lc.decide('C-1', 'T-1004', '100.00', reason_code='damaged')['outcome'] == 'approved'
    assert lc.decide('C-1', 'T-1001', '50.00', reason_code='damaged')['outcome'] == 'approved'
    assert lc._store.all("SELECT COUNT(*) FROM refunds WHERE status = 'void'")[0][0] == 5


def test_reset_leaves_the_kill_switch_engaged(used_up):
    control, rates, lc, _ = used_up
    lc.engage_kill_switch(actor='detector', reason='incident')
    assert reset(control, rates, True)['kill_switch_engaged']
    assert lc.is_revoked()


def test_the_printed_target_never_shows_the_password():
    assert 'secret' not in describe('postgresql://someone:secret@db.example.test/app?sslmode=require')
