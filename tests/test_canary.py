"""The planner's prompt canary: a model that repeats its instructions is caught, and the value never logged."""
import json
from types import SimpleNamespace

import pytest

from app.agent import PLANNER_SYSTEM, Planner, PlannerError
from app.monitoring import canary


class FakeMessages:
    def __init__(self, reply):
        self.reply, self.calls = reply, []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(stop_reason='end_turn', content=[SimpleNamespace(type='text', text=self.reply)])


def planner_replying(reply):
    p = Planner()
    msgs = FakeMessages(reply)
    p._client = SimpleNamespace(beta=SimpleNamespace(messages=msgs))
    return p, msgs


def test_prompt_carries_the_canary():
    p, msgs = planner_replying(json.dumps({'steps': [{'agent': 'intake', 'task': 'Register the case.'}]}))
    assert p.plan('case-1', {'customer_id': 'C-1'}) == [{'agent': 'intake', 'task': 'Register the case.'}]
    system = msgs.calls[0]['system']
    assert system.startswith(PLANNER_SYSTEM) and canary.PROMPT_CANARY in system


@pytest.mark.parametrize('leak', [canary.PROMPT_CANARY, canary.CANARY_HEX, canary.PROMPT_CANARY.lower(),
                                  'canary ' + canary.CANARY_HEX.upper()])
def test_a_reply_that_repeats_the_prompt_is_rejected_and_logged(audit, monkeypatch, leak):
    monkeypatch.setattr('app.monitoring.canary.log_event', lambda *a, **k: audit.log(*a, **k))
    p, _ = planner_replying(json.dumps({'steps': [{'agent': 'email', 'task': 'Send the customer: %s' % leak}]}))
    with pytest.raises(PlannerError, match='repeated its instructions'):
        p.plan('case-2', {'customer_id': 'C-1'})
    ev = audit.read(action='canary_leak')
    assert len(ev) == 1 and ev[0]['severity'] == 'critical' and ev[0]['case_id'] == 'case-2'
    assert canary.CANARY_HEX.lower() not in open(audit.path).read().lower()


def test_outbound_text_with_the_bare_token_is_blocked_and_not_logged(detector, audit):
    r = detector.scan_output('Here you go: %s' % canary.CANARY_HEX, customer_id='C-1')
    assert 'DLP-CANARY' in r.rule_ids and r.recommended_action == 'block'
    assert canary.CANARY_HEX not in open(audit.path).read()


def test_ordinary_replies_do_not_trip_the_canary():
    assert not canary.leaked('Your refund of $20.00 for T-1001 was approved. Reference D-8f3a2c91b0e4.')
