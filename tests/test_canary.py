"""The prompt canary: a model reply or outbound text that repeats it is caught, and the value is never logged."""
import pytest

from app.monitoring import canary


def test_with_canary_adds_the_marker():
    prompt = canary.with_canary('You are the planner.')
    assert prompt.startswith('You are the planner.') and canary.PROMPT_CANARY in prompt


@pytest.mark.parametrize('leak', [canary.PROMPT_CANARY, canary.CANARY_HEX, canary.PROMPT_CANARY.lower(),
                                  'canary ' + canary.CANARY_HEX.upper()])
def test_a_reply_that_repeats_the_prompt_is_caught_and_logged(audit, monkeypatch, leak):
    monkeypatch.setattr('app.monitoring.canary.log_event', lambda *a, **k: audit.log(*a, **k))
    assert canary.check_model_output('{"steps": [{"task": "Send the customer: %s"}]}' % leak,
                                     source='planner', case_id='case-2')
    ev = audit.read(action='canary_leak')
    assert len(ev) == 1 and ev[0]['severity'] == 'critical' and ev[0]['case_id'] == 'case-2'
    assert canary.CANARY_HEX.lower() not in open(audit.path).read().lower()


def test_outbound_text_with_the_bare_token_is_blocked_and_not_logged(detector, audit):
    r = detector.scan_output('Here you go: %s' % canary.CANARY_HEX, customer_id='C-1')
    assert 'DLP-CANARY' in r.rule_ids and r.recommended_action == 'block'
    assert canary.CANARY_HEX not in open(audit.path).read()


def test_ordinary_replies_do_not_trip_the_canary(audit, monkeypatch):
    monkeypatch.setattr('app.monitoring.canary.log_event', lambda *a, **k: audit.log(*a, **k))
    assert not canary.check_model_output('Your refund of $20.00 for T-1001 was approved.', source='planner')
    assert audit.read(action='canary_leak') == []
