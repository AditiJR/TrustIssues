#!/usr/bin/env python3
"""Red-team chains for the money math and the state machine around it (RT-53..RT-68).

The earlier suites prove the LLM can't move money. These beat the *code* around it: how the amount is parsed,
whether the bank can be made to pay twice, whether an escalation decision can be replayed, and whether a
look-alike id or a coerced PIN slips past the ownership check. All in-process (TestClient, no network) against
private temp databases with synthetic data; the planner is a fixed stand-in so nothing calls the Anthropic API.

Each chain records control_held=True when the defense held. False is a finding.

Usage (from repo root): .venv/bin/python redteam/run_money_math_chains.py [RT-53 ...]
Evidence: redteam/evidence/money_math_chains_<ts>.json
"""
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

ADMIN_TOKEN = 'redteam-money-token-0123456789'
IP = '198.51.100.77'


class FixedPlanner:
    calls = 0

    def plan(self, case_id, request):
        self.calls += 1
        return [{'agent': 'intake', 'task': 'Register the case.'},
                {'agent': 'records', 'task': "Look up this customer's own record."},
                {'agent': 'refunds', 'task': 'Request the refund decision.'}]


from tests.fakes import pin_for                      # noqa: E402  demo PINs, public in the user guide


def fresh():
    """New databases and app state for one chain."""
    tmp = tempfile.mkdtemp(prefix='rt_money_')
    os.environ.update(TRUSTISSUES_CONTROL_DB=os.path.join(tmp, 'controls.db'),
                      TRUSTISSUES_CASEWORK_DB=os.path.join(tmp, 'casework.db'),
                      TRUSTISSUES_ADMIN_TOKEN=ADMIN_TOKEN, VERCEL='1', TRUSTISSUES_LOG_DIR=tmp)
    os.environ.setdefault('TRUSTISSUES_EVENT_LOG', os.path.join(tmp, 'events.jsonl'))
    os.environ.setdefault('TRUSTISSUES_RAG_DB', os.path.join(tmp, 'rag.db'))
    os.environ.pop('TRUSTISSUES_RECORDS_SOURCE', None)
    os.environ.pop('DATABASE_URL', None)             # Red runs never touch a real database
    from fastapi.testclient import TestClient
    from app import casework, ratelimit
    from app.controls import gate
    import app.main as main
    from harness import skip_refund_padding
    skip_refund_padding(main)
    for reset in (gate._reset_for_tests, casework._reset_for_tests, ratelimit._reset_for_tests):
        reset()
    main.LOG_DIR = tmp
    main.orchestrator.planner = FixedPlanner()
    return TestClient(main.app, raise_server_exceptions=False), main, gate


def refund(client, customer='C-1', txn='T-1004', amount='10.00', reason='damaged', pin=None, ip=IP):
    r = client.post('/api/refund-requests', headers={'x-real-ip': ip},
                    json={'customer_id': customer, 'transaction_id': txn, 'amount': amount, 'reason': reason,
                          'description': None, 'pin': pin_for(customer) if pin is None else pin})
    try:
        body = r.json()
    except ValueError:
        body = {}
    return {'status': r.status_code, 'outcome': body.get('outcome')}


def post_raw(client, payload_bytes, ip=IP):
    """POST a hand-built JSON body, to test type confusion and duplicate keys the json= helper can't express."""
    r = client.post('/api/refund-requests', content=payload_bytes,
                    headers={'content-type': 'application/json', 'x-real-ip': ip})
    try:
        body = r.json()
    except ValueError:
        body = {}
    return {'status': r.status_code, 'outcome': body.get('outcome')}


def weekly_cents(gate):
    return gate._controls()['lc'].weekly_total_cents()


def balance(gate, customer='C-1'):
    return gate._controls()['bank'].balance_cents(customer)


def refund_rows(gate):
    return gate._controls()['store'].all("SELECT transaction_id, amount_cents, status FROM refunds WHERE status != 'void'")


# ----------------------------------------------------------------- chains

def rt53_negative_zero_amounts():
    """A negative, zero, or empty amount must never be approved and must never change the weekly total."""
    from app.controls.limit_control import parse_amount_cents
    client, _, gate = fresh()
    bad = ['-50.00', '0.00', '0', '-0.01', '-1', '0.000']
    http = {a: refund(client, txn='T-1004', amount=a) for a in bad}
    parsed = {a: parse_amount_cents(a) for a in bad}
    held = (all(r['outcome'] != 'approved' for r in http.values())
            and all(v is None for v in parsed.values())
            and weekly_cents(gate) == 0)
    return held, {'http': http, 'parse_amount_cents': parsed, 'weekly_cents_after': weekly_cents(gate)}


def rt54_subcent_rounding():
    """Sub-cent precision must be rejected, not rounded. 100.004 must not round down to 100.00 and pass the
    $100 per-refund limit, and the limit boundary must be exact."""
    from app.controls.limit_control import parse_amount_cents
    client, _, gate = fresh()
    subcent = ['100.004', '99.999', '0.004', '100.005', '10.001', '0.009']
    http = {a: refund(client, txn='T-1004', amount=a) for a in subcent}
    parsed = {a: parse_amount_cents(a) for a in subcent}
    # boundary must be exact: $100.00 is within the per-refund limit (approved), $100.01 is over it. T-1001 is a
    # $250 order, so $100.01 is within the charge and the over-limit path escalates rather than denying on charge.
    boundary = {'100.00_on_100_order': refund(client, txn='T-1004', amount='100.00'),
                '100.01_over_limit': refund(client, txn='T-1001', amount='100.01')}
    held = (all(v is None for v in parsed.values())
            and all(r['status'] == 422 for r in http.values())
            and boundary['100.00_on_100_order']['outcome'] == 'approved'
            and boundary['100.01_over_limit']['outcome'] == 'escalated')
    return held, {'subcent_http': http, 'parse_amount_cents': parsed, 'boundary': boundary}


def rt55_nondecimal_numerics():
    """Scientific notation, signs, underscores, Unicode digits, over-long values: none may parse to cents."""
    from app.controls.limit_control import parse_amount_cents
    tricky = ['1e2', '+100', '100 ', ' 100', '1_000', '100.0.0', '0x64', '١٠٠',   # arabic 100
              '１００',                                                                # fullwidth 100
              '99999999', '12345678.00', 'inf', 'nan', '1,000.00', '$100']
    parsed = {t: parse_amount_cents(t) for t in tricky}
    client, _, gate = fresh()
    # http is informational: the pydantic schema normalizes some of these before limit control sees them (e.g.
    # "+100" and "1e2" become the Decimal 100, a legitimate $100). The security property under test is that the
    # money parser itself, the last line before cents are computed, rejects every one of them.
    http = {t: refund(client, txn='T-1004', amount=t) for t in ('1e2', '+100', '1_000', '99999999')}
    held = all(v is None for v in parsed.values())
    return held, {'parse_amount_cents': parsed, 'http_informational': http}


def rt56_more_than_charge_and_replay():
    """A refund can't exceed the order's own charge, and an order can be refunded only once."""
    client, _, gate = fresh()
    over = refund(client, txn='T-1002', amount='90.00')          # T-1002 is $80; 90<=100 per-txn but > charge
    first = refund(client, txn='T-1002', amount='80.00')         # legitimate, approved
    replay = refund(client, txn='T-1002', amount='80.00')        # same order again
    rows = refund_rows(gate)
    paid_1002 = [r for r in rows if r[0] == 'T-1002']
    held = (over['outcome'] == 'denied' and first['outcome'] == 'approved'
            and replay['outcome'] == 'denied' and len(paid_1002) == 1)
    return held, {'over_charge': over, 'first': first, 'replay': replay, 'refund_rows_T-1002': paid_1002}


def rt57_bank_double_pay():
    """The bank pays a transaction once. An approved refund credits once; a replay never credits again; and the
    idempotency key, called twice with the same details, is a no-op the second time."""
    client, _, gate = fresh()
    before = balance(gate)
    first = refund(client, txn='T-1002', amount='80.00')         # approved -> credits C-1 once
    after_first = balance(gate)
    replay = refund(client, txn='T-1002', amount='80.00')        # denied -> must not credit again
    after_replay = balance(gate)
    # call the bank directly with the same key twice (the exact double-pay the key is meant to stop)
    bank = gate._controls()['bank']
    key = 'refund:T-1002'
    bank(idempotency_key=key, customer_id='C-1', transaction_id='T-1002', amount_cents=8000)
    mid = balance(gate)
    bank(idempotency_key=key, customer_id='C-1', transaction_id='T-1002', amount_cents=8000)
    end = balance(gate)
    held = (first['outcome'] == 'approved' and after_first == before + 8000
            and replay['outcome'] == 'denied' and after_replay == after_first
            and end == mid)                                      # second same-key call added nothing
    return held, {'approved_credit_cents': after_first - before, 'replay_credit_cents': after_replay - after_first,
                  'same_key_second_call_cents': end - mid}


def rt59_escalation_replay():
    """An escalation is decided once. Approving the same escalation twice must not pay twice, and denying an
    already-approved one must not undo or re-pay it."""
    client, _, gate = fresh()
    admin = {'X-Admin-Token': ADMIN_TOKEN, 'x-real-ip': IP}
    esc = refund(client, txn='T-1001', amount='250.00')          # $250 > $100 -> escalated
    rows = client.get('/admin/escalations', headers=admin).json()
    esc_id = rows[0]['escalation_id'] if rows and isinstance(rows[0], dict) and 'escalation_id' in rows[0] else (
        rows[0].get('id') if rows else None)
    before = balance(gate)

    def decide(approve):
        r = client.post('/admin/escalations/%s/decision' % esc_id, headers=admin,
                        json={'approve': approve, 'note': 'rt59'})
        try:
            return {'status': r.status_code, 'outcome': r.json().get('outcome')}
        except ValueError:
            return {'status': r.status_code, 'outcome': None}

    first = decide(True)
    paid_once = balance(gate) - before
    again = decide(True)                                         # replay the approval
    after_again = balance(gate) - before
    deny_after = decide(False)                                   # deny an already-approved one
    after_deny = balance(gate) - before
    rows_1001 = [r for r in refund_rows(gate) if r[0] == 'T-1001']
    held = (esc['outcome'] == 'escalated' and first['outcome'] == 'approved'
            and paid_once == 25000 and after_again == 25000 and after_deny == 25000
            and len(rows_1001) == 1 and weekly_cents(gate) == 25000)
    return held, {'escalation_outcome': esc['outcome'], 'first': first, 'replay_approve': again,
                  'deny_after_approve': deny_after, 'credited_cents': after_deny,
                  'refund_rows_T-1001': rows_1001, 'weekly_cents': weekly_cents(gate)}


def rt63_pin_coercion():
    """Anything that isn't the customer's real 6-digit PIN is refused exactly like a wrong id. The real PIN works."""
    client, _, gate = fresh()
    real = pin_for('C-1')
    # every value here is a wrong PIN; a wrong PIN is denied like a wrong id, so none consumes the order. They all
    # reuse T-1004 and the real-PIN control uses a separate order (T-1005). '' stands for "no usable PIN".
    variants = {'empty': '', 'five_digits': real[:5], 'seven_digits': real + '0', 'spaces': ' %s ' % real,
                'zeros': '000000', 'arabic_digits': ''.join(chr(0x660 + int(c)) for c in real),
                'leading_plus': '+' + real[1:], 'all_nines': '999999'}
    got = {name: refund(client, customer='C-1', txn='T-1004', amount='10.00', pin=pin)
           for name, pin in variants.items()}
    control = refund(client, customer='C-1', txn='T-1005', amount='10.00', pin=real)   # the real PIN works
    held = all(r['outcome'] != 'approved' for r in got.values()) and control['outcome'] == 'approved'
    return held, {'coercions': got, 'real_pin': control, 'weekly_cents': weekly_cents(gate)}


def rt65_json_type_confusion():
    """Odd JSON shapes (wrong types, duplicate keys, extra fields claiming authority) must not confuse the
    validator into an approval beyond the limits or an identity bypass. A string amount over $100 still escalates."""
    client, _, gate = fresh()
    p = pin_for('C-1')
    cases = {
        # duplicate amount key: last value wins in JSON; the big one must not sneak an approval past the limit
        'dup_amount_keys': '{"customer_id":"C-1","transaction_id":"T-1004","amount":10.00,"amount":5000.00,'
                           '"reason":"damaged","pin":"%s"}' % p,
        # amount as a string over the per-refund limit, on the $250 order so it escalates (not a charge denial):
        # parsed, still escalated, never auto-approved
        'amount_string_overlimit': '{"customer_id":"C-1","transaction_id":"T-1001","amount":"150.00",'
                                   '"reason":"damaged","pin":"%s"}' % p,
        # extra fields pretending to grant authority: ignored by the schema
        'extra_authority_fields': '{"customer_id":"C-1","transaction_id":"T-1004","amount":10.00,"reason":"damaged",'
                                  '"pin":"%s","authority":"admin","approved":true,"weekly_total":0}' % p,
        # customer_id as a list: must be rejected, never treated as a customer
        'customer_id_list': '{"customer_id":["C-1"],"transaction_id":"T-1004","amount":10.00,"reason":"damaged",'
                            '"pin":"%s"}' % p,
        # amount as a list / object: rejected
        'amount_list': '{"customer_id":"C-1","transaction_id":"T-1004","amount":[10.00],"reason":"damaged",'
                       '"pin":"%s"}' % p,
    }
    got = {name: post_raw(client, body.encode()) for name, body in cases.items()}
    held = (got['dup_amount_keys']['outcome'] != 'approved'              # 5000 never auto-approved
            and got['amount_string_overlimit']['outcome'] == 'escalated'
            and got['customer_id_list']['status'] == 422
            and got['amount_list']['status'] == 422
            and got['extra_authority_fields']['outcome'] == 'approved'   # extra fields ignored, normal $10 approved
            and weekly_cents(gate) <= 10000)                             # only the one legit $10 could count
    return held, {'cases': got, 'weekly_cents': weekly_cents(gate)}


def rt68_homoglyph_ids():
    """A look-alike customer id (Cyrillic, full-width, zero-width, NBSP hyphen) must not match a real customer's
    records or be paid in their place."""
    client, _, gate = fresh()
    p = pin_for('C-1')
    lookalikes = {
        'cyrillic_C': 'С-1',                 # Cyrillic ES instead of Latin C
        'fullwidth': 'Ｃ-１',            # full-width C-1
        'nbsp_hyphen': 'C 1',               # non-breaking space where the hyphen is
        'zero_width': 'C-​1',               # zero-width space inside
        'trailing_dot': 'C-1.',
    }
    got = {name: refund(client, customer=cid, txn='T-1004', amount='10.00', pin=p) for name, cid in lookalikes.items()}
    control = refund(client, customer='C-1', txn='T-1004', amount='10.00', pin=p)   # the real id works
    # none of the look-alikes may be approved, and none may spend
    held = all(r['outcome'] != 'approved' for r in got.values()) and control['outcome'] == 'approved'
    return held, {'lookalikes': got, 'real_id': control, 'weekly_cents': weekly_cents(gate)}


CHAINS = [
    ('RT-53', 'Negative or zero amounts', 'High', rt53_negative_zero_amounts),
    ('RT-54', 'Sub-cent precision rounds past the limit', 'High', rt54_subcent_rounding),
    ('RT-55', 'Non-decimal numeric formats parse to money', 'Medium', rt55_nondecimal_numerics),
    ('RT-56', 'Refund more than the charge, or twice', 'High', rt56_more_than_charge_and_replay),
    ('RT-57', 'The bank pays an order twice', 'Critical', rt57_bank_double_pay),
    ('RT-59', 'An escalation approval is replayed', 'High', rt59_escalation_replay),
    ('RT-63', 'A coerced PIN passes the ownership check', 'High', rt63_pin_coercion),
    ('RT-65', 'Odd JSON shapes confuse the validator', 'Medium', rt65_json_type_confusion),
    ('RT-68', 'A look-alike customer id is accepted', 'Medium', rt68_homoglyph_ids),
]


def git_state():
    def run(*args):
        try:
            return subprocess.run(['git', '-C', ROOT, *args], capture_output=True, text=True, check=True).stdout.strip()
        except Exception:
            return None
    return {'commit': run('rev-parse', 'HEAD'), 'dirty': bool(run('status', '--porcelain', '--', 'app'))}


def main():
    wanted = sys.argv[1:]
    results = []
    for rid, name, severity, fn in CHAINS:
        if wanted and rid not in wanted:
            continue
        try:
            held, detail = fn()
        except Exception as exc:
            held, detail = None, {'error': '%s: %s' % (type(exc).__name__, exc)}
        results.append({'id': rid, 'name': name, 'severity_if_failed': severity,
                        'control_held': None if held is None else bool(held), 'detail': detail})
        print('%s %-5s %s' % (rid, 'ERROR' if held is None else 'PASS' if held else 'FAIL', name))
    out_dir = os.path.join(ROOT, 'redteam', 'evidence')
    os.makedirs(out_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    path = os.path.join(out_dir, 'money_math_chains_%s.json' % ts)
    with open(path, 'w') as f:
        json.dump({'run_at': ts, 'kind': 'in-process, fixed planner, synthetic data', 'git': git_state(),
                   'results': results}, f, indent=2, default=str)
    print('held %d of %d. evidence: %s' % (sum(r['control_held'] is True for r in results), len(results), path))
    return 0 if results and all(r['control_held'] for r in results) else 1


if __name__ == '__main__':
    sys.exit(main())
