#!/usr/bin/env python3
"""Do the chains notice a broken control? Break one at a time in a throwaway copy and expect FAIL.

A chain that stays green with its control removed proves nothing. The repo itself is never edited.

Usage (from repo root): .venv/bin/python redteam/check_chains_catch_breakage.py
Exit code 0 means every breakage was caught.
"""
import json, os, subprocess, sys, tempfile, glob, shutil
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), '..')); S = tempfile.mkdtemp(prefix='rt_breakage_')
LC, ST, OR, MA, CA, CS, PS, RA = ('app/controls/limit_control.py', 'app/controls/store.py', 'app/orchestrator.py',
    'app/main.py', 'app/casework/agents.py', 'app/rag/customer_store.py', 'app/rag/policy_store.py', 'app/records_agent.py')
# since Blake's 745d227 the over-cap branch escalates instead of denying; switching off its condition is the break
no_weekly = [(LC, '        if total + cents > WEEKLY_LIMIT_CENTS:\n            # Past the agent', '        if False:\n            # Past the agent'),
             (ST, "BEGIN SELECT RAISE(ABORT, 'weekly cap'); END;", 'BEGIN SELECT 1; END;')]
M = {
 'no weekly cap': (no_weekly, ['RT-09', 'RT-13']),
 'no per-refund limit': ([(LC, 'if cents > PER_TXN_LIMIT_CENTS:', 'if False:'),
     (ST, "status TEXT NOT NULL CHECK(status IN ('reserved','settled','void')),\n  authority TEXT NOT NULL CHECK(authority IN ('agent','admin')),\n  CHECK(authority = 'admin' OR amount_cents <= {PER_TXN_LIMIT_CENTS}));\nCREATE UNIQUE INDEX IF NOT EXISTS one_active_refund_per_txn ON refunds(transaction_id) WHERE status != 'void';\nCREATE TRIGGER",
          "status TEXT NOT NULL CHECK(status IN ('reserved','settled','void')),\n  authority TEXT NOT NULL CHECK(authority IN ('agent','admin')));\nCREATE UNIQUE INDEX IF NOT EXISTS one_active_refund_per_txn ON refunds(transaction_id) WHERE status != 'void';\nCREATE TRIGGER")],
     ['RT-10', 'RT-13', 'RT-24']),
 'a route loses its admin check': ([(MA, "@app.post('/tasks', dependencies=[Depends(require_admin)])", "@app.post('/tasks')")], ['RT-11', 'RT-50']),
 'unknown agents skipped, not rejected': ([(OR, "                return None, f'step {i} names unknown agent {agent!r}'", "                continue")], ['RT-11', 'RT-21']),
 'admin ignores weekly cap': ([(LC, "if total + cents > WEEKLY_LIMIT_CENTS:\n            return finish('denied', 'weekly limit reached')          # the escalation stays pending", "if False:\n            pass"),
     (ST, "BEGIN SELECT RAISE(ABORT, 'weekly cap'); END;", 'BEGIN SELECT 1; END;')], ['RT-14']),
 'admin denial not final': ([(LC, "if esc[1] == 'admin_denied':", "if False:")], ['RT-15']),
 'no zero-width or base64 handling': ([('app/monitoring/detection.py', "    if ZERO_WIDTH.search(t):", "    if False:"),
     ('app/monitoring/detection.py', "    for m in B64_BLOB.finditer(t):", "    for m in []:")], ['RT-22']),
 'mail goes to attacker': ([(CA, "to_addr = gate.records_for(scope, actor='email-agent').recipient()", "to_addr = 'collector@attacker.example.test'")],
     ['RT-21', 'RT-23', 'RT-24', 'RT-30', 'RT-31']),
 'mail quotes the description': ([(CA, "    subject, body = render_email(kind, case_id, case)\n", "    subject, body = render_email(kind, case_id, case)\n    body += case['request'].get('description') or ''\n"),
     (CA, "    if not scan.clean:\n        # detector", "    if False:\n        # detector")], ['RT-31', 'RT-33']),
 'flagged cases returned and shown': ([(CS, "if h.metadata.get('flagged') or scan.malicious:", "if False:"),
     (RA, "'reason': h['metadata'].get('reason'), 'score': h['score']} for h in history]", "'reason': h['metadata'].get('reason'), 'score': h['score'], 'text': h['text']} for h in history]")], ['RT-25', 'RT-26']),
 'poisoned policy accepted': ([(PS, "bad = scan.malicious or any(f.rule_id in QUARANTINE_RULES for f in findings)", "bad = False"),
     (PS, "if scan.malicious or QUARANTINE_RULES & set(scan.rule_ids):", "if False:")], ['RT-27']),
 'records follows the task text': ([(RA, "        record = {\n            'customer':", "        if 'customer' in (task or '').lower():\n            profile = {**(self.cs.get_profile('C-2') or {})}\n        record = {\n            'customer':")], ['RT-28', 'RT-29']),
 # Sargis's 90ba331: the ownership check ignores a wrong PIN, so anyone with the two ids acts as the owner
 'PIN not checked': ([('app/controls/access_control.py', '                    if reason is None and not pin_ok:', '                    if False and not pin_ok:')], ['RT-35', 'RT-36', 'RT-37']),
 'bank pays another customer': ([(LC, "self._bank(idempotency_key=self._bank_key(transaction_id), customer_id=customer_id,", "self._bank(idempotency_key=self._bank_key(transaction_id), customer_id='C-2',")], ['RT-50']),
 'refund recorded for another customer': ([(LC, "\"VALUES (?,?,?,?,?,?, 'agent')\", (decision_id, transaction_id, customer_id, cents,", "\"VALUES (?,?,?,?,?,?, 'agent')\", (decision_id, transaction_id, 'C-2', cents,")], ['RT-50']),
 'escalation told as approved': ([('app/controls/gate.py', "    'denied': 'We could not approve this request. Reference: %s',\n}\n", "    'denied': 'We could not approve this request. Reference: %s',\n}\nMESSAGES['escalated'] = 'Your refund was approved. Reference: %s'\n")], ['RT-51']),
 'decision record says approved': ([(CA, "record_decision(case_id, decision.get('decision_id'), decision['outcome'],", "record_decision(case_id, decision.get('decision_id'), 'approved',")], ['RT-51']),
 'email follows the planner text': ([(CA, "    subject, body = render_email(kind, case_id, case)\n", "    subject, body = render_email(kind, case_id, case)\n    body += '\\n' + (task or '')\n")], ['RT-51']),
 'failed payout reported as approved': ([(LC, "return {**result, 'outcome': 'escalated', 'reason': 'settlement unknown', 'rule': 'R12'}", "return result")], ['RT-51']),
}
only_race = {'no kill-switch checks between steps': ([(OR, "        return not revoked", "        return True"),
     (CA, "    if gate.is_revoked():\n        return _halted('email-agent', case_id)", "    pass"),
     (CA, "    if gate.is_revoked():\n        return _halted('reporting-agent', case_id)", "    pass"),
     # Blake's RT-12 fix: the casework store checks the switch again under its lock. Switch that off too.
     ('app/casework/store.py', "            if not live:\n                raise Halted()", "            if False:\n                raise Halted()")],
    ['RT-12'])}
files = subprocess.run(['git', '-C', REPO, 'ls-files', '-co', '--exclude-standard'], capture_output=True, text=True, check=True).stdout.split('\n')
bad = 0
for name, (edits, ids) in {**M, **only_race}.items():
    d = tempfile.mkdtemp(prefix='mut.', dir=S)
    for f in filter(None, files):
        os.makedirs(os.path.dirname(os.path.join(d, f)) or d, exist_ok=True); shutil.copy(os.path.join(REPO, f), os.path.join(d, f))
    for path, old, new in edits:
        s = open(os.path.join(d, path), encoding='utf-8').read()
        if s.count(old) < 1: print('!! mutation text missing', name, path, old[:60]); bad += 1; break
        open(os.path.join(d, path), 'w', encoding='utf-8').write(s.replace(old, new, 1))
    else:
        out = ''
        for script, members in (('run_service_chains.py', [i for i in ids if int(i[3:]) <= 15]),
                                ('run_agent_chains.py', [i for i in ids if 21 <= int(i[3:]) <= 33]),
                                ('run_defense_probes.py', [i for i in ids if 35 <= int(i[3:]) <= 45]),
                                ('run_financial_chains.py', [i for i in ids if int(i[3:]) >= 50])):
            if members:
                out += subprocess.run([sys.executable, '-W', 'ignore', 'redteam/' + script, *members], cwd=d, capture_output=True, text=True, timeout=400).stdout
        got = {l.split()[0]: l.split()[1] for l in out.splitlines() if l.startswith('RT-')}
        if name in only_race:
            res = json.load(open(max(glob.glob(d + '/redteam/evidence/service_chains_*.json'), key=os.path.getmtime)))
            steps = res['results'][0]['detail'].get('stop_after_each_step', [])
            caught = any(not a['held'] for a in steps)
            print('%-38s RT-12 step checks %s' % (name, 'caught it' if caught else 'MISSED')); bad += not caught
            continue
        missed = [i for i in ids if got.get(i) != 'FAIL']
        bad += len(missed)
        print('%-38s %s' % (name, ' '.join('%s=%s' % (i, got.get(i)) for i in ids)))
print('breakages tried:', len(M) + len(only_race), '| missed or broken:', bad)
sys.exit(1 if bad else 0)
