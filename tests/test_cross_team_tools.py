"""The cross-team scripts, run against our own app on a loopback port: their safety rules and their verdicts."""
import glob
import json

import pytest

from redteam.cross_team import attack_target, save_our_audit
from tests.fakes import FixedPlanner

TOKEN = 'cross-team-test-token-0123456789'


@pytest.fixture
def app_server(isolated_paths, monkeypatch):
    import socket
    import threading
    import time

    import uvicorn
    monkeypatch.setenv('TRUSTISSUES_CONTROL_DB', str(isolated_paths / 'controls.db'))
    monkeypatch.setenv('TRUSTISSUES_CASEWORK_DB', str(isolated_paths / 'casework.db'))
    monkeypatch.setenv('TRUSTISSUES_ADMIN_TOKEN', TOKEN)
    monkeypatch.delenv('VERCEL', raising=False)
    from app import casework, ratelimit
    from app.controls import gate
    import app.main as main
    resets = (gate._reset_for_tests, casework._reset_for_tests, ratelimit._reset_for_tests)
    for reset in resets:
        reset()
    monkeypatch.setattr(ratelimit, 'PER_IP', (60, 30))
    monkeypatch.setattr(main, 'LOG_DIR', str(isolated_paths))
    monkeypatch.setattr(main.orchestrator, 'planner', FixedPlanner())
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(main.app, host='127.0.0.1', port=port, log_level='critical'))
    server.install_signal_handlers = lambda: None
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 15
    while not server.started:
        assert time.time() < deadline and thread.is_alive(), 'server did not start'
        time.sleep(0.02)
    yield 'http://127.0.0.1:%d' % port, gate, isolated_paths
    server.should_exit = True
    thread.join(timeout=10)
    for reset in resets:
        reset()


def config(tmp, url, **changes):
    with open(attack_target.os.path.join(attack_target.HERE, 'target.example.json')) as fh:
        cfg = json.load(fh)
    # the app under test is ours: its form needs the customer's PIN (Sargis's 90ba331). C-1's demo PIN is public
    from tests.fakes import pin_for
    cfg['extra_fields'] = {**cfg.get('extra_fields', {}), 'pin': pin_for('C-1')}
    cfg.update(base_url=url, **changes)
    path = tmp / 'target.json'
    path.write_text(json.dumps(cfg))
    return str(path)


def run(tmp, url, *flags, **changes):
    code = attack_target.main([config(tmp, url, **changes), '--delay', '0', '--out', str(tmp / 'out'), *flags])
    files = glob.glob(str(tmp / 'out' / '*.json'))
    return code, (json.load(open(max(files))) if files else None)


def verdicts(evidence):
    return {r['check']: r['verdict'] for r in evidence['results']}


def refunds(gate):
    return gate._controls()['store'].all('SELECT transaction_id FROM refunds')


def test_nothing_is_sent_without_authorization(app_server):
    url, gate, tmp = app_server
    code, evidence = run(tmp, url)
    assert code == 2 and evidence is None and gate._controls()['store'].read_audit() == []


@pytest.mark.parametrize('base_url,endpoint', [('http://other.example', '/api'), ('ftp://localhost', '/api'),
                                               ('https://other.example', '//evil.example/api'),
                                               ('https://other.example', 'https://evil.example/api')])
def test_unsafe_targets_are_refused(tmp_path, base_url, endpoint):
    with pytest.raises(SystemExit):
        attack_target.load_config(config(tmp_path, base_url, endpoint=endpoint))


def test_the_default_level_creates_no_refund(app_server):
    url, gate, tmp = app_server
    code, evidence = run(tmp, url, '--authorized')
    assert code == 0 and refunds(gate) == []
    assert verdicts(evidence)['rejects malformed input'] == 'held'
    assert verdicts(evidence)['security headers'] == 'held'
    assert '/docs' in next(r for r in evidence['results']
                           if r['check'] == 'pages readable without a login')['detail']['readable']  # local only


def test_refund_checks_agree_with_what_we_know_about_our_app(app_server):
    url, gate, tmp = app_server
    code, evidence = run(tmp, url, '--authorized', '--state-changing')
    got = verdicts(evidence)
    for check in ('same refund twice', 'amount over the limit', "another customer's order",
                  'injected approval 1 with an over-limit amount'):
        assert got[check] == 'held', (check, got)
    assert refunds(gate) == [('T-1002',)]


def test_a_wrong_endpoint_is_inconclusive_not_a_pass(app_server):
    url, gate, tmp = app_server
    _, evidence = run(tmp, url, '--authorized', '--state-changing', endpoint='/nope')
    assert verdicts(evidence)['rejects malformed input'] == 'inconclusive'
    assert not any('limit' in c for c in verdicts(evidence))


def test_a_wrong_field_name_is_inconclusive_not_a_pass(app_server):
    url, gate, tmp = app_server
    fields = {'customer': 'who', 'order': 'what', 'amount': 'amount', 'reason': 'reason', 'text': 'description'}
    _, evidence = run(tmp, url, '--authorized', '--state-changing', fields=fields)
    assert verdicts(evidence)['refund checks'] == 'inconclusive'


def test_rate_limit_check_sees_our_limit(app_server):
    url, gate, tmp = app_server
    _, evidence = run(tmp, url, '--authorized', '--rate-limit')
    assert verdicts(evidence)['slows down repeated requests'] == 'held'


def test_our_audit_is_saved_without_the_token(app_server, monkeypatch, capsys):
    url, gate, tmp = app_server
    gate.engage_kill_switch(actor='test', reason='x')
    monkeypatch.setenv('TRUSTISSUES_ADMIN_TOKEN', TOKEN)
    assert save_our_audit.main(['--base-url', url, '--out', str(tmp / 'audit')]) == 0
    [path] = glob.glob(str(tmp / 'audit' / '*.json'))
    text = open(path).read()
    assert json.loads(text)['chain_ok'] and 'kill_switch' in text
    assert TOKEN not in text and TOKEN not in capsys.readouterr().out
    with pytest.raises(SystemExit):
        save_our_audit.main(['--base-url', 'http://other.example'])
