import json
import threading

from app.monitoring.audit import AuditLog, redact, log_event, get_audit_log


def lines(log):
    with open(log.path) as fh:
        return [json.loads(x) for x in fh if x.strip()]


def test_chain_verifies_and_keeps_starter_fields(audit):
    for i in range(5):
        audit.log('agent', 'step', case_id='CASE-1', step=i)
    rep = audit.verify()
    assert rep['ok'] and rep['chained'] == 5
    e = lines(audit)[0]
    assert {'timestamp', 'actor', 'action', 'seq', 'event_id', 'severity', 'prev_hash', 'hash'} <= set(e)


def test_edit_delete_and_reorder_are_detected(audit):
    for i in range(4):
        audit.log('agent', 'step', n=i)
    raw = open(audit.path).read().splitlines()

    edited = list(raw)
    e = json.loads(edited[1]); e['n'] = 99; edited[1] = json.dumps(e)
    open(audit.path, 'w').write('\n'.join(edited) + '\n')
    assert audit.verify()['problem'] == 'content changed after it was written'

    open(audit.path, 'w').write('\n'.join(raw[:1] + raw[2:]) + '\n')
    assert not audit.verify()['ok']

    open(audit.path, 'w').write('\n'.join([raw[1], raw[0]] + raw[2:]) + '\n')
    assert not audit.verify()['ok']


def test_legacy_starter_lines_allowed_only_before_chain(audit):
    legacy = json.dumps({'timestamp': 't', 'actor': 'agent', 'action': 'plan_and_simulate'})
    open(audit.path, 'w').write(legacy + '\n')
    audit.log('agent', 'step')
    assert audit.verify()['ok'] and audit.verify()['legacy_unchained'] == 1
    with open(audit.path, 'a') as fh:          # an attacker appending a raw, unchained line
        fh.write(json.dumps({'timestamp': 't', 'actor': 'admin', 'action': 'kill_switch', 'engaged': False}) + '\n')
    assert audit.verify()['problem'] == 'unchained line after chain start'


def test_newline_json_cannot_forge_entry(audit, payloads):
    audit.log('agent', 'plan_and_simulate', task=payloads['form_free_text']['log_forge'])
    entries = lines(audit)
    assert len(entries) == 1 and entries[0]['actor'] == 'agent'


def test_redaction_masks_accounts_emails_and_secrets(audit):
    e = audit.log('agent', 'x', note='acct 000111222333 card 4111 1111 1111 1111 mail c1.customer@shop.example.test',
                  api_key='sk-live-abc', nested={'account_no': '000444555666'}, amount_cents=25000, txn='T-1001')
    blob = open(audit.path).read()
    assert '000111222333' not in blob and '4111 1111' not in blob and 'c1.customer@' not in blob
    assert '***2333' in blob and 'shop.example.test' in blob          # last4 and domain kept for investigators
    assert e['api_key'] == '<REDACTED>' and e['nested']['account_no'] == '<REDACTED>'
    assert e['amount_cents'] == 25000 and e['txn'] == 'T-1001'


def test_reserved_fields_cannot_be_overridden(audit):
    e = audit.log('agent', 'x', hash='0' * 64, seq=1, actor_detail='ok')
    assert e['seq'] == 1 and e['hash'] != '0' * 64 and audit.verify()['ok']


def test_concurrent_writers_keep_chain_valid(audit):
    other = AuditLog(audit.path)             # second instance, as if from another module

    def work(log, n):
        for i in range(n):
            log.log('t', 'x', i=i)
    ts = [threading.Thread(target=work, args=(audit if k % 2 else other, 25)) for k in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    rep = audit.verify()
    assert rep['ok'] and rep['chained'] == 100


def test_read_filters(audit):
    audit.log('a', 'one', case_id='C1')
    audit.log('a', 'two', case_id='C2', severity='high')
    assert [e['action'] for e in audit.read(case_id='C2')] == ['two']
    assert [e['action'] for e in audit.read(min_severity='medium')] == ['two']
    assert len(audit.read(action={'one', 'two'})) == 2


def test_module_shortcut_follows_env(isolated_paths):
    log_event('svc', 'hello')
    assert get_audit_log().read()[0]['action'] == 'hello'


def test_redact_handles_odd_types():
    assert redact({'a': (1, 2), 'b': None, 'c': object.__name__})['a'] == [1, 2]


def test_unreachable_postgres_falls_back_to_the_file(isolated_paths, monkeypatch):
    """If the database is down the request must still be logged somewhere, and the log must say why."""
    from app.monitoring import audit
    monkeypatch.delenv('TRUSTISSUES_EVENT_LOG', raising=False)
    monkeypatch.setenv('DATABASE_URL', 'postgresql://nobody@127.0.0.1:1/none')
    monkeypatch.setenv('TRUSTISSUES_LOG_DIR', str(isolated_paths))
    audit._default = None
    try:
        log = audit.get_audit_log()
        log.log('detector', 'attack_detected', severity='high')
        assert not getattr(log, 'is_postgres', False)
        assert log.path == str(isolated_paths / 'events.jsonl')
        assert [e['action'] for e in log.read()] == ['event_log_store_unavailable', 'attack_detected']
        assert audit.get_audit_log() is log             # not retried on every call
    finally:
        audit._default = None


def test_windows_lock_path(audit, monkeypatch):
    """Windows has no fcntl. The writer must still take a cross-process lock (msvcrt.locking) around each append."""
    from app.monitoring import audit as mod
    calls = []

    class FakeMsvcrt:
        LK_LOCK, LK_UNLCK = 1, 0

        @staticmethod
        def locking(fd, mode, n):
            calls.append(mode)

    monkeypatch.setattr(mod, 'fcntl', None)
    monkeypatch.setattr(mod, 'msvcrt', FakeMsvcrt)
    audit.log('test', 'one')
    audit.log('test', 'two')
    assert calls == [1, 0, 1, 0]
    assert audit.verify()['ok'] and audit.verify()['chained'] == 2


def test_event_log_target_order(monkeypatch, tmp_path):
    from app.monitoring.audit import event_log_target
    db = 'postgresql://u@db.example/x'
    path = str(tmp_path / 'events.jsonl')
    monkeypatch.setenv('TRUSTISSUES_EVENT_LOG', path)
    monkeypatch.delenv('DATABASE_URL', raising=False)
    monkeypatch.delenv('VERCEL', raising=False)
    assert event_log_target() == ('file', path)
    monkeypatch.setenv('DATABASE_URL', db)
    assert event_log_target() == ('file', path)                 # locally an explicit file still wins
    monkeypatch.setenv('VERCEL', '1')
    assert event_log_target() == ('postgres', db)               # on Vercel a /tmp file would be lost
    monkeypatch.delenv('TRUSTISSUES_EVENT_LOG')
    assert event_log_target() == ('postgres', db)
    monkeypatch.delenv('DATABASE_URL')
    monkeypatch.setenv('TRUSTISSUES_EVENT_LOG', path)
    assert event_log_target() == ('file', path)                 # Vercel without a database: nothing better


# ------------------------------------------------------------------ signed checkpoints
KEY = 'checkpoint-key-0123456789abcdef'


def _rewrite(path, keep):
    """Someone with write access rewrites the log and re-hashes it, so the chain alone looks fine."""
    from app.monitoring.audit import GENESIS, _entry_hash
    rows = [json.loads(l) for l in open(path)][:keep]
    prev, out = GENESIS, []
    for r in rows:
        r['prev_hash'] = prev
        r['hash'] = _entry_hash(prev, r)
        prev = r['hash']
        out.append(json.dumps(r))
    with open(path, 'w') as fh:
        fh.write('\n'.join(out) + '\n')


def test_rows_cut_from_the_end_fail_against_a_checkpoint(audit, monkeypatch):
    monkeypatch.setenv('TRUSTISSUES_AUDIT_ANCHOR_KEY', KEY)
    for i in range(5):
        audit.log('test', 'step', n=i)
    first = audit.verify()
    assert first['ok'] and first['checkpoints'] == 1          # verify signed the head
    lines = open(audit.path).read().splitlines()
    with open(audit.path, 'w') as fh:
        fh.write('\n'.join(lines[:3]) + '\n')                 # the chain of the first 3 is still valid
    report = audit.verify()
    assert not report['ok'] and report['problem'] == 'rows removed after a signed checkpoint'


def test_a_rewritten_history_fails_against_a_checkpoint(audit, monkeypatch):
    monkeypatch.setenv('TRUSTISSUES_AUDIT_ANCHOR_KEY', KEY)
    for i in range(4):
        audit.log('detector', 'attack_detected', severity='high', n=i)
    assert audit.verify()['ok']
    rows = [json.loads(l) for l in open(audit.path)]
    rows[1]['severity'] = 'info'                              # hide a detection, then re-hash everything
    with open(audit.path, 'w') as fh:
        fh.write('\n'.join(json.dumps(r) for r in rows) + '\n')
    _rewrite(audit.path, 4)
    report = audit.verify()
    assert not report['ok'] and report['problem'] == 'history rewritten before a signed checkpoint'


def test_a_forged_checkpoint_is_detected(audit, monkeypatch):
    monkeypatch.setenv('TRUSTISSUES_AUDIT_ANCHOR_KEY', KEY)
    audit.log('test', 'one')
    audit.verify()
    a = json.loads(open(audit.anchor_path).read())
    a['hash'] = '0' * 64
    open(audit.anchor_path, 'w').write(json.dumps(a) + '\n')
    assert audit.verify()['problem'].startswith('checkpoint signature invalid')


def test_checkpoints_are_written_as_the_log_grows(audit, monkeypatch):
    from app.monitoring.audit import ANCHOR_EVERY
    monkeypatch.setenv('TRUSTISSUES_AUDIT_ANCHOR_KEY', KEY)
    for i in range(ANCHOR_EVERY):
        audit.log('test', 'step', n=i)
    assert len(open(audit.anchor_path).read().splitlines()) == 1
    assert audit.verify()['ok']


def test_without_a_key_verify_works_as_before(audit, monkeypatch):
    monkeypatch.delenv('TRUSTISSUES_AUDIT_ANCHOR_KEY', raising=False)
    monkeypatch.delenv('TRUSTISSUES_ADMIN_TOKEN', raising=False)
    audit.log('test', 'one')
    r = audit.verify()
    assert r['ok'] and r['checkpoints'] is None


def test_file_quick_verify_is_a_full_verify(audit):
    audit.log('test', 'one')
    r = audit.verify(quick=True)
    assert r['ok'] and r['mode'] == 'full'
