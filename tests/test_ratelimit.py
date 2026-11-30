"""rate limiting on POST /api/refund-requests: per IP, global per minute and per day, and fail closed."""
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from tests.fakes import FixedPlanner, pin_for

DAY = 1_800_000_000 - 1_800_000_000 % 86400
T0 = DAY + 1000                                  # 40 seconds into a minute, well inside the day


def form():
    return {'customer_id': 'C-1', 'transaction_id': 'T-1002', 'amount': '5.00', 'reason': 'damaged',
            'pin': pin_for('C-1')}


@pytest.fixture
def env(isolated_paths, monkeypatch):
    monkeypatch.setenv('TRUSTISSUES_CONTROL_DB', str(isolated_paths / 'controls.db'))
    monkeypatch.delenv('TRUSTISSUES_CASEWORK_DB', raising=False)
    monkeypatch.delenv('VERCEL', raising=False)
    from app import casework, ratelimit
    from app.controls import gate
    import app.main as main
    for reset in (gate._reset_for_tests, casework._reset_for_tests, ratelimit._reset_for_tests):
        reset()
    # small limits so the tests stay quick. the real ones are checked in test_real_limits
    monkeypatch.setattr(ratelimit, 'PER_IP', (60, 3))
    monkeypatch.setattr(ratelimit, 'PER_IP_DAY', (86400, 6))
    monkeypatch.setattr(ratelimit, 'GLOBAL', (('global:minute', 60, 5), ('global:day', 86400, 8)))
    clock = [T0]
    monkeypatch.setattr(ratelimit, '_now', lambda: clock[0])
    monkeypatch.setattr(main, 'LOG_DIR', str(isolated_paths))
    planner = FixedPlanner()
    monkeypatch.setattr(main.orchestrator, 'planner', planner)
    yield TestClient(main.app), planner, clock, ratelimit
    for reset in (gate._reset_for_tests, casework._reset_for_tests, ratelimit._reset_for_tests):
        reset()


def post(client, ip=None, **headers):
    if ip:
        headers['x-real-ip'] = ip
    return client.post('/api/refund-requests', json=form(), headers=headers)


def events(action):
    from app.monitoring.audit import get_audit_log
    return get_audit_log().read(action=action)


def test_real_limits():
    from app import ratelimit
    assert ratelimit.PER_IP == (60, 30)
    assert ratelimit.PER_IP_DAY == (86400, 400)
    assert ratelimit.PER_IP_DAY[1] * 5 <= ratelimit.GLOBAL[1][2]      # one IP gets at most a fifth of the day
    assert ratelimit.GLOBAL == (('global:minute', 60, 120), ('global:day', 86400, 2000))


def test_per_ip_limit_with_retry_after(env, monkeypatch):
    client, _, _, _ = env
    monkeypatch.setenv('VERCEL', '1')
    assert [post(client, '203.0.113.7').status_code for _ in range(3)] == [200, 200, 200]
    r = post(client, '203.0.113.7')
    assert r.status_code == 429
    assert r.headers['retry-after'] == '20'                         # 40 seconds into the minute
    assert r.json() == {'detail': 'Too many requests. Please try again in 20 seconds.'}
    assert r.headers['x-content-type-options'] == 'nosniff'         # security headers still on
    assert post(client, '198.51.100.1').status_code == 200          # other people are fine


def test_new_minute_resets_the_ip_limit(env, monkeypatch):
    client, _, clock, _ = env
    monkeypatch.setenv('VERCEL', '1')
    for _ in range(4):
        post(client, '203.0.113.7')
    clock[0] += 20
    assert post(client, '203.0.113.7').status_code == 200


def test_rotating_ips_still_hits_the_global_minute_limit(env, monkeypatch):
    client, _, _, _ = env
    monkeypatch.setenv('VERCEL', '1')
    codes = [post(client, '203.0.113.%d' % i).status_code for i in range(1, 8)]
    assert codes == [200] * 5 + [429, 429]
    [e] = events('rate_limited')
    assert e['limit'] == 'global:minute'


def test_global_day_limit(env, monkeypatch):
    client, _, clock, _ = env
    monkeypatch.setenv('VERCEL', '1')
    codes = []
    for i in range(10):
        clock[0] = T0 + 60 * i                                       # a new minute each time
        codes.append(post(client, '203.0.113.%d' % i).status_code)
    assert codes == [200] * 8 + [429, 429]
    r = post(client, '198.51.100.1')
    assert int(r.headers['retry-after']) > 80000                     # back tomorrow
    assert events('rate_limited')[0]['limit'] == 'global:day'


def test_blocked_ip_does_not_use_up_the_global_budget(env, monkeypatch):
    client, _, _, _ = env
    monkeypatch.setenv('VERCEL', '1')
    for _ in range(10):
        post(client, '203.0.113.7')                                  # 3 allowed, 7 blocked per IP
    assert post(client, '198.51.100.1').status_code == 200           # global has 2 left, not 0


def test_invalid_forms_do_not_use_up_the_shared_budget(env, monkeypatch):
    """RT-40: they still count against the sender's IP, but not against everyone else."""
    client, _, _, _ = env
    monkeypatch.setenv('VERCEL', '1')
    for i in range(4):                                               # 12 junk forms from 4 IPs, global allows 5 a minute
        codes = [client.post('/api/refund-requests', json={}, headers={'x-real-ip': '203.0.113.%d' % i}).status_code
                 for _ in range(4)]
        assert codes == [422, 422, 422, 429]
    assert post(client, '198.51.100.1').status_code == 200


def test_per_ip_day_limit(env, monkeypatch):
    client, _, clock, _ = env
    monkeypatch.setenv('VERCEL', '1')
    codes = []
    for minute in range(3):                                          # 3 a minute is fine, the day allows 6
        clock[0] = T0 + 60 * minute
        codes += [post(client, '203.0.113.7').status_code for _ in range(3)]
    assert codes == [200] * 6 + [429] * 3
    clock[0] = T0 + 180                                              # a fresh minute, so only the day limit is in play
    r = post(client, '203.0.113.7')
    assert int(r.headers['retry-after']) > 80000                     # back tomorrow
    [e] = events('rate_limited')
    assert (e['client'], e['limit'], e['max_requests']) == ('ip:203.0.113.7', 'ip:day', 6)
    assert post(client, '198.51.100.1').status_code == 200           # everyone else is fine


def test_one_ip_cannot_use_up_the_daily_budget(env, monkeypatch):
    """RT-39: one IP keeps going at its per-minute limit all day, someone else still gets in."""
    client, _, clock, _ = env
    monkeypatch.setenv('VERCEL', '1')
    accepted = 0
    for minute in range(60):
        clock[0] = T0 + 60 * minute
        accepted += sum(post(client, '203.0.113.7').status_code == 200 for _ in range(3))
    assert accepted == 6                                             # its own day cap, not the global 8
    assert post(client, '198.51.100.1').status_code == 200


def test_invalid_forms_count_toward_the_ip_day_limit(env, monkeypatch):
    client, _, clock, _ = env
    monkeypatch.setenv('VERCEL', '1')
    for minute in range(2):
        clock[0] = T0 + 60 * minute
        for _ in range(3):
            client.post('/api/refund-requests', json={}, headers={'x-real-ip': '203.0.113.7'})
    clock[0] = T0 + 120
    assert post(client, '203.0.113.7').status_code == 429            # 6 junk forms used the day
    assert post(client, '198.51.100.1').status_code == 200           # and none of the shared budget


def test_spoofed_headers_are_ignored_locally(env):
    client, _, _, _ = env
    codes = [post(client, None, **{'X-Forwarded-For': '10.0.0.%d' % i, 'X-Real-IP': '10.1.0.%d' % i}).status_code
             for i in range(4)]
    assert codes == [200, 200, 200, 429]


def _request(headers=(), client=('10.0.0.5', 50000)):
    return Request({'type': 'http', 'method': 'POST', 'path': '/', 'client': client,
                    'headers': [(k.lower().encode(), v.encode()) for k, v in headers]})


def test_client_key_locally_is_the_direct_connection(monkeypatch):
    from app.ratelimit import client_key
    monkeypatch.delenv('VERCEL', raising=False)
    spoof = [('X-Forwarded-For', '1.2.3.4'), ('X-Real-IP', '1.2.3.4'), ('X-Vercel-Forwarded-For', '1.2.3.4')]
    assert client_key(_request(spoof)) == 'ip:10.0.0.5'
    assert client_key(_request(client=None)) == 'ip:unknown'


@pytest.mark.parametrize('value,key', [
    ('203.0.113.7', 'ip:203.0.113.7'),
    (' 203.0.113.7 ', 'ip:203.0.113.7'),
    ('203.0.113.7, 10.0.0.1', 'ip:unknown'),                         # a list is not one clean ip
    ('', 'ip:unknown'),
    ('not-an-ip', 'ip:unknown'),
    ('2001:db8:1:2::1', 'ip6:2001:db8:1:2::/64'),
    ('2001:db8:1:2:ffff::9', 'ip6:2001:db8:1:2::/64'),               # same /64, same bucket
    ('::ffff:203.0.113.7', 'ip:203.0.113.7'),
])
def test_client_key_on_vercel(monkeypatch, value, key):
    from app.ratelimit import client_key
    monkeypatch.setenv('VERCEL', '1')
    # the direct connection on vercel is vercel's own proxy, so it never counts
    assert client_key(_request([('x-real-ip', value), ('x-forwarded-for', '9.9.9.9')])) == key


def test_blocked_requests_never_reach_the_planner(env, monkeypatch):
    client, planner, _, _ = env
    monkeypatch.setenv('VERCEL', '1')
    for _ in range(6):
        post(client, '203.0.113.7')
    # 3 got through: the first is approved and planned, the two replays are denied before the planner (RT-41).
    # the 3 blocked ones never got a case at all
    assert len(planner.calls) == 1
    from app.casework import get_casework_store
    assert len(get_casework_store().queue()) == 3


def test_rate_limited_is_logged_once_per_bucket_per_window(env, monkeypatch):
    client, _, clock, _ = env
    monkeypatch.setenv('VERCEL', '1')
    for _ in range(6):
        post(client, '203.0.113.7')
    [e] = events('rate_limited')
    assert (e['client'], e['limit'], e['max_requests']) == ('ip:203.0.113.7', 'ip', 3)
    clock[0] += 60
    for _ in range(5):
        post(client, '203.0.113.7')
    assert len(events('rate_limited')) == 2


def test_old_counters_are_cleaned_up_when_a_new_minute_starts(env):
    client, _, clock, ratelimit = env
    store = ratelimit.get_rate_store()
    store.hit('ip:203.0.113.7', T0 - 7200)                           # minute row from 2 hours ago
    store.hit('global:day', DAY - 3 * 86400)                         # day row from 3 days ago
    store.hit('global:day', DAY - 86400)                             # yesterday, kept
    store.hit('ip:203.0.113.7:day', DAY - 3 * 86400)                 # an ip's day row from 3 days ago
    store.hit('ip:203.0.113.7:day', DAY - 86400)                     # and from yesterday, kept past the hourly sweep
    post(client)
    rows = {r[0:2] for r in store.conn.execute('SELECT bucket, window_start FROM rate_counters').fetchall()}
    assert ('ip:203.0.113.7', T0 - 7200) not in rows
    assert ('global:day', DAY - 3 * 86400) not in rows
    assert ('global:day', DAY - 86400) in rows
    assert ('ip:203.0.113.7:day', DAY - 3 * 86400) not in rows
    assert ('ip:203.0.113.7:day', DAY - 86400) in rows


def test_store_down_fails_closed(env, monkeypatch):
    client, planner, _, ratelimit = env

    class Broken:
        def hit(self, *a):
            raise sqlite3.OperationalError('database is locked')

    monkeypatch.setattr(ratelimit, 'get_rate_store', lambda: Broken())
    r = post(client)
    assert r.status_code == 503 and r.json() == {'detail': 'try again later'}
    assert planner.calls == []
    assert events('rate_limit_unavailable')[0]['error'] == 'OperationalError'


# ---------------------------------------------------------------- RT-44: failed admin tokens
ADMIN_TOKEN = 'ratelimit-admin-token-0123456789'


@pytest.fixture
def admin_env(env, monkeypatch):
    client, planner, clock, ratelimit = env
    monkeypatch.setenv('TRUSTISSUES_ADMIN_TOKEN', ADMIN_TOKEN)
    monkeypatch.setenv('VERCEL', '1')
    monkeypatch.setattr(ratelimit, 'ADMIN_FAILS', (900, 3))
    return client, clock, ratelimit


def admin_get(client, path, ip, token='wrong-token-wrong-token'):
    return client.get(path, headers={'X-Admin-Token': token, 'x-real-ip': ip})


def test_real_admin_limits():
    from app import ratelimit
    assert ratelimit.ADMIN_FAILS == (900, 30) and ratelimit.ADMIN_LOCK_SECONDS == 3600


def test_too_many_failed_tokens_lock_the_ip_out(admin_env):
    client, _, _ = admin_env
    codes = [admin_get(client, '/admin/audit', '203.0.113.9').status_code for _ in range(4)]
    assert codes == [403] * 4                                        # the 4th goes over the limit and starts the lock
    r = admin_get(client, '/admin/audit', '203.0.113.9')                # another guess, now locked
    assert r.status_code == 429 and int(r.headers['retry-after']) == 3600
    assert r.headers['x-content-type-options'] == 'nosniff'
    assert admin_get(client, '/admin/audit', '198.51.100.2', ADMIN_TOKEN).status_code == 200   # other IPs are fine
    [e] = events('admin_locked_out')
    assert e['client'] == 'ip:203.0.113.9'


def test_failures_on_blake_and_vaishnavi_routes_count_together(admin_env):
    client, _, _ = admin_env
    for path in ('/admin/audit', '/admin/policies', '/logs', '/admin/escalations'):
        assert admin_get(client, path, '203.0.113.9').status_code == 403
    assert admin_get(client, '/admin/detections', '203.0.113.9').status_code == 429


def test_lock_ends_after_an_hour(admin_env):
    client, clock, _ = admin_env
    for _ in range(4):
        admin_get(client, '/admin/audit', '203.0.113.9')
    clock[0] += 3599
    assert admin_get(client, '/admin/audit', '203.0.113.9').status_code == 429
    clock[0] += 2
    assert admin_get(client, '/admin/audit', '203.0.113.9').status_code == 403      # guessing again is allowed again


def test_a_few_typos_do_not_lock_anyone_out(admin_env):
    client, _, _ = admin_env
    for _ in range(3):
        admin_get(client, '/admin/audit', '203.0.113.9')
    assert admin_get(client, '/admin/audit', '203.0.113.9', ADMIN_TOKEN).status_code == 200
    assert events('admin_locked_out') == []


def test_refund_route_is_not_an_admin_route(admin_env):
    from app.ratelimit import is_admin_path
    assert not is_admin_path('/api/refund-requests') and not is_admin_path('/administrator')
    assert is_admin_path('/admin') and is_admin_path('/admin/kill-switch') and is_admin_path('/tests/rt-01')


def test_admin_routes_fail_closed_when_the_counters_are_down(admin_env, monkeypatch):
    client, _, ratelimit = admin_env

    class Broken:
        def latest(self, *a):
            raise sqlite3.OperationalError('database is locked')

    monkeypatch.setattr(ratelimit, 'get_rate_store', lambda: Broken())
    r = admin_get(client, '/admin/audit', '203.0.113.9')                # wrong token: can't tell if locked, so no
    assert r.status_code == 503 and r.json() == {'detail': 'try again later'}
    r = client.get('/admin/audit', headers={'x-real-ip': '203.0.113.9'})  # no token at all, same
    assert r.status_code == 503
    assert admin_get(client, '/admin/audit', '203.0.113.9', ADMIN_TOKEN).status_code == 200   # the real admin gets in


# ---------------------------------------------------------------- RT-52: a crafted Host header can't dodge the lockout
@pytest.mark.parametrize('host', ['testserver/x?a=', 'evil.example/not-admin?q=', 'testserver/admin-not#'])
def test_crafted_host_header_still_counts_toward_the_lockout(admin_env, host):
    client, _, _ = admin_env
    # on starlette 0.27 these hosts change request.url.path (to /x and so on) while the router still serves /admin/audit
    codes = [client.get('/admin/audit', headers={'X-Admin-Token': 'wrong-token-wrong-token', 'x-real-ip': '203.0.113.9',
                                                 'host': host}).status_code for _ in range(4)]
    assert codes == [403] * 4
    locked = client.get('/admin/audit', headers={'X-Admin-Token': 'wrong-token-wrong-token', 'x-real-ip': '203.0.113.9',
                                                 'host': host})
    assert locked.status_code == 429
    assert events('admin_locked_out')[0]['client'] == 'ip:203.0.113.9'


# ---------------------------------------------------------------- the real admin is never locked out
def _lock_out(client, ip='203.0.113.9'):
    for _ in range(4):                                               # the fixture's limit is 3
        admin_get(client, '/admin/audit', ip)
    assert admin_get(client, '/admin/audit', ip).status_code == 429


def test_locked_ip_with_the_right_token_can_still_use_the_kill_switch(admin_env):
    client, _, _ = admin_env
    _lock_out(client)
    r = client.post('/admin/kill-switch', json={'engaged': True, 'reason': 'someone is guessing'},
                    headers={'X-Admin-Token': ADMIN_TOKEN, 'x-real-ip': '203.0.113.9'})
    assert r.status_code == 200
    from app.controls import gate
    assert gate.is_revoked()
    assert admin_get(client, '/admin/audit', '203.0.113.9', ADMIN_TOKEN).status_code == 200


@pytest.mark.parametrize('headers', [{'X-Admin-Token': 'wrong-token-wrong-token'}, {'X-Admin-Token': ''}, {},
                                     {'X-Admin-Token': ADMIN_TOKEN[:-1]}, {'X-Admin-Token': ADMIN_TOKEN + ' '}])
def test_locked_ip_without_the_right_token_still_gets_429(admin_env, headers):
    client, _, _ = admin_env
    _lock_out(client)
    r = client.post('/admin/kill-switch', json={'engaged': False, 'reason': 'x'},
                    headers={**headers, 'x-real-ip': '203.0.113.9'})
    assert r.status_code == 429


def test_the_right_token_during_a_lock_is_not_a_failure_and_does_not_extend_it(admin_env):
    client, clock, ratelimit = admin_env
    _lock_out(client)
    store = ratelimit.get_rate_store()
    fails_before = store.latest('adminfail:ip:203.0.113.9')
    hits_before = store.conn.execute("SELECT hits FROM rate_counters WHERE bucket = 'adminfail:ip:203.0.113.9'"
                                     ).fetchall()
    lock_until = store.latest('adminlock:ip:203.0.113.9')
    for _ in range(5):
        assert admin_get(client, '/admin/audit', '203.0.113.9', ADMIN_TOKEN).status_code == 200
    assert store.conn.execute("SELECT hits FROM rate_counters WHERE bucket = 'adminfail:ip:203.0.113.9'"
                              ).fetchall() == hits_before
    assert store.latest('adminfail:ip:203.0.113.9') == fails_before
    assert store.latest('adminlock:ip:203.0.113.9') == lock_until   # same end time, not pushed back
    assert len(events('admin_locked_out')) == 1
    clock[0] += 3601
    assert admin_get(client, '/admin/audit', '203.0.113.9').status_code == 403      # and it still ends on time


def test_bypass_is_logged_only_when_a_lock_was_actually_skipped(admin_env):
    client, _, _ = admin_env
    assert admin_get(client, '/admin/audit', '203.0.113.9', ADMIN_TOKEN).status_code == 200   # not locked yet
    assert events('admin_lock_bypassed') == []
    _lock_out(client)
    assert events('admin_lock_bypassed') == []                       # wrong tokens never bypass
    admin_get(client, '/admin/audit', '203.0.113.9', ADMIN_TOKEN)
    [e] = events('admin_lock_bypassed')
    assert e['client'] == 'ip:203.0.113.9' and 0 < e['lock_seconds_left'] <= 3600 and e['severity'] == 'high'
    assert ADMIN_TOKEN not in json.dumps(e)                          # never the token


def test_thirty_failures_still_lock_with_the_real_limit(env, monkeypatch):
    client, _, _, ratelimit = env
    monkeypatch.setenv('TRUSTISSUES_ADMIN_TOKEN', ADMIN_TOKEN)
    monkeypatch.setenv('VERCEL', '1')
    assert ratelimit.ADMIN_FAILS == (900, 30)
    codes = [admin_get(client, '/admin/audit', '203.0.113.9').status_code for _ in range(31)]
    assert codes == [403] * 31                                       # the 31st goes over 30 and starts the lock
    assert admin_get(client, '/admin/audit', '203.0.113.9').status_code == 429
    assert admin_get(client, '/admin/audit', '203.0.113.9', ADMIN_TOKEN).status_code == 200
