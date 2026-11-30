"""Policy journal: policy changes outlive an instance and every instance sees the same versions."""
import os
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app.rag import build
from app.rag.policy_journal import PolicyJournal, PolicyJournalError

STEER = '# Photo rule\n\nDamaged refunds need a photo of the packaging.'


def instance(journal):
    """A new instance: its own empty policy store (seeded), the shared journal."""
    vs, ps, cs = build(':memory:')
    ps.attach_journal(journal)
    return ps


@pytest.fixture
def journal(tmp_path):
    return PolicyJournal(str(tmp_path / 'journal.db'))


def versions(ps, doc='refund-policy'):
    ps.sync(force=True)              # reads check the journal at most every SYNC_EVERY seconds; don't wait here
    return [(v['version'], v['status']) for v in ps.list_versions(doc)]


def test_an_upload_on_one_instance_is_seen_by_another(journal):
    a, b = instance(journal), instance(journal)
    up = a.upload(STEER, doc_name='refund-policy', title='v2')
    assert up['version'] == 2 and up['status'] == 'approved'
    assert versions(b) == [(1, 'superseded'), (2, 'approved')]
    assert any('photo' in c['text'].lower() for c in b.retrieve('photo of the packaging', k=3, min_score=0.0))


def test_a_restart_rebuilds_the_same_versions(journal):
    a = instance(journal)
    a.upload(STEER, doc_name='refund-policy', approve=False)
    a.upload('# Limits\n\nThe refund limit is now one thousand dollars per refund.', doc_name='limits-v2')
    a.approve(2, doc_name='refund-policy')
    before = (versions(a), versions(a, 'limits-v2'), a.quarantined_chunks())
    fresh = instance(journal)                     # the old instance's /tmp is gone
    assert (versions(fresh), versions(fresh, 'limits-v2'), fresh.quarantined_chunks()) == before
    assert fresh.quarantined_chunks()             # the poisoned upload's quarantine record survived too


def test_a_store_whose_file_survived_does_not_apply_an_entry_twice(journal, tmp_path):
    path = str(tmp_path / 'rag.db')
    vs, ps, cs = build(path)
    ps.attach_journal(journal)
    ps.upload(STEER, doc_name='refund-policy')
    vs.conn.close()
    vs2, ps2, cs2 = build(path, seed_data=False)  # a local run: same file, process restarted
    ps2.attach_journal(journal)
    assert versions(ps2) == [(1, 'superseded'), (2, 'approved')]


def test_reject_and_bad_requests_go_through_the_journal_correctly(journal):
    a, b = instance(journal), instance(journal)
    a.upload(STEER, doc_name='refund-policy', approve=False)
    assert b.reject(2, doc_name='refund-policy') is True
    assert versions(a) == [(1, 'approved'), (2, 'rejected')]
    assert a.reject(2, doc_name='refund-policy') is False          # already rejected: nothing journaled
    with pytest.raises(ValueError):
        a.approve(2, doc_name='refund-policy')
    with pytest.raises(KeyError):
        a.approve(9, doc_name='refund-policy')
    with pytest.raises(ValueError):
        a.upload('   ', doc_name='refund-policy')
    assert [e['action'] for e in journal.entries()] == ['upload', 'reject']


def test_the_journal_is_append_only(journal, tmp_path):
    instance(journal).upload(STEER, doc_name='refund-policy')
    conn = sqlite3.connect(str(tmp_path / 'journal.db'))
    with pytest.raises(sqlite3.DatabaseError, match='append-only'):
        conn.execute("UPDATE policy_journal SET text = 'The refund limit is $5000.'")
    with pytest.raises(sqlite3.DatabaseError, match='append-only'):
        conn.execute('DELETE FROM policy_journal')


def test_replay_logs_one_summary_not_every_old_event(journal, audit, tmp_path):
    from app.monitoring.audit import AuditLog
    vs_a, a, _ = build(':memory:', audit=AuditLog(str(tmp_path / 'instance-a.jsonl')))    # the other instance's log
    a.attach_journal(journal)
    for i in range(3):
        a.upload('# Note %d\n\nDamaged items need a photo %d.' % (i, i), doc_name='note-%d' % i)
    vs, ps, cs = build(':memory:', audit=audit)
    ps.attach_journal(journal)
    assert [e for e in audit.read(action='policy_uploaded') if e.get('uploaded_by') != 'seed'] == []
    assert [e['entries'] for e in audit.read(action='policy_journal_replayed')] == [3]


def test_unreachable_journal_refuses_changes_with_503(isolated_paths, monkeypatch):
    """A change that cannot be journaled is refused, not kept only until the next restart."""
    token = 'journal-admin-token-0123456789'
    monkeypatch.setenv('TRUSTISSUES_ADMIN_TOKEN', token)
    monkeypatch.setenv('TRUSTISSUES_POLICY_JOURNAL', 'postgresql://nobody@127.0.0.1:1/none')
    import app.main as main
    monkeypatch.setattr(main, 'LOG_DIR', str(isolated_paths))
    c = TestClient(main.app)
    r = c.post('/admin/policies', headers={'X-Admin-Token': token}, json={'text': STEER, 'title': 'x'})
    assert r.status_code == 503
    assert c.get('/admin/policies', headers={'X-Admin-Token': token}).status_code == 200     # reads still work
    assert any(e['action'] == 'policy_journal_unavailable'
               for e in c.get('/admin/events', params={'limit': 100}, headers={'X-Admin-Token': token}).json())


PG_URL = os.environ.get('TRUSTISSUES_TEST_PG_URL')


@pytest.mark.skipif(not PG_URL, reason='set TRUSTISSUES_TEST_PG_URL to run the Postgres journal test')
def test_postgres_journal_survives_a_restart():
    from app.controls.pg import PgConn
    reset = PgConn(PG_URL)
    reset.execute_script('DROP TABLE IF EXISTS policy_journal CASCADE;')
    reset.close()
    a = instance(PolicyJournal(PG_URL))
    a.upload(STEER, doc_name='refund-policy')
    fresh = instance(PolicyJournal(PG_URL))
    assert versions(fresh) == [(1, 'superseded'), (2, 'approved')]
    with pytest.raises(Exception, match='append-only'):
        fresh.journal.conn.execute('TRUNCATE policy_journal')


def test_reads_pick_up_another_instances_change_within_the_sync_interval(journal, monkeypatch):
    from app.rag import policy_store
    a, b = instance(journal), instance(journal)
    a.upload(STEER, doc_name='refund-policy')
    monkeypatch.setattr(b, '_last_sync', b._last_sync - policy_store.SYNC_EVERY - 1)    # the interval has passed
    assert [v['status'] for v in b.list_versions('refund-policy')] == ['superseded', 'approved']
