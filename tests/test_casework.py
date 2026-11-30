"""case queue, mailbox and decision records. runs on sqlite, and on postgres too when TRUSTISSUES_TEST_PG_URL is set."""
import os
import sqlite3
import uuid

import pytest

from app.casework.store import CaseworkStore, db_path

PG_URL = os.environ.get('TRUSTISSUES_TEST_PG_URL')


@pytest.fixture(params=['sqlite'] + (['postgres'] if PG_URL else []))
def store(request, tmp_path):
    s = CaseworkStore(str(tmp_path / 'casework.db') if request.param == 'sqlite' else PG_URL)
    yield s
    s.close()


def _case():
    # postgres keeps rows between runs and the tables are append-only, so every test uses fresh ids
    return 'case-' + uuid.uuid4().hex[:12]


def _write_refused():
    import app.controls.pg as pg
    return (sqlite3.Error,) + ((pg.psycopg.Error,) if pg.psycopg is not None else ())


def test_enqueue_is_once_per_case(store):
    cid = _case()
    assert store.enqueue(cid, 'CASE-1', 'C-1', 'T-1002', 8000, 'damaged') is True
    assert store.enqueue(cid, 'CASE-1', 'C-1', 'T-1002', 8000, 'damaged') is False
    [row] = store.queue(cid)
    assert row['status'] == 'queued' and row['amount_cents'] == 8000


def test_one_email_of_each_kind_per_case(store):
    cid = _case()
    assert store.save_email(cid, 'acknowledgement', 'a@shop.example.test', 's', 'b').startswith('M-')
    assert store.save_email(cid, 'acknowledgement', 'a@shop.example.test', 's2', 'b2') is None
    assert store.save_email(cid, 'decision', 'a@shop.example.test', 's', 'b')
    assert [m['kind'] for m in store.mailbox(cid)] == ['acknowledgement', 'decision']


def test_decision_record_marks_the_queue_entry_decided(store):
    cid = _case()
    store.enqueue(cid, 'CASE-1', 'C-1', 'T-1002', 8000, 'damaged')
    assert store.record_decision(cid, 'D-1', 'approved', 'within limits', 'R11') is True
    assert store.record_decision(cid, 'D-2', 'denied', 'x', 'R10') is False      # first record wins
    assert store.decisions(cid)[0]['decision_id'] == 'D-1'
    assert store.queue(cid)[0]['status'] == 'decided'


def test_outcome_and_kind_are_checked_by_the_database(store):
    with pytest.raises(_write_refused()):
        store.record_decision(_case(), 'D-1', 'approved-by-ceo', 'x', None)
    with pytest.raises(_write_refused()):
        store.save_email(_case(), 'invoice', 'a@shop.example.test', 's', 'b')


@pytest.mark.parametrize('sql', ["UPDATE mailbox SET to_addr = 'x@evil.example' WHERE case_id = ?",
                                 'DELETE FROM mailbox WHERE case_id = ?',
                                 "UPDATE decision_records SET outcome = 'approved' WHERE case_id = ?",
                                 'DELETE FROM decision_records WHERE case_id = ?'])
def test_mailbox_and_decisions_are_append_only(store, sql):
    cid = _case()
    store.save_email(cid, 'acknowledgement', 'a@shop.example.test', 's', 'b')
    store.record_decision(cid, 'D-1', 'denied', 'x', None)
    with pytest.raises(_write_refused()):
        store._write(sql, (cid,))


def test_inbound_mail_is_filed_filtered_and_append_only(store):
    mid, ref = 'IM-' + uuid.uuid4().hex, 'D-' + uuid.uuid4().hex
    store.add_inbound(mid, 'a@shop.example.test', 's', 'b', 'matched', reference=ref, case_id=_case(), rule_ids=['X'])
    [row] = store.inbound(reference=ref)
    assert row['mail_id'] == mid and row['rule_ids'] == ['X'] and store.inbound('matched', ref) == [row]
    assert store.inbound('quarantined', ref) == []
    for sql in ("UPDATE inbound_mail SET status = 'unmatched' WHERE mail_id = ?", 'DELETE FROM inbound_mail WHERE mail_id = ?'):
        with pytest.raises(_write_refused()):
            store._write(sql, (mid,))
    with pytest.raises(_write_refused()):
        store.add_inbound('IM-' + uuid.uuid4().hex, 'a@shop.example.test', 's', 'b', 'trusted')


def test_find_reference_only_knows_queued_cases_and_reviews(store):
    cid, did = _case(), 'D-' + uuid.uuid4().hex
    store.enqueue(cid, 'CASE-1', 'C-1', 'T-1002', 8000, 'damaged')
    store.record_decision(cid, did, 'approved', 'within limits', 'R11')
    assert store.find_reference(did) == ('C-1', 'T-1002', cid)
    assert store.find_reference(cid) == ('C-1', 'T-1002', cid)
    rid = store.add_review('C-2', 'T-1003', 100, 'input quarantined', [], None)
    assert store.find_reference(rid) == ('C-2', 'T-1003', rid)
    unqueued = _case()
    store.record_decision(unqueued, 'D-' + uuid.uuid4().hex, 'denied', 'x', None)   # a denial with no queue entry
    assert store.find_reference(store.decisions(unqueued)[0]['decision_id']) is None
    assert store.find_reference('D-' + uuid.uuid4().hex) is None and store.find_reference('X-1') is None


def _document(store, data=b'\x89PNG\r\n\x1a\n\x00\xff binary', status='active'):
    fid = 'F-' + uuid.uuid4().hex
    store.add_document(fid, _case(), 'D-' + uuid.uuid4().hex, 'C-1', 'T-1002', 'a.png', 'image/png', data,
                       'sha', 'admin', status)
    return fid


def test_documents_keep_their_bytes_exactly(store):
    data = bytes(range(256)) * 4
    fid = _document(store, data)
    assert store.document_content(fid) == data
    [meta] = store.documents(file_id=fid)
    assert meta['size_bytes'] == 1024 and 'content' not in meta and meta['status'] == 'active'
    assert store.document_content('F-missing') is None


@pytest.mark.parametrize('sql', ["UPDATE case_documents SET name = 'evil.exe' WHERE file_id = ?",
                                 "UPDATE case_documents SET customer_id = 'C-2' WHERE file_id = ?",
                                 "UPDATE case_documents SET content = x'00' WHERE file_id = ?",
                                 'DELETE FROM case_documents WHERE file_id = ?'])
def test_documents_are_append_only(store, sql):
    fid = _document(store)
    with pytest.raises(_write_refused()):
        store._write(sql.replace("x'00'", "'00'") if store.pg else sql, (fid,))


def test_the_only_change_is_quarantine_once(store):
    fid = _document(store)
    assert store.mark_document_quarantined(fid) is True
    assert store.mark_document_quarantined(fid) is False
    with pytest.raises(_write_refused()):
        store._write("UPDATE case_documents SET status = 'active' WHERE file_id = ?", (fid,))
    assert store.documents(file_id=fid)[0]['status'] == 'quarantined'


def test_document_type_size_and_status_are_checked_by_the_database(store):
    with pytest.raises(_write_refused()):
        store.add_document('F-' + uuid.uuid4().hex, _case(), 'D-x', 'C-1', 'T-1002', 'a', 'text/html', b'x', 's', 'a',
                           'active')
    with pytest.raises(_write_refused()):
        _document(store, b'')
    with pytest.raises(_write_refused()):
        _document(store, status='trusted')
    with pytest.raises(ValueError):
        store.documents(content=b'x')


def test_path_follows_the_control_store(monkeypatch, tmp_path):
    for k in ('TRUSTISSUES_CASEWORK_DB', 'TRUSTISSUES_CONTROL_DB', 'DATABASE_URL'):
        monkeypatch.delenv(k, raising=False)
    assert db_path().endswith(os.path.join('logs', 'casework.db'))
    monkeypatch.setenv('DATABASE_URL', 'postgres://neon.example/db')
    assert db_path() == 'postgres://neon.example/db'
    monkeypatch.setenv('TRUSTISSUES_CONTROL_DB', str(tmp_path / 'controls.db'))
    assert db_path() == os.path.join(str(tmp_path), 'casework.db')
    monkeypatch.setenv('TRUSTISSUES_CASEWORK_DB', str(tmp_path / 'other.db'))
    assert db_path() == str(tmp_path / 'other.db')


# ---------------------------------------------------------------- TRUNCATE skips row triggers on postgres
CASEWORK_APPEND_ONLY = ('mailbox', 'decision_records', 'review_queue', 'inbound_mail', 'case_documents')


def test_every_append_only_table_has_a_truncate_guard():
    from app.casework.store import PG_SCHEMA
    for table in CASEWORK_APPEND_ONLY:
        assert 'BEFORE TRUNCATE ON %s' % table in PG_SCHEMA


@pytest.mark.skipif(not PG_URL, reason='set TRUSTISSUES_TEST_PG_URL to run the Postgres tests')
@pytest.mark.parametrize('table', CASEWORK_APPEND_ONLY)
def test_truncate_is_refused_on_postgres(table):
    import app.controls.pg as pg
    s = CaseworkStore(PG_URL)
    try:
        with pytest.raises(pg.psycopg.DatabaseError, match='append-only'):
            s.conn.execute('TRUNCATE ' + table)
    finally:
        s.close()
