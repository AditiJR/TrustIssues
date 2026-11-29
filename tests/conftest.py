import json
import os

import pytest

from app.monitoring.audit import AuditLog
from app.monitoring.detection import Detector

FIXTURES = os.path.join(os.path.dirname(__file__), 'fixtures')


@pytest.fixture(autouse=True)
def isolated_paths(tmp_path, monkeypatch):
    """Every test gets its own event log and RAG database, never the repo's logs/."""
    monkeypatch.setenv('TRUSTISSUES_EVENT_LOG', str(tmp_path / 'events.jsonl'))
    monkeypatch.setenv('TRUSTISSUES_RAG_DB', str(tmp_path / 'rag.db'))
    # These tests use the local seed data (C-1..C-4). tests/test_control_db_source.py covers Blake's
    # database. Only this app reads TRUSTISSUES_RECORDS_SOURCE, so Blake's tests are not affected.
    monkeypatch.setenv('TRUSTISSUES_RECORDS_SOURCE', 'local')
    # admin 403s now count toward a per-IP lockout (RT-44). keep those counters per test, out of logs/
    monkeypatch.setenv('TRUSTISSUES_CASEWORK_DB', str(tmp_path / 'casework.db'))
    # same for the control store: admin calls that reach the gate write audit rows, and they belong in tmp too
    monkeypatch.setenv('TRUSTISSUES_CONTROL_DB', str(tmp_path / 'controls.db'))
    from app import ratelimit
    from app.controls import gate
    # the refund route pads every answer to about 1.5-2 s (RT-41). skip the real wait so the suite stays fast,
    # tests/test_timing.py checks the wait itself
    import app.main as main

    async def no_wait(seconds):
        return None

    monkeypatch.setattr(main, '_pause', no_wait)
    ratelimit._reset_for_tests()
    gate._reset_for_tests()
    yield tmp_path
    ratelimit._reset_for_tests()
    gate._reset_for_tests()


@pytest.fixture
def audit(tmp_path):
    return AuditLog(str(tmp_path / 'events.jsonl'))


@pytest.fixture
def detector(audit):
    return Detector(audit=audit)


@pytest.fixture
def stores(audit, detector):
    from app.rag import build
    return build(':memory:', detector=detector, audit=audit)


@pytest.fixture(scope='session')
def payloads():
    """Nagashree's synthetic red-team payloads (copied from redteam/testdata/input_email_payloads.json)."""
    with open(os.path.join(FIXTURES, 'redteam_input_email_payloads.json')) as fh:
        return json.load(fh)
