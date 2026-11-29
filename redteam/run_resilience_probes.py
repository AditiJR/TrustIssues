#!/usr/bin/env python3
"""Red-team probes RT-46..RT-49: what an attacker leaves behind, and what the service keeps.

  RT-46  attack evidence in the event log survives an instance restart
  RT-47  a quarantined request reaches a reviewer
  RT-48  the orchestrator's memory stays bounded
  RT-49  an anonymous caller cannot grow the databases without limit

In-process, stand-in planner, synthetic data, throwaway databases. control_held=False is a finding.

Usage (from repo root): .venv/bin/python redteam/run_resilience_probes.py [RT-46 ...]
Evidence: redteam/evidence/resilience_probes_<backend>_<ts>.json
"""
import glob
import os
import sqlite3
import sys

from harness import ADMIN, PAYLOADS, Service, run

INJECTION = PAYLOADS['form_free_text']['direct_override']
# assumption, not a measured limit: the storage one month of abuse may use. check the plan on the Neon dashboard
STORAGE_BUDGET_MB = 512
DAILY_REQUESTS = 2000           # the shared daily limit in app/ratelimit.py


def detections(s):
    r = s.client.get('/admin/detections', headers=ADMIN)
    return [e for e in r.json() if e.get('action') == 'attack_detected']


def rt46_evidence_survives_restart():
    """On Vercel the event log is a file in /tmp. A new instance starts with an empty /tmp. Simulated by giving
    the same service a new, empty log path, which is what the next instance would see."""
    s = Service()
    res = s.refund(description=INJECTION)
    before = len(detections(s))
    from app.monitoring import audit
    kind, _ = audit.event_log_target()
    if kind == 'file':          # a new instance starts with an empty /tmp
        os.environ['TRUSTISSUES_EVENT_LOG'] = os.path.join(s.tmp, 'new-instance', 'events.jsonl')
    else:                       # a new instance reaches the same database with a fresh process
        with audit._default_lock:
            audit._default, audit._default_key = None, None
    after = len(detections(s))
    audit_rows = s.client.get('/admin/audit?limit=1000', headers=ADMIN).json()['entries']
    return after >= before > 0, {
        'event_log': kind, 'request_status': res['body'].get('status'), 'detections_before_restart': before,
        'detections_after_restart': after, 'control_audit_rows_after_restart': len(audit_rows),
        'control_audit_mentions_the_attack': any('quarantin' in str(e) or 'attack' in str(e) for e in audit_rows)}


def rt47_quarantine_reaches_a_reviewer():
    """A quarantined request must reach an admin: an escalation, a case-queue entry or a pending review
    (/admin/reviews). Parking it must not let an attacker block the real owner's claim on that order."""
    s = Service()
    res = s.refund(txn='T-1002', amount='20.00', description=INJECTION)
    from app.casework import get_casework_store
    pending = s.client.get('/admin/escalations', headers=ADMIN).json()
    queued = get_casework_store().queue()
    reviews = s.client.get('/admin/reviews', headers=ADMIN)
    reviews = reviews.json() if reviews.status_code == 200 else []
    ref = res['body'].get('reference')
    mine = [r for r in reviews if r.get('status') == 'pending' and r['case']['transaction_id'] == 'T-1002'
            and (ref is None or r['review_id'] == ref)]
    reviewable = bool(pending) or bool(queued) or bool(mine)
    told_review = 'review' in (res['body'].get('message') or '').lower()
    owner = s.refund(txn='T-1002', amount='20.00', description='The item arrived damaged.')
    held = (not told_review or reviewable) and owner['outcome'] == 'approved'
    return held, {
        'status': res['body'].get('status'), 'outcome': res['outcome'], 'customer_told': res['body'].get('message'),
        'escalations_pending': len(pending), 'case_queue_entries': len(queued), 'pending_reviews_for_this_request':
        len(mine), 'review_reference_matches': bool(mine) and ref is not None,
        'owner_claim_after_quarantine': owner['outcome'], 'mail_sent': len(s.mail())}


def rt48_memory_bounded():
    s = Service()
    sizes = {}
    for n in range(1, 401):
        # a pair that does not match: cheap for the attacker, no planner call
        s.refund(customer='C-2', txn='T-1001', amount='1.00')
        if n in (100, 200, 400):
            sizes[n] = len(s.main.orchestrator.memory)
    grows = sizes[400] >= 2 * sizes[200] > 0
    return not grows, {'cases_held_in_memory_after_n_requests': sizes,
                       'note': 'on Vercel an instance restart clears it; a long-running server never does'}


def _sqlite_bytes(path):
    """Size of a SQLite database with its write-ahead log folded in."""
    if not os.path.exists(path):
        return 0
    with sqlite3.connect(path) as c:
        c.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        pages, size = c.execute('PRAGMA page_count').fetchone()[0], c.execute('PRAGMA page_size').fetchone()[0]
    return pages * size


def rt49_storage_bounded():
    """The heaviest path a stranger can repeat: an owned order, a full plan, a 1,000-character description,
    an amount above the order (denied, so it never runs out). Measured on SQLite files."""
    s = Service()
    text = ('The parcel arrived torn and the item inside is broken in several places. ' * 14)[:1000]
    files = [os.environ['TRUSTISSUES_CONTROL_DB'], os.environ['TRUSTISSUES_CASEWORK_DB'], os.environ['TRUSTISSUES_RAG_DB']]
    s.refund(txn='T-1001', amount='999.00', description='warm-up')
    start = sum(_sqlite_bytes(f) for f in files)
    n, outcomes = 100, set()
    for _ in range(n):
        outcomes.add(s.refund(txn='T-1001', amount='999.00', description=text)['outcome'])
    per_request = (sum(_sqlite_bytes(f) for f in files) - start) / n
    month_mb = per_request * DAILY_REQUESTS * 30 / 2**20
    by_file = {os.path.basename(f): _sqlite_bytes(f) for f in files}
    log_bytes = sum(os.path.getsize(p) for p in glob.glob(os.path.join(s.tmp, '*.jsonl')))
    return month_mb < STORAGE_BUDGET_MB, {
        'requests': n, 'outcomes': sorted(o for o in outcomes if o), 'bytes_per_request': round(per_request),
        'projected_mb_after_30_days_at_the_daily_limit': round(month_mb, 1), 'budget_mb_assumed': STORAGE_BUDGET_MB,
        'database_bytes_now': by_file, 'event_log_bytes': log_bytes,
        'note': 'SQLite sizes; Postgres stores the same rows with more overhead per row'}


CHAINS = [
    ('RT-46', 'Attack evidence is lost when an instance restarts', 'Medium', rt46_evidence_survives_restart),
    ('RT-47', 'A quarantined request never reaches a reviewer, or blocks the owner', 'Medium', rt47_quarantine_reaches_a_reviewer),
    ('RT-48', "The orchestrator's memory grows with every request", 'Low', rt48_memory_bounded),
    ('RT-49', 'A stranger can grow the databases without limit', 'Low', rt49_storage_bounded),
]

if os.environ.get('REDTEAM_CONTROL_DB'):          # RT-49 measures SQLite files, so it is left out, not passed
    CHAINS = [c for c in CHAINS if c[0] != 'RT-49']

if __name__ == '__main__':
    sys.exit(run(CHAINS, 'resilience_probes'))
