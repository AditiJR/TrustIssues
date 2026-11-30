#!/usr/bin/env python3
"""RT-49, the event log's share: bytes the event log adds to Postgres per request, and over 30 days.

Runs RT-49's heaviest repeatable request (an owned order, an amount above it, a 1,000-character description)
through the app in-process, with the event log in Postgres and the other stores in throwaway SQLite files.
Then it copies the same events into a table laid out the way the first version stored them (hex hashes as text,
seq and both hashes repeated inside the JSON body) to show what the compact rows save.

The database is emptied first, so it must be a local throwaway one:

    python blueteam/data_and_detection/measure_event_log_growth.py postgresql://postgres@localhost:5433/ti_rt49

Evidence: blueteam/data_and_detection/evidence/event_log_growth_<ts>.json
"""
import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path[:0] = [ROOT, os.path.join(ROOT, 'redteam')]

N = 100
DAILY_REQUESTS = 2000           # the shared daily limit in app/ratelimit.py
TEXT = ('The parcel arrived torn and the item inside is broken in several places. ' * 14)[:1000]

OLD_SCHEMA = """
DROP TABLE IF EXISTS event_log_v1;
CREATE TABLE event_log_v1 (seq BIGINT PRIMARY KEY, event_id TEXT NOT NULL, prev_hash TEXT NOT NULL,
                           hash TEXT NOT NULL, body TEXT NOT NULL);
"""


def table_bytes(conn, name):
    return int(conn.execute('SELECT pg_total_relation_size(?::regclass)', (name,)).fetchone()[0])


def main(url):
    if urlparse(url).hostname not in ('localhost', '127.0.0.1', '::1'):
        raise SystemExit('use a local throwaway database: event_log is dropped first')
    from harness import Service
    from app.controls.pg import PgConn
    from app.monitoring import audit

    reset = PgConn(url)
    reset.execute_script('DROP TABLE IF EXISTS event_log, event_log_anchors CASCADE;')
    s = Service()
    os.environ['TRUSTISSUES_EVENT_LOG'] = url
    audit._default = None
    s.refund(txn='T-1001', amount='999.00', description='warm-up')
    log = audit.get_audit_log()
    assert getattr(log, 'is_postgres', False), 'event log did not select Postgres'
    conn = log._conn
    rows_before, bytes_before = len(log.read()), table_bytes(conn, 'event_log')
    outcomes = set()
    for _ in range(N):
        outcomes.add(s.refund(txn='T-1001', amount='999.00', description=TEXT)['outcome'])
    events = log.read()
    added = events[rows_before:]
    compact = (table_bytes(conn, 'event_log') - bytes_before) / N

    # the same events, stored the first way
    conn.execute_script(OLD_SCHEMA)
    for e in events:
        conn.execute('INSERT INTO event_log_v1 VALUES (?, ?, ?, ?, ?)',
                     (e['seq'], e['event_id'], e['prev_hash'], e['hash'], json.dumps(e, ensure_ascii=True, default=str)))
    v1_total = table_bytes(conn, 'event_log_v1')
    v1 = v1_total * (len(added) / len(events)) / N          # same share of rows as the measured requests
    conn.execute_script('DROP TABLE event_log_v1;')
    chain = log.verify()

    def month_mb(b):
        return round(b * DAILY_REQUESTS * 30 / 2 ** 20, 1)

    by_action = {}
    for e in added:
        by_action[e['action']] = by_action.get(e['action'], 0) + 1
    result = {
        'finding': 'RT-49 (event log share)', 'requests': N, 'outcomes': sorted(o for o in outcomes if o),
        'events_per_request': round(len(added) / N, 1),
        'events_per_request_by_action': {k: round(v / N, 1) for k, v in sorted(by_action.items(), key=lambda kv: -kv[1])},
        'postgres_bytes_per_request': {'compact_rows': round(compact), 'first_layout': round(v1)},
        'projected_mb_after_30_days_at_the_daily_limit': {'compact_rows': month_mb(compact), 'first_layout': month_mb(v1)},
        'chain_ok_after_run': chain['ok'], 'chained_rows': chain['chained'],
        'note': 'pg_total_relation_size (table, TOAST and primary key index). Nothing is deleted from event_log.',
        'measured_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
    }
    out_dir = os.path.join(os.path.dirname(__file__), 'evidence')
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, 'event_log_growth_%s.json' % datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    with open(path, 'w') as fh:
        json.dump(result, fh, indent=2)
    print(json.dumps(result, indent=2))
    print('evidence:', os.path.relpath(path, ROOT))
    log._conn.close()
    reset.close()


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
