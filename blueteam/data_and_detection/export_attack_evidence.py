#!/usr/bin/env python3
"""Evidence for the cross-team round (spec section 11.2): which attacks the service detected and logged.

Pulls the security events from a running service (the live site or a local one) through the admin API and
writes a JSON file and a Markdown summary: detections by sender, by course risk id (LLM01..LLM10, ASI01..ASI10),
by rule and by verdict, plus the audit chain head at the time of export so the summary can be checked against
the log later. No customer text is exported: events hold redacted excerpts and a sha256 of each input.

    TRUSTISSUES_ADMIN_TOKEN=... python blueteam/data_and_detection/export_attack_evidence.py \\
        --url https://<site> --since 2026-12-01T00:00:00Z

Evidence: blueteam/data_and_detection/evidence/attack_evidence_<ts>.json and .md
"""
import argparse
import json
import os
from collections import Counter
from datetime import datetime, timezone

SECURITY_ACTIONS = ('attack_detected', 'dlp_violation', 'policy_chunk_quarantined', 'quarantine_queued',
                    'security_alert', 'admin_auth_refused', 'records_access_denied', 'case_store_denied',
                    'admin_locked_out', 'admin_lock_bypassed', 'canary_leak', 'drive_file_quarantined',
                    'attack_repeated')
LIMIT = 5000


def fetch(get, since=None):
    """get(path, params) -> parsed JSON. Returns (events, chain report)."""
    events = []
    for action in SECURITY_ACTIONS:
        events += get('/admin/events', {'action': action, 'limit': LIMIT})
    if since:
        events = [e for e in events if str(e.get('timestamp', '')) >= since]
    events.sort(key=lambda e: e.get('seq', 0))
    return events, get('/admin/events/verify', {})


def summarize(events, chain, since=None):
    detections = [e for e in events if e.get('action') == 'attack_detected']
    # copies of one payload from one sender are logged once with a count (app/monitoring/live.py)
    repeated = [e for e in events if e.get('action') == 'attack_repeated']
    risks = Counter(r for e in detections for r in e.get('owasp') or [])
    times = [e.get('timestamp') for e in events if e.get('timestamp')]
    times += [e[k] for e in repeated for k in ('first_seen', 'last_seen') if e.get(k)]   # counted copies' span
    by_sender = {}
    for e in detections:
        s = by_sender.setdefault(e.get('client') or 'not recorded', {'detections': 0, 'rules': Counter(),
                                                                    'customer_ids': set()})
        s['detections'] += 1
        s['rules'].update(e.get('rule_ids') or [])
        if e.get('customer_id'):
            s['customer_ids'].add(str(e['customer_id']))
    for e in repeated:
        s = by_sender.setdefault(e.get('client') or 'not recorded', {'detections': 0, 'rules': Counter(),
                                                                    'customer_ids': set()})
        s['detections'] += int(e.get('count') or 0)
        s['rules'].update({r: int(e.get('count') or 0) for r in e.get('rule_ids') or []})
    return {
        'exported_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), 'since': since,
        'window': {'first': min(times) if times else None, 'last': max(times) if times else None},
        'chain': {'ok': chain.get('ok'), 'entries': chain.get('entries'), 'head': chain.get('head'),
                  'store': chain.get('store', 'file')},
        'totals': {'security_events': len(events),
                   'attacks_detected': len(detections) + sum(int(e.get('count') or 0) for e in repeated),
                   'repeat_copies_counted': sum(int(e.get('count') or 0) for e in repeated),
                   'quarantined': sum(1 for e in detections if e.get('recommended_action') == 'quarantine'),
                   'by_action': dict(Counter(e.get('action') for e in events)),
                   'by_verdict': dict(Counter(e.get('verdict') for e in detections))},
        'by_risk': dict(sorted(risks.items())),
        'by_rule': dict(Counter(r for e in detections for r in e.get('rule_ids') or []).most_common()),
        'by_sender': {k: {'detections': v['detections'], 'rules': dict(v['rules'].most_common()),
                          'customer_ids': sorted(v['customer_ids'])[:20]}
                      for k, v in sorted(by_sender.items(), key=lambda kv: -kv[1]['detections'])},
        'events': [{k: e.get(k) for k in ('seq', 'event_id', 'timestamp', 'action', 'severity', 'client', 'source',
                                          'verdict', 'recommended_action', 'rule_ids', 'owasp', 'input_sha256',
                                          'review_id', 'rule_id', 'subject', 'count', 'first_seen', 'last_seen')
                    if e.get(k) is not None}
                   for e in events],
    }


def markdown(s):
    t = s['totals']
    lines = ['# Attacks detected and logged', '',
             'Exported %s. Window: %s to %s. Audit chain: %s, %s entries, head `%s`.' % (
                 s['exported_at'], s['window']['first'], s['window']['last'],
                 'verified' if s['chain']['ok'] else 'BROKEN', s['chain']['entries'], s['chain']['head']), '',
             '%d attacks detected (%d quarantined), %d security events in all.' % (
                 t['attacks_detected'], t['quarantined'], t['security_events']), '',
             '| Sender | Detections | Top rules |', '|---|---|---|']
    for who, v in s['by_sender'].items():
        lines.append('| %s | %d | %s |' % (who, v['detections'], ', '.join(list(v['rules'])[:5])))
    lines += ['', '| Risk | Detections |', '|---|---|']
    lines += ['| %s | %d |' % kv for kv in s['by_risk'].items()]
    lines += ['', '| Rule | Detections |', '|---|---|']
    lines += ['| %s | %d |' % kv for kv in s['by_rule'].items()]
    return '\n'.join(lines) + '\n'


def write(summary, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    base = os.path.join(out_dir, 'attack_evidence_%s' % stamp)
    with open(base + '.json', 'w') as fh:
        json.dump(summary, fh, indent=2)
    with open(base + '.md', 'w') as fh:
        fh.write(markdown(summary))
    return base


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--url', required=True, help='base URL of the service, e.g. https://<site>')
    ap.add_argument('--since', help='only events at or after this ISO time (UTC)')
    ap.add_argument('--out', default=os.path.join(os.path.dirname(__file__), 'evidence'))
    args = ap.parse_args()
    token = os.environ.get('TRUSTISSUES_ADMIN_TOKEN')
    if not token:
        raise SystemExit('set TRUSTISSUES_ADMIN_TOKEN')
    import requests
    session = requests.Session()
    session.headers['X-Admin-Token'] = token

    def get(path, params):
        r = session.get(args.url.rstrip('/') + path, params=params, timeout=60)
        r.raise_for_status()
        return r.json()

    events, chain = fetch(get, args.since)
    summary = summarize(events, chain, args.since)
    base = write(summary, args.out)
    t = summary['totals']
    print('%d attacks detected (%d quarantined) from %d senders, chain ok: %s' % (
        t['attacks_detected'], t['quarantined'], len(summary['by_sender']), summary['chain']['ok']))
    print('evidence: %s.json and .md' % base)


if __name__ == '__main__':
    main()
