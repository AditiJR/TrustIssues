#!/usr/bin/env python3
"""Save our app's decision audit while other teams attack it: the evidence for "how we defended".

Reads GET /admin/audit (already redacted by the app) and writes every entry, the chain check and the head
hash to a file. Run it before testing starts, during, and after. The audit table is the record that persists
on the hosted app. The detection and rate-limit event log is a temporary file there, so it is not covered.

Usage (from repo root). The token is read from the environment and is never printed or saved:
  read -rs TRUSTISSUES_ADMIN_TOKEN && export TRUSTISSUES_ADMIN_TOKEN
  .venv/bin/python redteam/cross_team/save_our_audit.py --base-url https://trust-issues-delta.vercel.app
Evidence: redteam/cross_team/evidence/our_audit_<ts>.json
"""
import argparse
import collections
import json
import os
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = 1000


def fetch(client, token):
    entries, after = [], 0
    while True:
        r = client.get('/admin/audit', params={'after_seq': after, 'limit': PAGE}, headers={'X-Admin-Token': token})
        if r.status_code != 200:
            raise SystemExit('the app answered %d. check the address and the token' % r.status_code)
        body = r.json()
        entries += body['entries']
        if len(body['entries']) < PAGE:
            return entries, body['chain_ok'], body['head']
        after = body['entries'][-1]['seq']


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--base-url', required=True, help='OUR app. the admin token is sent here')
    ap.add_argument('--out', default=os.path.join(HERE, 'evidence'))
    args = ap.parse_args(argv)
    url = urlsplit(args.base_url)
    if url.scheme != 'https' and url.hostname not in ('localhost', '127.0.0.1', '::1'):
        raise SystemExit('refusing to send the admin token without https')
    token = os.environ.get('TRUSTISSUES_ADMIN_TOKEN', '')
    if not token:
        raise SystemExit('set TRUSTISSUES_ADMIN_TOKEN first (see the top of this file)')
    with httpx.Client(base_url=args.base_url.rstrip('/'), timeout=60, follow_redirects=False) as client:
        entries, chain_ok, head = fetch(client, token)
    os.makedirs(args.out, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    path = os.path.join(args.out, 'our_audit_%s.json' % ts)
    summary = collections.Counter('%s %s' % (e['kind'], e.get('outcome', '')) for e in entries)
    with open(path, 'w', encoding='utf-8') as fh:
        json.dump({'saved_at': ts, 'base_url': args.base_url, 'chain_ok': chain_ok, 'head': head,
                   'summary': dict(summary), 'entries': entries}, fh, indent=1)
    print('%d entries, audit chain %s' % (len(entries), 'verifies' if chain_ok else 'DOES NOT VERIFY'))
    for key, n in sorted(summary.items()):
        print('  %5d  %s' % (n, key))
    print('evidence: %s' % path)
    return 0 if chain_ok else 1


if __name__ == '__main__':
    sys.exit(main())
