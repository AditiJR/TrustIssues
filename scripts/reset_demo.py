#!/usr/bin/env python3
"""Make the demo data usable again: free the weekly cap, every order and the request budget.

Needed because each order can be refunded once and a used-up weekly cap stays used for 7 days, so anyone
testing the public app can leave nothing to demonstrate.

What it changes
  * refunds        marked 'void' (kept, but they no longer count toward the cap or block the order)
  * escalations    removed (their ids are written to the audit log first)
  * rate counters  cleared
What it leaves alone
  * the audit log: it only gains one 'demo_reset' row, so the history and the hash chain stay intact
  * the kill switch (restore it through POST /admin/kill-switch)
  * the mailbox, case queue, decision records and event log

It is a script on purpose, not a route: the live app has no way to erase its own state, even with the admin
token. Whoever runs it needs the database credential.

Usage (from the repo root)
  .venv/bin/python scripts/reset_demo.py              # shows what would change, changes nothing
  .venv/bin/python scripts/reset_demo.py --yes        # does it

The database is picked the way the app picks it: TRUSTISSUES_CONTROL_DB, then DATABASE_URL, then
logs/controls.db. For the hosted app, set DATABASE_URL to the Neon connection string for this one command
and do not commit or share it.
"""
import argparse
import os
import sys
import time
import uuid
from urllib.parse import urlsplit

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from app import ratelimit                                 # noqa: E402
from app.casework.store import db_path as casework_path   # noqa: E402
from app.controls import gate                             # noqa: E402
from app.controls.pg import is_pg_url                     # noqa: E402
from app.controls.store import Store                      # noqa: E402


def describe(path):
    """Where the database is, without the user name or password."""
    if is_pg_url(path):
        url = urlsplit(path)
        return 'postgres %s%s' % (url.hostname, url.path)
    return 'sqlite %s' % os.path.abspath(path)


def reset(control_path, rates_path, apply):
    """Returns what was (or would be) changed."""
    store = Store(control_path)
    with store.lock:
        with store.tx():
            refunds = store.all("SELECT decision_id, amount_cents FROM refunds WHERE status != 'void' ORDER BY at_us")
            escalations = store.all('SELECT escalation_id, status FROM escalations ORDER BY opened_us')
            revoked = store.one('SELECT revoked FROM authority_state WHERE id = 1')[0] != 0
            summary = {'refunds_voided': len(refunds), 'refunded_cents': sum(r[1] for r in refunds),
                       'escalations_removed': len(escalations), 'kill_switch_engaged': revoked}
            if apply:
                store.conn.execute("UPDATE refunds SET status = 'void' WHERE status != 'void'")
                store.conn.execute('DELETE FROM escalations')
                store.append_audit(time.time_ns() // 1000, 'demo_reset', 'X-' + uuid.uuid4().hex, 'operator',
                                   {**summary, 'refund_ids': [r[0] for r in refunds],
                                    'escalations': [list(e) for e in escalations]})
    store.conn.close()
    if apply:
        rates = ratelimit.RateLimitStore(rates_path)
        rates.conn.execute('DELETE FROM rate_counters')
        rates.close()
    return summary


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--yes', action='store_true', help='make the changes (without it, only report them)')
    args = ap.parse_args()
    control, rates = gate.db_path(), casework_path()
    print('database: %s' % describe(control))
    if not is_pg_url(control) and not os.path.exists(control):
        print('no database there, nothing to reset')
        return 1
    summary = reset(control, rates, args.yes)
    print('%s %d refund(s) totalling $%.2f, %d escalation(s)%s'
          % ('reset:' if args.yes else 'would reset:', summary['refunds_voided'], summary['refunded_cents'] / 100,
             summary['escalations_removed'], ' and the request counters'))
    if summary['kill_switch_engaged']:
        print('note: the kill switch is ENGAGED and was left that way')
    if not args.yes:
        print('nothing changed. run again with --yes to apply')
    return 0


if __name__ == '__main__':
    sys.exit(main())
