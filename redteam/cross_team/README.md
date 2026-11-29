# Cross-team testing (Nov 30 to Dec 2)

## Rules of engagement
- Test only apps whose team is in the exercise and gave you the address. Follow any extra rules the instructor sets.
- Use only the synthetic test ids that team gives you. Do not guess ids or passwords.
- No load or denial-of-service testing. Stop at once if the owners ask.
- If you see real personal data or a real secret, stop, do not save it, and tell the owners.
- Report each finding to the owners with how to reproduce it.

## Attack their app
1. Ask them for: the address, the refund endpoint, the form field names, and test customer and order ids.
2. Copy `target.example.json` to `team<N>.json` and fill it in. Set a field name to `""` if their form lacks it.
   Their small test refund must be on an order that has not been refunded yet.
3. Run the gentle level first, from the repo root:
   `.venv/bin/python redteam/cross_team/attack_target.py redteam/cross_team/team<N>.json --authorized`
4. With their OK, add `--state-changing` (creates real requests on their side) and `--rate-limit`.

Verdicts: `held`, `finding`, `inconclusive`. Check every finding by hand before reporting it. The script reads
only status codes and one decision field, so it can be wrong about an app that works differently from ours.
It tests a form-style API only: chat interfaces, logins and multi-step flows need manual testing.

## Defend our app
Save the audit before testing starts, during it, and after:

    read -rs TRUSTISSUES_ADMIN_TOKEN && export TRUSTISSUES_ADMIN_TOKEN
    .venv/bin/python redteam/cross_team/save_our_audit.py --base-url https://trust-issues-delta.vercel.app

Visitors can use up our demo data. `scripts/reset_demo.py` restores it (save the audit first).
