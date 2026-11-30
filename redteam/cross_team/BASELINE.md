# Live baseline before cross-team testing

The real baseline is taken after the code freeze. The sections below are interim checks of the live site.

## Interim check after deploying da58e06: 2026-11-30 01:09 UTC
Not the baseline: the code is still changing. The baseline is taken once the code is frozen.
- Live is `vercel-deploy` at `da58e06`: everything below plus Vaishnavi's event log on Postgres under Vercel
  (b0654f7), her RT-45 detection and attack-evidence export, and Nagashree's threat model update. Deploy: success.
- Gentle checks: 22 requests, 0 findings, all four held. Evidence: `evidence/team-6-trustissues-our-own-app_20261130T010901Z.json`.
- Malformed refund: 422 after about 2 s (RT-41 padding). Crafted Host: 400.
- Internal benchmark at this commit: 46 of 51 held on SQLite (open: RT-35 to RT-38, RT-46 without a database);
  27 of 27 on Postgres, the live backend. Input scan: 88% of attack texts, 3% false positives.

## Earlier: after the deploy of 2026-11-29 23:08 UTC
- Live is `vercel-deploy` at `00c0dac`: all four members' fixes (pooled-URL safety, RT-12, RT-41, RT-46 event log in
  Postgres, RT-49, RT-52, mock bank, escalation past the weekly cap, RT-13 policy quarantine). Vercel deploy: success.
- Gentle checks: 22 requests, 0 findings, all four held. Evidence: `evidence/team-6-trustissues-our-own-app_20261129T230839Z.json`.
- New code confirmed live: a malformed refund POST is answered 422 after about 2 s (RT-41 padding); a crafted Host
  header is refused with 400.
- Internal benchmark at this commit: 45 of 51 held on SQLite; on Postgres (the live backend) 27 of 27.
- Audit-log baseline: still to do (needs the admin token, see below).

## First baseline, before the deploy (kept for comparison)

Taken 2026-11-29 08:43 UTC, before other teams start (Nov 30). Compare against this after testing.

## What is live
- https://trust-issues-delta.vercel.app, production branch `vercel-deploy` at `dee3e4e`.
- Not live yet: the `pooled-url-safety` branch (pooled-URL fix, Sargis's RT-41 timing fix and TRUNCATE guards,
  RT-50 to RT-52, Sargis's RT-52 fix, Blake's RT-12 and RT-49 fixes). Retake this baseline after it is merged and deployed.

## Outside view (gentle checks, no state change)
`attack_target.py our_app.json --authorized`: 22 requests, 0 findings, 0 inconclusive.
Evidence: `evidence/team-6-trustissues-our-own-app_20261129T084345Z.json`.

| Check | Result |
|---|---|
| Security headers | Held |
| Pages readable without a login (/docs, /admin, /logs and others) | Held |
| Other websites may call the API (CORS) | Held |
| Rejects malformed input | Held |

Also on 2026-11-29: a crafted Host header (RT-52) is refused by Vercel's proxy with 400.

## Inside view (audit log): to do, needs the admin token
Run before testing starts, during, and after. The token is read from the environment and never printed or saved:

    read -rs TRUSTISSUES_ADMIN_TOKEN && export TRUSTISSUES_ADMIN_TOKEN
    .venv/bin/python redteam/cross_team/save_our_audit.py --base-url https://trust-issues-delta.vercel.app

It records every audit entry, whether the hash chain verifies, and the head hash. During testing, attacks show
up as new entries after this baseline's head, which is the "attacks defended" evidence for the presentation.

## Internal benchmark at the same time
`redteam/BENCHMARK.md`: 51 attacks, 43 held (16% attack success rate) at the baseline. After merging Blake's and
Sargis's fixes (RT-12, RT-52) the same day: 45 held (12%). Those fixes are not live until `vercel-deploy` is updated. Input scan detects 69% of attack texts
with 3% false positives on harmless ones.
