# Live baseline before cross-team testing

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
