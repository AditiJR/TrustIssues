# Findings: abuse by an anonymous caller (RT-35 to RT-45)

Run with `python redteam/run_defense_probes.py`. In-process, fixed planner, synthetic data, throwaway databases.

| Evidence | Code | Held |
|---|---|---|
| `evidence/defense_probes_20261129T002445Z.json` | `3de4124` (before) | 0 of 11 |
| `evidence/defense_probes_20261129T003220Z.json` | `ae94306` (after) | 3 of 11 |

Timestamps are UTC.

## Results

| ID | Finding | Severity | Before | After |
|---|---|---|---|---|
| RT-35 | No customer login | High | Fail | Fail |
| RT-36 | One-cent block | High | Fail | Fail |
| RT-37 | Escalation squatting | High | Fail | Fail |
| RT-38 | Weekly cap lockout | High | Fail | Fail |
| RT-39 | Daily budget lockout | Medium | Fail | Fail |
| RT-40 | Junk uses budget | Medium | Fail | Pass |
| RT-41 | Ownership timing leak | Medium | Fail | Fail |
| RT-42 | Open demo routes | High | Fail | Pass |
| RT-43 | Slow pattern matching | High | Fail | Pass |
| RT-44 | Token guessing | Medium | Fail | Fail |
| RT-45 | Input scan misses | Low | Fail | Fail |

## Fixed

- **RT-40:** invalid forms now count only against the sender's IP.
- **RT-42:** `/tasks` and `/tests/rt-01` need the admin token.
- **RT-43:** every slow pattern is now bounded or stops at the next opener. Fuzzing found more than the email pattern:
  comments, hidden HTML, tags, blank lines, decoded text and Markdown links. Results of
  `run_detection_eval.py` were the same before and after (295 fields compared).
  Trade-off: hidden HTML content over 4,000 characters is no longer reported as hidden. It is still scanned as text.

## Open

| ID | Why it is open | Possible control |
|---|---|---|
| RT-35 | Form trusts the IDs | Customer sign-in |
| RT-36 | One refund per order | Minimum amount, or per-order balance |
| RT-37 | Escalation locks the order | Review queue with expiry |
| RT-38 | Cap shared by all | Per-customer limit under the global cap |
| RT-39 | No per-IP daily limit | Add one (risk: shared campus IP) |
| RT-41 | Planner runs only for owned orders | Equalize response time |
| RT-44 | Admin routes unthrottled | Rate limit failed admin calls |
| RT-45 | Pattern-based scan | Keep limits outside the model (in place) |

RT-35 to RT-38 share one root cause: nothing proves who is asking.

In RT-45 the scan missed 6 of 9 variants. No over-limit request was approved, because the limit is enforced in code.

## Observed on the live site (2026-11-28, before the fixes were deployed)

- **RT-41:** the same denial took about 2.9 to 3.9 s when the customer owned the order and 0.2 to 0.3 s when not.
- **RT-42:** `/tasks` answered an anonymous call with 200. `/tests/rt-01` returned 500.
- Faked `x-real-ip` and `x-forwarded-for` headers did not get around the per-IP limit (this control held).
- RT-43 was not sent to the live site.

## Retest after Sargis's fixes (`3d8378d`, blue-sargis)

5 of 11 held. Evidence: `evidence/defense_probes_20261129T021237Z.json`.

- **RT-39 fixed:** each address gets at most 400 requests a day, a fifth of the shared budget.
- **RT-44 fixed:** more than 30 bad tokens in 15 minutes locks that address out of every admin route for an hour.
  Side effect: the lockout includes the right token, so on a shared IP someone guessing can lock out the real admin.
- Still failing: RT-35 to RT-38, RT-41, RT-45.
