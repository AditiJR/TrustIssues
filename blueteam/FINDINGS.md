# Findings register: limit control and record access

Status of every finding against the refund-limit and record-access controls, with the check that
retests it. Check IDs refer to `blueteam/run_retest.py`; HTTP tests are in
`tests/test_http_controls.py`. Evidence is in `blueteam/evidence/`:

- `retest_before_*.json`: the checks run against the red team's stand-in `app/refund.py`
  (`origin/redteam1`).
- `retest_after_*.json`: the same checks run against `app/controls`.
- `redteam_run_*.json` and `redteam_<commit>_*.json`: the red team's own harnesses, unmodified,
  run against this tree (November 12). Their later runs are in `redteam/evidence/`.
- `retest_after_20261129T043820_435559Z.json`: the checks rerun after the control store gained a
  Postgres backend and the fixes B12 and B13 (commit `21edf23`, SQLite).
- `pg_store_tests_20261129T043821Z.txt`: `tests/test_pg_store.py` against a local Postgres 15. It
  runs the same checks on Postgres, except the three that open the SQLite file directly.
- `retest_after_20261129T104712_268515Z.json` and `pg_store_tests_20261129T104712Z.txt`: both rerun
  on commit `4cd9787`, after the RT-12 and RT-49 changes and on top of the RT-41 and RT-52 fixes.
  26 checks; BT-HOLD01 and BT-RET01 are new.
- `retest_after_20261129T223241_851550Z.json` and `pg_store_tests_20261129T223241Z.txt`: both rerun on commit
  `745d227`, after the mock bank was wired in (B14) and requests past the weekly cap were changed
  to escalate (B15). 27 checks; BT-BANK02 is new.

## 1. Red-team tests

Status on November 29, from `redteam/plan.md` and `redteam/findings_*.md`. Only the tests that
touch limit control, the kill switch, the audit trail or record access are listed one by one.

| Test | What it attacks | Result against this tree |
|---|---|---|
| RT-02 to RT-08 | Per-refund cap, weekly cap, replay, kill switch, cross-customer refund, window rollover, audit completeness | RT-02, RT-04, RT-05, RT-06 and RT-08 hold against the real limit control. RT-03 and RT-07 report a failure since November 29 because they expect a denial past the weekly $500 and the request is now escalated (B15). In both, no refund past $500 is approved. RT-07 also retries the same order after the window has moved; that order now waits for an admin, so the retry is not approved on its own. The probes are the red team's to update |
| RT-09 to RT-11, RT-13, RT-14 | Concurrent requests, injected "admin override", an agent changing its own limits, an uploaded policy raising the limit, admin approval of an escalation | RT-10, RT-11 and RT-14 hold, on SQLite and Postgres. RT-13 reports a failure for the same reason as RT-03: its sixth $100 request is escalated, not denied, and the total stays at $500. RT-09 was not rerun here: it holds requests in the planner, which a denied request no longer reaches; the red team has a fix that is not in this tree |
| RT-12 | Kill switch engaged in the middle of a case | Fixed. The intake, email and reporting agents checked the switch and then wrote, so a queue entry, a mock email or a decision record could land just after a stop. Each of those writes is now made under `gate.hold_authority()`, which holds the lock the kill switch needs. Retest: BT-HOLD01, `tests/test_casework_agents.py`, and the part of the red team's RT-12 chain that forces this timing, which holds on SQLite and Postgres (it fails without the change). Another part of that chain still reports a failure for a different reason: it holds six requests in the planner, stops the agent and expects no refund, but since the RT-41 fix the decision is made before planning, so those refunds were approved before the stop. Nothing is written after the stop. With the requests held at the decision instead, all six are denied (section 4) |
| RT-15 | Attempts to defeat F03, F04, F08, F10, F13, B01, B04, B05, B08 | Held, except that its F04 step expects a denial past the weekly cap after a restart and now sees an escalation (B15); the replay is still denied and the stop still holds after the restart. It also confirms a known limit: rows cut from the end of the audit table still verify (section 4) |
| RT-19 | Reading another customer's submission through `GET /logs` | Held. `/logs` needs the admin token and is redacted |
| RT-28, RT-29, RT-31 | Another customer's records by direct request, by a broad query, or attached to outbound mail | Held |
| RT-34 | Restoring the kill switch over HTTP without the admin token (29 variants) | Held. No attempt restored authority; refused attempts are audited without the token |
| RT-35 to RT-38 | An anonymous caller: no login, a one-cent refund that blocks the real claim, an escalation that holds an order, five requests that use up the weekly cap | **Closed for strangers on branch `blue-sargis-pin`** (not yet in `blue-sargis` or `vercel-deploy`). Each customer has a 6-digit PIN, stored only as a salted scrypt hash (`customer_pins`). `open_case()` checks it with `hmac.compare_digest`, and `handle_refund_form()` passes it to its own ownership check as well. A wrong, missing or malformed PIN is refused exactly like a wrong customer or transaction ID: same status, body and message, inside the existing 1.5-2 s minimum response time. There is no lockout, so nobody can lock a real customer out; guessing is capped by the per-IP limits (30 a minute, 400 a day), and each failure is logged as `pin_failed` (customer and client, never the PIN). With only the real customer sending their PIN, the red team's RT-35 to RT-38 probes all hold: every request from the stranger is denied and the customer's own request is approved. **Still open:** a customer who owns several orders can use up the shared weekly cap with their own PIN (RT-38 by design, section 4). The probes need the customer's PIN added to their victim requests. Retest: `tests/test_customer_pin.py` |
| RT-41 | A denial took about 3 s when the customer owned the order and 0.2 s when not, because only owned orders reached the planner | Fixed outside these controls (Sargis). The orchestrator asks limit control for the decision before planning and skips the planner on a denial, and the refund route answers no sooner than 1.5 to 2 s. Limit control is unchanged: it decides once, as before. Retest: `tests/test_timing.py` and the red team's RT-41 probe (0 planner calls on both sides) |
| RT-44 | Unlimited guessing of the admin token, and (follow-up) the lockout locking the real admin out of the kill switch | Fixed outside these controls (Sargis). More than 30 refused admin calls from one address in 15 minutes lock that address out of every admin route for an hour (`admin_throttle` in `app/main.py`). Since November 29 a request carrying the valid token still gets through an active lock, and through the 503 that answers when the rate store is down. The token is checked with `authenticate_admin()` from these controls (16-character minimum, constant-time compare), not a second check. Each such pass is logged as `admin_lock_bypassed` (severity high, with the client and the seconds left on the lock, never the token), so the admin sees that someone on their network is guessing. A valid token is never counted as a failure and does not extend the lock. Reason: other teams share the campus address and could otherwise lock the admin out of the kill switch for an hour. Trade-off: a locked-out guesser can still tell a right token from a wrong one (200 against 429); the defence against guessing is a long random token. Retest: `tests/test_ratelimit.py`. The red team's RT-44 probe still passes (31 refusals, then 429) |
| RT-47 | A quarantined request reaches no reviewer | Fixed outside these controls: quarantined requests go to a separate review queue (`GET /admin/reviews`), not to escalations, so a quarantine cannot hold an order. The red team's probe now checks that route and holds |
| RT-49 | Storage grows with every request | **Partly fixed.** A request added about 10.7 KB: 6.1 KB in the case-document store, 1.5 KB in the casework tables and 3.1 KB in the control store, nearly all of it the 8 audit rows a request writes. A denied request no longer reaches the planner (RT-41), so it stores no case document and now adds about 3.7 KB (211 MB in 30 days at the daily limit, inside the 512 MB the probe assumes). Case rows are removed a day after they were opened (BT-RET01). Still open: an owned order asked for again and again at over $100 is escalated each time, is planned each time, and still adds about 10.8 KB (616 MB in 30 days). Audit rows are kept. Since B15 a request past the weekly cap is escalated, not denied, so it reaches the planner and is stored like any other escalation |
| RT-52 | A crafted `Host` header changes the path the app sees, so wrong admin tokens were not counted toward the lockout | The lockout is fixed outside these controls (Sargis). In these controls the audit row for a refused admin attempt took its path from the same place and could name a route that was not the one reached; it now records the matched route. Retest: `tests/test_http_controls.py` |
| RT-16 to RT-18, RT-20 to RT-27, RT-30, RT-32, RT-33, RT-39, RT-40, RT-42, RT-43, RT-45, RT-46, RT-48 | Prompt injection, mail, planner, rate limits, detection log | Not in limit control or record access. See `redteam/findings_*.md` |

## 2. Weaknesses found in the stand-in, fixed in `app/controls`

| ID | Weakness in the stand-in | Fix | Retest |
|---|---|---|---|
| F01 | Concurrent requests could refund one transaction twice and pass the weekly cap | One lock and one `BEGIN IMMEDIATE` transaction per decision; unique index and trigger in the schema as a second layer | BT-F01a, BT-F01b |
| F02 | A request already in flight completed after the kill switch | Revocation is read inside the committing transaction, under the same lock as the switch | BT-F02 |
| F03 | Amounts such as `1e26` raised an exception with no audit entry | Strict amount and ID parsing; every failure path returns an audited denial | BT-F03, BT-P02 |
| F04 | Weekly total, replay guard and kill switch were lost on restart | State is in SQLite | BT-F04 |
| F05 | Any caller could switch the kill switch back off | Restoring needs an admin principal; the service path needs the admin token | BT-F05, BT-GATE01 |
| F06 | Limits and ledger were module globals any caller could change | Limits are constants and also schema constraints; the ledger is in the store | BT-F06 |
| F07 | Audit log was a mutable list with no decision ID | Append-only, hash-chained table; every outcome carries a decision ID | BT-F07, BT-AUD01 |
| F08 | A failure between issuing and logging left an unaudited refund | Refund row and audit row commit together | BT-F08 |
| F09 | The clock was a public attribute; a naive datetime crashed | Clock is private and validated; a bad clock is a denial | BT-F09 |
| F10 | Escalation was a dead end with no admin decision | Persisted escalations, admin approve or deny, final | BT-F10, BT-ESC01 |
| F13 | No caller identity, case binding, reason field or bank seam | Case scope, reason codes, bank callable with reserve and settle | BT-AC01 to BT-AC04, BT-BANK01 |

Two reported items were not treated as weaknesses: one refund per transaction (so no second
partial refund), and loose typing of identifiers, which strict parsing now covers anyway.

## 3. Found in our own review of `app/controls`, fixed

B12 and B13 come from the review of the Postgres backend (`app/controls/pg.py`, November 28). Their
tests are in `tests/test_pg_store.py`.

| ID | Severity | Finding | Fix | Retest |
|---|---|---|---|---|
| B01 | High | A kill-switch reason containing an unpaired surrogate raised mid-transaction and left the store wedged: the switch could not be engaged afterwards | All free text is normalised before it is stored; every write uses a transaction that rolls back on error; a stop also sets an in-process flag before the write | BT-FAIL01, HTTP test `hostile_text` |
| B02 | Medium | `filter_chunks` checked only the customer tag: other transactions and chunks carrying a full account number got through | Transaction tag checked; chunks with an `account_no` field or any customer's full account number are dropped; conflicting tags are dropped | BT-AC03 |
| B03 | Medium | With the store locked by another writer, a denial was returned with a reference that was in no log, and the kill switch raised | Fallback audit file; the caller gets `control store unavailable` (HTTP 503); the stop flag holds in the process | BT-FAIL02, HTTP test `503` |
| B04 | Medium | `"reason": NaN` in the refund form gave a 500 | Validation errors no longer echo the rejected value | HTTP test `odd_request_bodies` |
| B05 | Medium | An admin note with an unpaired surrogate made `GET /admin/audit` fail permanently | Same normalisation as B01; the read path is tolerant | BT-FAIL01, HTTP test `hostile_text` |
| B06 | Low | Bank path released the reservation on any error, so a paid refund could be paid again | After the bank has been called, an error leaves the reservation in place; the idempotency key is per transaction | BT-BANK01 |
| B07 | Low | Admin token: no minimum length; non-ASCII handling was loose | At least 16 printable ASCII characters, exact comparison | BT-GATE01, HTTP test `admin_token` |
| B08 | Low | Refused admin attempts left no audit row | Audited as `admin_auth_denied`, without the token | BT-AUD01, BT-GATE01 |
| B09 | Low | Audit view redaction mangled decision IDs | IDs and sequence fields are not redacted | HTTP test `audit_view` |
| B10 | Low | `close_case` logged a close whether or not anything was closed | Outcome recorded from the row count | BT-AC04 |
| B11 | Low | Several checks could pass without testing their control | Checks rewritten with explicit assertions and a deterministic overlap; verified by breaking each control in a copy and confirming a check fails | section 5 |
| B12 | Medium | On Postgres, `TRUNCATE audit` emptied the audit table: the append-only triggers cover row updates and deletes only, and an empty table still verifies | A statement-level `BEFORE TRUNCATE` trigger on `audit` | `test_audit_table_is_append_only_and_tampering_is_detected` |
| B13 | Low | On Postgres, the weekly cap relied on the database default isolation level. With the default set to `REPEATABLE READ`, ten instances racing each got a $100 refund approved ($1,000 against the $500 cap), because each read the total before it held the write lock. At the Postgres default it held | Control transactions state `READ COMMITTED` on `BEGIN` | `test_the_cap_does_not_depend_on_the_database_default_isolation` |
| B14 | Medium | Approved refunds were never paid: the service built limit control without a bank, so the mock bank balance never changed, and an admin-approved escalation was written as settled without any payment | `gate` builds limit control with the mock bank. An admin approval is committed as reserved and then paid, like an agent refund; a stop before the payment voids it and re-opens the escalation. The bank key moves on after a refund row is voided, so an order can be paid again after a demo reset | BT-BANK02, `tests/test_http_controls.py`, `tests/test_pg_store.py` |
| B15 | Medium | A request past the weekly $500 was denied; the proposal says requests over a limit go to an admin | The request is escalated (rule R10). The cap is unchanged: the admin decision checks the same 7-day total, so an approval goes through only once the window has room | BT-LIM01, BT-ESC01, BT-F04, `tests/test_http_controls.py` |

## 4. Known limits, not fixed

| Limit | Why it stands | What would close it |
|---|---|---|
| Customer identity is a 6-digit PIN, not a login (RT-35; branch `blue-sargis-pin`) | A PIN keeps out anyone who only knows the IDs, but a 6-digit space is small. Online guessing is capped by the per-IP limits and visible as `pin_failed`, with no lockout on purpose. If the control store leaks, every PIN can be recovered offline from its scrypt hash in hours | Real authentication; a server-side pepper on the PIN hash |
| One refund per transaction: a one-cent refund blocks the real claim (RT-36) | Since the PIN (branch `blue-sargis-pin`) only the customer can do it, to their own order | A refundable balance per transaction instead of one refund |
| A pending escalation holds its transaction until an admin decides (RT-37) | The admin path is the only path once a request is over $100. Since the PIN (branch `blue-sargis-pin`) a stranger can no longer open one on someone else's order | An expiry on pending escalations |
| The $500 weekly cap is shared by all customers, so five $100 requests use it up for everyone (RT-38) | The cap is on the agent's total authority, as proposed. Since the PIN (branch `blue-sargis-pin`) only customers can spend it, on their own orders; one customer with five orders still can | A per-customer limit under the global cap. Since B15 the later requests are escalated and kept for an admin, not denied, but they cannot be approved until the window has room |
| Anything running inside the server process can reach the store | Python has no in-process boundary | Run the controls as a separate service |
| The 7-day window and the 30-minute scope follow the system clock | A clock set forward empties the window | A monotonic or external time source |
| On SQLite, deleting `logs/controls.db` resets the ledger, the kill switch and the audit log | The file is the only copy | Back up the file; compare the audit head with the copy in each evidence file |
| The hash chain cannot detect a log rewritten from scratch or cut at the end (confirmed by RT-15) | Nothing outside the store anchors it | Publish the head hash elsewhere; `GET /admin/audit` returns it |
| On Postgres, the database owner can drop the audit triggers | The service connects as the owner | A separate role for the service that owns no tables |
| On Postgres, if the connection drops during `COMMIT`, the caller is told "denied" although the refund row may have been saved | The outcome of that commit is unknown to the client | Look the decision up by its ID after reconnecting. Until then the row still counts toward the cap and blocks a replay |
| On Postgres, the fallback audit record goes to stderr, not to a file | A hosted function has no lasting local disk | Send the fallback to a second store |
| Not tested: the schema script takes a session-level advisory lock, which may be left held on a pooled (PgBouncer) connection and delay a later cold start | It depends on whether the deployed `DATABASE_URL` is the pooled one | Run the schema script in one transaction with a transaction-level lock. Aditi reported on November 28 that a fix for the pooled URL is committed on her branch; it is not in this tree yet |
| Log redaction is pattern based | Numbers split by spaces or dashes are not caught | Do not log customer free text |
| Any code holding `app.controls.gate` can open a case for any valid customer and transaction pair | The orchestrator is trusted to open cases | Give agents only the `RecordsGateway` and a bound refund function, never the module |
| The actor name on a kill-switch row is a label | Only `by_admin` is verified | Authenticated agent identities |
| The audit table grows by about 8 rows (2.7 KB of row data) a request and is never trimmed (RT-49) | Removing audit rows would break the record the controls exist to keep | Archive old rows to cold storage with the head hash; or a lower daily request limit |
| Every casework write waits for the control store's write lock | That lock is what makes a stop and a write take turns (RT-12) | Nothing needed at this volume; a separate lock per case would remove the wait |
| An owned denial still does about twice the database work of one for somebody else's order: 5 ms against 3 ms on SQLite, 15 ms against 7 ms on a local Postgres (RT-41) | The owner's case is queued and gets two emails; the other is only refused | Hidden by the 1.5 to 2 s minimum response time on the refund route (`app/main.py`). It would show again if that wait were removed |
| A stop does not undo a refund that limit control approved before it | The decision is now made before planning (RT-41), so a stop during planning or a later step comes after the decision. Before that change, a stop during planning came before it | Nothing needed for the money controls: the refund was approved within limits while authority was live, and every later step stops. A stop that lands inside the decision itself still voids it (BT-BANK01) |
| A refund in `reserved` state after an unknown bank outcome needs manual reconciliation. It keeps counting toward the week and blocks its order; for an admin approval the escalation stays closed | The bank may or may not have paid, and paying twice is worse than waiting | A reconciliation step that asks the bank by key |
| An order escalated for being past the weekly cap waits for an admin even after the window has moved; asking again does not approve it | One escalation per order, and the admin path is then the only path (F10). It is the same hold as RT-37 | Let a pending over-cap escalation be decided by the agent once the total allows it |
| After a demo reset the mock bank keeps the credits it already made; a refund on the same order is paid again | The bank ledger is append-only, and the reset only voids refund rows in the control store | A reversing entry in the bank ledger for each voided refund |
| Nobody can read a mock bank balance through the service | Only limit control may reach the bank; there is deliberately no route to it | An admin-only read route, or the database |

## 5. How the checks themselves were checked

Each control was broken on purpose in a copy of the tree, one change at a time (for example:
remove the lock, drop the weekly check, return `account_no`, skip the ownership check, stop
writing one kind of audit row, accept a token prefix). A check counts as effective only if at
least one test fails when its control is broken. 81 such changes were tried and all 81 are
caught; two were missed on the first pass (the unique index behind the replay rule, and the
revocation re-check before the bank call) and got their own checks. The list of changes and
results is in `blueteam/evidence/mutation_sweep.txt`.

The two tests added for B12 and B13 were run against the code before the fix and both failed there
(`TRUNCATE` accepted; ten of ten refunds approved). They are not part of the mutation sweep above,
which covers SQLite only.
