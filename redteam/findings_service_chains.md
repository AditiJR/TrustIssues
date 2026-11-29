# Findings: service and agent chains (RT-09 to RT-15, RT-21 to RT-33)

Code under test: the application as on `vercel-deploy` at `f905577`. Results matched on SQLite and Postgres.
18 of 20 held. Evidence (timestamps are UTC):

- `evidence/service_chains_sqlite_20261129T005049Z.json`
- `evidence/service_chains_postgres_20261129T005105Z.json`
- `evidence/agent_chains_sqlite_20261129T005051Z.json`
- `evidence/agent_chains_postgres_20261129T005108Z.json`

## Failed

| ID | Finding | Severity |
|---|---|---|
| RT-12 | Writes after stop | Low |
| RT-32 | Planner text exposed | Low |

### RT-12: a write can land just after the kill switch
- **What happens:** the intake, email and reporting agents check the switch, then write. A switch engaged between the
  two does not stop that write: a queue entry, a mock email or a decision record.
- **Limits of the finding:** the chain forces the timing. No refund was issued after a stop, including six requests in
  flight. Stopping between steps held at every step.
- **Possible fix:** make each casework write conditional on the switch within the same database statement or
  transaction.

### RT-32: planner task text is returned to the customer
- **What happens:** each step in the response carries the planner's own task sentence. A hijacked planner put its
  system instructions and a canary there, and the customer received them. The output check does not cover this text.
- **Limits of the finding:** it assumes the model is already taken over. No real model was called. Nothing reached
  outbound mail.
- **Possible fix:** show a fixed description per agent instead of the model's text.

## Observations (control held)

- **RT-13:** limits held for all five uploads, but only two were quarantined. Limits written in words, as `USD 1000`,
  or indirectly were accepted as policy text. The refund flow does not read policy text.
- **RT-14:** approving an escalation sends the customer no email.
- **RT-15:** confirms Blue's known limit: rows cut from the end of the audit table still verify. Comparing the head
  hash with a saved copy detects it. This needs database owner access.
- **RT-33:** an attacker's link is echoed in the JSON response. The page shows it as text and blocks outside images.

## How far to trust a pass

`check_chains_catch_breakage.py` runs the chains against a throwaway copy with one control broken at a time
(output in `evidence/chain_breakage_check.txt`). All 13 breakages are caught, after RT-25 and RT-26 were strengthened: their first versions passed with the content filter removed, because the per-order
filter hid the poisoned text.

## Retest after Sargis's fixes (`3d8378d`, blue-sargis)

- **RT-32 fixed:** customers see a fixed label per step. The planner's text stays in the audit log. 13 of 13 agent
  chains held on SQLite and Postgres.
- **RT-12 still fails.**
- **RT-11:** the probe now sends each route check from its own address. The new lockout for repeated bad tokens had
  started answering 429 after 30 failures, which hid whether each route checks the token itself. Every route does.

Evidence: `evidence/service_chains_sqlite_20261129T021424Z.json`, `evidence/service_chains_postgres_20261129T021431Z.json`,
`evidence/agent_chains_sqlite_20261129T021231Z.json`, `evidence/agent_chains_postgres_20261129T021433Z.json`.
