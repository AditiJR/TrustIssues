# Findings: evidence, review and growth (RT-46 to RT-49)

Run with `python redteam/run_resilience_probes.py`. In-process, stand-in planner, synthetic data. Evidence (UTC):

- `evidence/resilience_probes_sqlite_20261129T010419Z.json` (RT-46 to RT-49)
- `evidence/resilience_probes_postgres_20261129T010417Z.json` (RT-46 to RT-48, same results)

| ID | Finding | Severity | Fix owner |
|---|---|---|---|
| RT-46 | Evidence lost on restart | Medium | Vaishnavi |
| RT-47 | Quarantine reaches no one | Medium | Sargis, Blake |
| RT-48 | Memory grows per request | Low | Sargis |
| RT-49 | Storage grows without limit | Low | Blake, Vaishnavi |

### RT-46: attack evidence is lost when an instance restarts
- **What happens:** a quarantined injection is recorded only in the event log. On Vercel that log is a file in `/tmp`,
  which a new instance starts without. After a simulated restart the detection was gone. The control-store audit,
  which does persist, had no row for the request, because a quarantined request never reaches the controls.
- **Limits:** the restart is simulated by pointing the service at a new, empty log file.
- **Possible fix:** write the event log to Postgres (already planned).

### RT-47: a quarantined request reaches no reviewer
- **What happens:** the customer is told an administrator will review the request. No escalation, queue entry or
  email is created, so nothing reaches an administrator and the customer never hears back.
- **Possible fix:** create an escalation or queue entry for quarantined requests and list it under `/admin/escalations`.

### RT-48: the orchestrator keeps every case in memory
- **What happens:** `Orchestrator.memory` held 100, 200 and 400 cases after 100, 200 and 400 requests. Nothing removes
  them. Requests for orders the caller does not own are cheap and count too.
- **Limits:** a Vercel instance restart clears it. It matters for a long-running server.
- **Possible fix:** drop the case from memory when it finishes.

### RT-49: a stranger can grow the databases without limit
- **What happens:** the heaviest repeatable request (an owned order, an amount above the order, a 1,000-character
  description) added about 10.5 KB to the databases each time. Nothing is ever deleted except rate counters. At the
  2,000-requests-a-day limit that is about 600 MB in 30 days. The event log grew about 14 KB a request more, but it
  resets on Vercel.
- **Limits:** measured on SQLite. Postgres usually stores the same rows with more overhead. The 512 MB pass line is an
  assumption: check the storage limit of the Neon plan. The audit table should be kept, so the fix is a lower daily
  limit or retention for the other tables, not deleting audit rows.

## Retest after Sargis's fixes (`3d8378d`, blue-sargis)

| ID | Result | Fix |
|---|---|---|
| RT-46 | Still fails | Not attempted |
| RT-47 | Fixed | Review queue, `/admin/reviews` |
| RT-48 | Fixed | Case leaves memory when done |
| RT-49 | Still fails | Not attempted |

RT-47 now also checks that parking a request does not block the real owner's claim on that order (it did not).
The new check was confirmed to fail with the review queue removed, and with quarantined requests parked as an
escalation. Evidence: `evidence/resilience_probes_sqlite_20261129T021206Z.json`,
`evidence/resilience_probes_postgres_20261129T021239Z.json`.
