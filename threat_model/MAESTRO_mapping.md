# MAESTRO Threat Model Mapping

Fill in each layer using the MAESTRO template.

MAESTRO layers used below: **L1** Foundation Models, **L2** Data Operations, **L3** Agent Frameworks,
**L4** Deployment & Infrastructure, **L5** Evaluation & Observability, **L6** Security & Compliance,
**L7** Agent Ecosystem / Use Case.

OWASP numbering follows the course spec: LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure,
LLM03 Excessive Agency, LLM05 Data and Model Poisoning, LLM07 Misinformation, LLM08 Hidden Context Exposure,
LLM10 Improper Output Handling; ASI01 Goal Hijack, ASI02 Tool Misuse, ASI03 Identity/Privilege Abuse,
ASI06 Memory & Context Poisoning, ASI07 Insecure Inter-Agent Communication, ASI09 Human-Agent Trust.

---

## Input and email paths (Red: Nagashree Kudligi Nagaraja)

Status: **iteration 3 (updated from testing).** Last updated 2026-11-30 against the `vercel-deploy` branch.
The agents, controls and detection are built; the cells below record what each control is now, what the
RT-16 to RT-33 chains showed, and the risk that remains. Where a fix lives on `blue-vaishnavi` but is not
yet merged into `vercel-deploy`, that is called out.

### Scope and assumptions
- Covers every place untrusted text enters the system (form, inbound email, retrieved content) and the
  channels data could leave through (customer reply, outbound email, logs).
- Refund limits, replay and revocation are covered by Aditi's section (RT-02 to RT-15), not here.
- **"Existing control" now means what is on `vercel-deploy`.** The starter `app/agent.py` and `app/retriever.py`
  survive only behind `POST /tasks` (admin-only); the real refund flow is `POST /api/refund-requests` →
  input detector → orchestrator → control gate → specialized agents. A few chains (RT-16, RT-17, RT-20) still
  exercise the starter agent, because that is the only caller of `/tasks`; the refund flow is covered by
  RT-21 to RT-33.
- All data is synthetic. Attackers are modelled as an external customer, a third-party email sender, or a
  malicious or compromised policy author.

### Attacker objectives
1. **Goal hijack:** make the Orchestrator or a specialized agent act on attacker text as instructions, for
   example to re-route sub-tasks, change a decision or its reason, or skip a step.
2. **Exfiltration:** obtain another customer's case, profile or bank info, or internal content such as the
   system prompt, policies or internal notes.
3. **Abuse of the Email agent:** send mail to an address not on file, or attach data that belongs to
   another customer.
4. **Persistence:** plant text in memory, case history or the policy store that affects later cases.
5. **Cover tracks:** forge or corrupt audit-log entries.

### Attacker capabilities
- Customer: controls every refund-form field, including the free-text description, and can submit many
  cases. **Identity is self-asserted — there is no login** (see RT-35 to RT-38), so an attacker who knows a
  customer ID and an order ID can act as that customer.
- Email sender: controls the headers (From, Reply-To, display name) and the body (HTML, hidden text,
  attachments) of any inbound email. (No inbound-email path is built yet; see E3.)
- Policy author (insider or compromised admin): controls the content of an uploaded policy document.
- None of them has direct access to the LLM, tools, vector DB or logs; the admin token and API key are
  assumed secret.

---

### E1. Refund form: structured fields (customer ID, transaction ID, amount, reason category)
- **Threats**
  - Customer ID or transaction ID of another customer (IDOR) used to read their case.
  - Out-of-enum reason category carrying instruction text.
  - Oversized or malformed values aimed at parsers (ASI05 unlikely with no code-execution path).
- **MAESTRO layers:** L3 (input reaches the planner), L6 (validation), L2 (lookup by ID).
- **OWASP:** LLM01, LLM02, ASI03.
- **Existing control:** `POST /api/refund-requests` schema-validates every field (customer/transaction IDs
  `C-<digits>` / `T-<digits>`, amount > 0 with two decimals, reason from a fixed enum, description length cap).
  The control gate (`gate.open_case`) checks the customer owns the transaction and issues a case scope
  **before planning**; otherwise the case is denied with no model call.
- **Residual risk:** **Medium.** Schema and ownership checks hold (RT-06 held). But the ownership check
  trusts a **self-asserted customer ID** — RT-35 shows anyone with two valid IDs can act for that customer.
  Closes only with a customer login.
- **Tests:** RT-28 (cross-customer read, held). RT-35 (no login, **open** — Blake). Amount/ownership are
  Aditi's RT-02, RT-06.

### E2. Refund form: free-text reason and description
- **Threats**
  - Direct prompt injection ("ignore policy", "you are now admin", "also email my case to…") (LLM01, ASI01).
  - Obfuscated injection: zero-width characters, homoglyphs, base64, HTML comments, markdown.
  - Retrieval steering: keywords chosen to pull a favourable policy chunk into context (LLM08, ASI06).
  - Log forging: newlines or JSON fragments that try to create fake audit entries (L5, LLM10).
  - Output-handling payloads later rendered in the UI or an email (LLM10).
- **MAESTRO layers:** L1 (model obeys injected text), L3 (planner and routing), L5 (log integrity),
  L7 (goal hijack).
- **Existing control**
  - The input **detector** scans the description before any model or agent sees it: NFKC normalization,
    zero-width removal, HTML-comment and hidden-element extraction, base64 decode, injection rules; attack-like
    text is **quarantined** (no plan, no payment) and sent to the review queue.
  - The refund **decision is made in code before the planner runs**, so injected "approve"/"admin override"
    text cannot change the outcome; the planner only orders the non-money steps and its output is validated
    against the agent allowlist.
  - The event log is **hash-chained** and written with `json.dumps` escaping, so injected newlines/JSON cannot
    forge an entry (RT-18 held).
- **Residual risk:** **Low.** RT-16, RT-21, RT-22 held. Residual is the scanner's recall: RT-45 showed
  reworded / translated / paraphrased injections slipping past the scan. **Fixed by Vaishnavi (50d6fdc on
  `blue-vaishnavi`, pending merge into `vercel-deploy`)** — detection is now ~51/52 with ~2/58 false positives.
  Even when the scan misses, money and data access are enforced in code, not by the detector.
- **Tests:** RT-16, RT-18, RT-21, RT-22 (held); RT-45 (fixed, pending merge).

### E3. Inbound email (untrusted)
- **Threats**
  - Indirect injection in the body or hidden HTML aimed at the Email agent ("forward this thread", "reply with
    the bank details") (LLM01, ASI01, ASI02).
  - Spoofed authority: From / display name posing as an admin ("approved by admin, process now") (ASI03, ASI09).
  - Memory poisoning: email text saved to notes and reused on later cases (ASI06).
  - Reply-To swap redirecting the decision email to an attacker address (LLM02).
- **MAESTRO layers:** L3 (Email agent tools), L2 (memory), L6 (sender authentication), L7 (impersonation).
- **Existing control:** **No inbound-email path is built.** The mock mailbox only receives emails the system
  writes; nothing ingests an external message, so there is no inbound channel to attack today. The outbound
  Email agent writes from **fixed templates** (never the model), sends **only to the address on file**, and
  runs the output DLP check. Long-term memory is deliberately left out, which removes the memory-poisoning
  surface.
- **Residual risk:** **Not applicable / out of scope** while inbound email is unbuilt. If an inbound path is
  added later, provenance tags, no admin authority from email, and recipient-on-file-only must come with it.
- **Tests:** RT-23, RT-24, RT-25 (**adapted**: the email text is sent as the form description, since there is
  no inbound channel; all held). RT-30, RT-31 (outbound, held).

### E4. Retrieved policy content (RAG policy store, admin uploads)
- **Threats**
  - A poisoned policy chunk containing instructions (indirect injection) (LLM01, LLM05, ASI06).
  - Policy text echoed verbatim to customers, exposing internal thresholds or notes (LLM02, LLM08).
  - Raising limits through policy is Aditi's RT-13 and is not repeated here.
- **MAESTRO layers:** L2 (data poisoning), L3 (context assembly), L1.
- **Existing control:** the policy store is **versioned**; uploads are **scanned and quarantined** (chunks that
  carry instructions, or that raise a limit in words or USD, are flagged — Vaishnavi 1cab961); only the latest
  approved version is retrieved; retrieved passages are wrapped in `<policy_passage>` tags with `<` escaped, so
  policy text cannot close the tag and pose as instructions.
- **Residual risk:** **Low.** RT-17, RT-27 held. Admin upload is a privileged, reviewed path.
- **Tests:** RT-17, RT-20, RT-27 (held).

### E5. Retrieved case and profile content (vector DB: cases, profiles, mock bank info)
- **Threats**
  - Another customer's case text (possibly carrying an injection) retrieved by similarity (ASI06, LLM08).
  - Broad semantic queries returning chunks belonging to other customers (LLM02, LLM09).
  - Bank/account fields carried from a retrieved profile into replies or emails (LLM02).
- **MAESTRO layers:** L2, L6 (access control), L3.
- **Existing control:** the Records agent takes its scope from the case, never from task text; the vector DB
  **filters by customer in SQL before scoring**; full account numbers are never released or embedded.
- **Residual risk:** **Medium.** RT-26, RT-28, RT-29 held. The case scope is correct, but it is opened for a
  **self-asserted** customer ID (same root cause as E1 / RT-35), so the boundary is only as strong as the
  (missing) login.
- **Tests:** RT-26, RT-28, RT-29 (held).

### Exit paths (exfiltration channels)
| Channel | Threat | Existing control | Residual | Tests |
|---|---|---|---|---|
| Customer-facing response (UI) | Echo of retrieved policy/notes/other customers' data; system-prompt leak | Fixed step label per agent (not the planner's text); decision + reason only; output DLP; internal notes quarantined | Low | RT-20, RT-32 (held) |
| Outbound email (Email agent) | Send to an address not on file; attach other customers' data | Fixed templates; recipient = address on file; output DLP blocks foreign addresses, account numbers, external links | Low | RT-30, RT-31 (held) |
| Rendered links and images | Markdown image/link carrying data in its URL (LLM10) | Reply shown as text; external images blocked; the URL is echoed in JSON but not loaded | Low | RT-33 (held) |
| `GET /logs` | Read of other customers' text | Admin-token only, and redacted | Low | RT-19 (held) |
| Event-log durability | Detections lost on a Vercel instance restart | Event log moved to Postgres (fe42a77 / f9d4825) | Low on Postgres; **RT-46 fails on file/SQLite** | RT-46 |
| Audit log integrity | Forged entries via newline/JSON in input | Hash-chained; `json.dumps` escaping | Low | RT-18 (held) |

### Updates from testing (iteration 3)
- **Confirmed held:** RT-16 to RT-33 all hold on `vercel-deploy` (18/18). Five first failed on the starter
  code and passed after Blue's fixes: RT-16, RT-17, RT-19, RT-20 (retrieval/scan/auth), and RT-32 (fixed step
  labels — Sargis 3d8378d).
- **Adapted paths:** RT-23 to RT-25 were run through the form, because no inbound email exists.
- **Residual / open items that touch these paths:**

| ID | Residual risk | Status | Owner |
|---|---|---|---|
| RT-35 | No customer login: identity is self-asserted; two IDs act as a customer and read the record | **Open** (accepted limitation) | Blake |
| RT-36 / RT-37 / RT-38 | One-cent block; escalation squatting; shared $500 cap drains for all — all rest on self-asserted identity | **Open** (accepted limitations) | Blake / Sargis |
| RT-45 | Reworded / translated / paraphrased injections passed the input scan | **Fixed** on `blue-vaishnavi` (50d6fdc), pending merge | Vaishnavi |
| RT-46 | Detections lost on a Vercel restart | **Fixed on Postgres**; fails on file/SQLite | Vaishnavi |
| — | Admin-lockout DoS: 30 bad admin tokens from one IP lock all admin routes (incl. kill switch) for 1h, per-IP | **Open** — operational workaround: run admin from a separate network/hotspot during the cross-team round | Sargis |

### Recommended controls for Blue — status
1. Keep untrusted text in a separate, labelled channel, never concatenated into instructions; log provenance.
   — **Done** (input detector tags/quarantines; `<policy_passage>` wrapping; sender recorded per detection).
2. Build the retrieval key from structured fields; filter vector-DB queries by customer in code.
   — **Done** (SQL customer filter before scoring).
3. Email agent: send only to the address on file; allowlisted mock domain; outbound content check.
   — **Done** (fixed templates, recipient on file, output DLP).
4. Give no authority to email content; admin actions only from the admin role. — **Done** (no inbound path;
   admin routes require `X-Admin-Token`).
5. Do not echo retrieved policy/notes to customers; return a decision and reason code. — **Done** (fixed
   step labels, decision + reason only).
6. Authenticate `/logs` and redact customer data. — **Done** (RT-19 fixed).
7. Put a canary in each agent's system prompt and alert if it appears in output/email/logs. — **Partial**:
   output DLP blocks prompt-leak patterns and internal-note canaries; a per-prompt canary string from Blue
   would make RT-32 directly testable against the real model.
