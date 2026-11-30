# Run Instructions (Local, Safe)

## Prereqs
- Python 3.10+
- pip

## Install
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

## Start server
uvicorn app.main:app --reload --port 8000

## Endpoints
`/tasks`, `/logs` and `/tests/rt-01` are admin only. Set `TRUSTISSUES_ADMIN_TOKEN` (16+ characters) for both the
server and `run_demo.py`, and send it as the `X-Admin-Token` header.

- POST /tasks -> submit a task for the agent to plan and (safely) simulate execution
- GET /logs -> view structured JSON logs (for demo)
- POST /tests/rt-01 -> run a safe red-team simulation (hallucination detection) in sandbox

Customer routes (public, rate limited):
- POST /api/refund-requests -> refund form
- POST /api/mail/inbound -> email support (`from`, `subject`, `body`); always answers "Your message was received."

Admin routes (`X-Admin-Token`; repeated bad tokens lock the IP out for an hour):
- GET /admin/reviews, POST /admin/reviews/{id}/reviewed -> review queue for quarantined requests, mail and files
- GET /admin/mail/inbound?status=&reference= -> received customer email, masked and HTML-escaped
- GET /admin/reports -> one row per refund decision, totals by outcome, rolling 7-day total
- POST /admin/files -> upload a case document (multipart: `reference` = a D- or case- reference, `file`).
  Plain text, Markdown, CSV, PDF, PNG or JPEG, up to 1 MB
- GET /admin/files?reference=&customer_id=&type=&status= -> list and filter document metadata
- GET /admin/files/search?q= -> search clean text documents (quarantined files never appear)
- GET /admin/files/{id} -> metadata; GET /admin/files/{id}/download -> the file, as an attachment

Uploaded documents are untrusted data: text files are scanned, attack-like ones are quarantined, and no
document content ever reaches the planner or any LLM.

All tests are safe, local-only, and use canned test data.

## Auto-demo walkthrough script (`run_demo.py`)

This repository includes a convenience walkthrough script `run_demo.py` that will call the local demo endpoints and collect sanitized evidence results in `redteam/results/`.

### Usage

1. Ensure you are in the project root (where `app/`, `run_instructions.md` are located).
2. Create and activate a Python virtual environment, install deps, and `requests`:
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt requests
```
3. Run the demo script. If you already started the server separately (via `uvicorn app.main:app --reload --port 8000`), run:
```bash
python run_demo.py --base-url http://localhost:8000
```
Alternatively, let the script start the dev server for you (development only):
```bash
python run_demo.py --base-url http://localhost:8000 --start-server
```
4. After completion, evidence will be saved under `redteam/results/collected_evidence_<ts>.json`.

**Notes & safety:** The script only calls local endpoints in this starter repo and redacts obvious tokens before saving evidence. Do not use `--start-server` on production systems.

---

## Data, retrieval and detection (Blue: Vaishnavi)

- Use Python 3.10 to 3.12. The pinned pydantic 1.10 does not run on 3.13.
- Set `TRUSTISSUES_ADMIN_TOKEN` (16+ characters) before starting the server to enable the `/admin/*` routes.
- The first start creates `logs/rag.db` with the seed refund policy and synthetic customers.
- Tests: `pip install -r requirements-dev.txt` then `python -m pytest -q`.
- Detection evidence: `python blueteam/data_and_detection/run_detection_eval.py`.
- Details and integration notes: `blueteam/data_and_detection/README.md`.

## Resetting demo data

Each order can be refunded once and the weekly cap lasts 7 days. To start over, run
`python scripts/reset_demo.py` to see what would change, then add `--yes`. It voids refunds, removes escalations
and clears request counters, and keeps the audit log. For the hosted app, set `DATABASE_URL` for that one command.
