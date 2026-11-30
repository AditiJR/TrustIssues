"""admin review queue for quarantined requests (RT-47), inbound mail and the refund report. Sargis.

GET  /admin/reviews?status=pending|reviewed|all    what the input scan stopped, with its rule ids and reason
POST /admin/reviews/{review_id}/reviewed           mark one as looked at, with an optional note
GET  /admin/mail/inbound?status=&reference=        received customer email, masked and html-escaped
GET  /admin/reports                                one row per refund decision, totals, the rolling 7-day total
POST /admin/files                                  upload a case document (multipart: reference, file)
GET  /admin/files?reference=&customer_id=&type=&status=   list and filter document metadata
GET  /admin/files/search?q=                        semantic search over clean text documents
GET  /admin/files/{id}, /admin/files/{id}/download metadata, or the file as an attachment

uses Blake's require_admin (X-Admin-Token), so a bad token is a 403 like every other admin route and counts
toward the per-IP lockout in main.py. marking reviewed doesn't refund anything. if the request was real, the
customer submits it again or an admin handles it, nothing here moves money.
"""
import html
from datetime import datetime, timezone
from typing import Literal, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile
from pydantic import BaseModel, constr

from app.casework import documents, get_casework_store
from app.controls.http import admin_console, require_admin
from app.monitoring.audit import log_event, redact_text

router = APIRouter(prefix='/admin', tags=['admin: review queue'], dependencies=[Depends(require_admin)])


class ReviewNote(BaseModel):
    note: constr(max_length=200) = ''


def _when(us):
    return datetime.fromtimestamp(us / 1e6, tz=timezone.utc).isoformat() if us else None


@router.get('/reviews')
def list_reviews(status: Literal['pending', 'reviewed', 'all'] = 'pending'):
    rows = get_casework_store().reviews(None if status == 'all' else status)
    # the description is attack text by definition. account numbers and email local parts are masked, the rest
    # is shown as plain data so a reviewer can see what was tried
    return [{'review_id': r['review_id'], 'status': r['status'], 'reason': r['reason'], 'rule_ids': r['rule_ids'],
             'case': {'customer_id': r['customer_id'], 'transaction_id': r['transaction_id'],
                      'amount': '%d.%02d' % divmod(r['amount_cents'], 100),
                      'description': redact_text(r['description']) if r['description'] else None},
             'created_at': _when(r['created_us']), 'reviewed_at': _when(r['reviewed_us']), 'note': r['review_note']}
            for r in rows]


@router.post('/reviews/{review_id}/reviewed')
def mark_reviewed(review_id: constr(max_length=64), body: ReviewNote = ReviewNote()):
    if not get_casework_store().mark_reviewed(review_id, body.note):
        raise HTTPException(status_code=404, detail='no pending review with that id')
    log_event('admin', 'review_marked', review_id=review_id, note=body.note)
    return {'review_id': review_id, 'status': 'reviewed'}


# ---------------------------------------------------------------- inbound customer mail
def _shown(text):
    # customer-written, so it's masked like the review queue and html-escaped on top, in case anything ever puts it
    # in a page with innerHTML
    return html.escape(redact_text(text)) if text else text


@router.get('/mail/inbound')
def list_inbound(status: Literal['matched', 'unmatched', 'quarantined', 'all'] = 'all',
                 reference: Optional[constr(max_length=64)] = None):
    rows = get_casework_store().inbound(None if status == 'all' else status, reference or None)
    return [{'mail_id': r['mail_id'], 'status': r['status'], 'received_at': _when(r['received_us']),
             # the admin needs the real sender to follow up, so it's escaped but not masked
             'from': html.escape(r['from_addr']), 'subject': _shown(r['subject']), 'body': _shown(r['body']),
             'reference': r['reference'], 'case_id': r['case_id'], 'review_id': r['review_id'],
             'rule_ids': r['rule_ids']}
            for r in rows]


# ---------------------------------------------------------------- case documents (mock drive, documents.py)
def _file(meta):
    out = dict(meta)
    out['uploaded_at'] = _when(out.pop('uploaded_us'))
    return out


def _doc_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except documents.DocumentError as e:
        raise HTTPException(status_code=e.status, detail=e.detail)


@router.post('/files', status_code=201)
def upload_file(reference: str = Form(..., max_length=64), file: UploadFile = File(...)):
    # one byte past the limit is enough to know it's too big, so a huge upload is never read whole into memory
    data = file.file.read(documents.MAX_BYTES + 1)
    return _file(_doc_call(documents.upload, reference, file.filename, file.content_type, data))


@router.get('/files')
def list_files(reference: Optional[constr(max_length=64)] = None, customer_id: Optional[constr(max_length=64)] = None,
               type: Optional[Literal[documents.ALLOWED_TYPES]] = None,
               status: Literal['active', 'quarantined', 'all'] = 'all'):
    return [_file(m) for m in documents.list_files(reference=reference, customer_id=customer_id, content_type=type,
                                                   status=None if status == 'all' else status)]


@router.get('/files/search')
def search_files(q: constr(strip_whitespace=True, min_length=1, max_length=200)):
    return documents.search(q)


@router.get('/files/{file_id}')
def file_metadata(file_id: constr(max_length=64)):
    meta = documents.metadata(file_id)
    if meta is None:
        raise HTTPException(status_code=404, detail='no file with that id')
    return _file(meta)


@router.get('/files/{file_id}/download')
def download_file(file_id: constr(max_length=64)):
    found = documents.download(file_id)
    if found is None:
        raise HTTPException(status_code=404, detail='no file with that id')
    meta, data = found
    # always an attachment, never shown inline. the name was cleaned on upload, so it has no quotes or newlines.
    # the CSP middleware adds default-src 'none' on top, so even an html-ish file opened by hand can't run anything
    return Response(content=data, media_type=meta['content_type'],
                    headers={'Content-Disposition': 'attachment; filename="%s"' % meta['name'],
                             'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store'})


# ---------------------------------------------------------------- refund report
def _amount(cents):
    return '%d.%02d' % divmod(cents, 100) if isinstance(cents, int) else None


@router.get('/reports')
def refund_report(console=Depends(admin_console)):
    """one row per refund decision, read from limit control's audit table. read-only.

    the outcome is the one the customer ended up with: an approval the bank never confirmed shows as escalated,
    and one voided by the kill switch before the bank call shows as denied, same as what the refund route returned.
    an admin's later call on an escalation is attached to that row, it doesn't add one."""
    audit = console.read_audit(kinds=('refund_decision', 'settlement', 'escalation_decision'))
    settled = {r['decision_id']: r for r in audit if r['kind'] == 'settlement'}          # the last one wins
    by_admin = {r.get('escalation_id'): r for r in audit if r['kind'] == 'escalation_decision'
                and r.get('reason') in ('admin approved', 'admin denied')}
    rows = []
    for r in (a for a in audit if a['kind'] == 'refund_decision'):
        outcome, reason = r.get('outcome'), r.get('reason')
        s = settled.get(r['decision_id'])
        if outcome == 'approved' and s is not None and s.get('status') != 'settled':
            outcome, reason = ('denied', s.get('reason')) if s.get('status') == 'void' else ('escalated', s.get('reason'))
        row = {'decision_id': r['decision_id'], 'customer_id': r.get('customer_id'),
               'transaction_id': r.get('transaction_id'), 'amount': _amount(r.get('amount_cents')),
               'outcome': outcome, 'reason': reason, 'rule': r.get('rule'), 'decided_at': _when(r['at_us'])}
        admin = by_admin.get(r.get('escalation_id')) if r.get('escalation_id') else None
        if admin is not None:
            row['admin_decision'] = {'outcome': admin.get('outcome'), 'decision_id': admin['decision_id'],
                                     'decided_at': _when(admin['at_us'])}
        rows.append(row)
    totals = {o: sum(1 for x in rows if x['outcome'] == o) for o in ('approved', 'escalated', 'denied')}
    return {'decisions': rows, 'totals': totals,
            # what limit control itself counts against the $500 week: agent and admin refunds, minus voided ones
            'rolling_7_day_approved_total': _amount(console.weekly_total_cents()),
            'generated_at': datetime.now(timezone.utc).isoformat()}
