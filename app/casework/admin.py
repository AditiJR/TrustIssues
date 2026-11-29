"""admin review queue for quarantined requests (RT-47). Sargis.

GET  /admin/reviews?status=pending|reviewed|all    what the input scan stopped, with its rule ids and reason
POST /admin/reviews/{review_id}/reviewed           mark one as looked at, with an optional note

uses Blake's require_admin (X-Admin-Token), so a bad token is a 403 like every other admin route and counts
toward the per-IP lockout in main.py. marking reviewed doesn't refund anything. if the request was real, the
customer submits it again or an admin handles it, nothing here moves money.
"""
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, constr

from app.casework import get_casework_store
from app.controls.http import require_admin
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
