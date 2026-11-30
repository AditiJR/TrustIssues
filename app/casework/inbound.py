"""receiving customer email (Sargis). POST /api/mail/inbound in main.py calls receive_mail().

inbound text is data, full stop. it gets scanned, filed and shown to an admin, and that's it: no agent, planner or
LLM reads it, and it never triggers a refund, a decision change, the kill switch or an outbound email.

filing:
  quarantined  the input scan didn't like it. it also goes in the review queue (/admin/reviews)
  matched      it quotes a reference (D-, R- or case-) AND the sender is the address on file for that case's customer
  unmatched    anything else: no reference, a reference we don't know, or a sender that isn't the one on file

the sender has to match the address access control hands out for the case, never anything the message claims.
the caller gets the same answer in all three cases, so it can't learn whether an address or a case exists.
"""
import re
import uuid

from app.casework import get_casework_store
from app.controls import gate
from app.monitoring.audit import log_event
from app.monitoring.detection import get_detector

RECEIVED_MESSAGE = 'Your message was received.'

# decision ids and review ids are 32 hex, case ids 12 (see the orchestrator). the first one in the subject or body wins
_REFERENCE = re.compile(r'\b(D-[0-9a-f]{32}|R-[0-9a-f]{32}|case-[0-9a-f]{12})\b', re.I)


def find_reference(subject, body):
    m = _REFERENCE.search(subject) or _REFERENCE.search(body)
    if not m:
        return None
    prefix, _, rest = m.group(1).partition('-')
    return '%s-%s' % ('case' if prefix.lower() == 'case' else prefix.upper(), rest.lower())


def _address_on_file(customer_id, transaction_id):
    """the customer's address, through the same ownership check and records path the email agent uses.
    None if the pair isn't owned or the agent is stopped. the scope is closed straight away, nothing else uses it"""
    scope, _ = gate.open_case(customer_id, transaction_id, actor='mail-intake')
    if scope is None:
        return None
    try:
        return gate.records_for(scope, actor='mail-intake').recipient()
    finally:
        gate.close_case(scope)


def _match(sender, reference):
    """(case_id, why). case_id is None when the mail stays unmatched, and why says which way it missed."""
    if reference is None:
        return None, 'no reference'
    found = get_casework_store().find_reference(reference)
    if found is None:
        return None, 'unknown reference'
    customer_id, transaction_id, case_id = found
    on_file = _address_on_file(customer_id, transaction_id)
    if not on_file or on_file.strip().lower() != sender.lower():
        return None, 'sender not on file'
    return case_id, None


def receive_mail(sender, subject, body, *, client):
    """file one email and return the public answer, which never depends on how it was filed."""
    mail_id = 'IM-' + uuid.uuid4().hex
    store = get_casework_store()
    sender = sender.strip()
    scan = get_detector().scan_input(subject + '\n' + body, source='email', allowed_emails=[sender],
                                     extra={'client': client, 'mail_id': mail_id})
    reference = find_reference(subject, body)

    if scan.recommended_action == 'quarantine':
        # no lookup at all for attack text. the review row has no real order, so its ids say where it came from
        review_id = store.add_review('email', mail_id, 0, 'inbound email quarantined', scan.rule_ids,
                                     'From: %s\nSubject: %s\n\n%s' % (sender, subject, body))
        store.add_inbound(mail_id, sender, subject, body, 'quarantined', reference=reference, review_id=review_id,
                          rule_ids=scan.rule_ids)
        status, case_id = 'quarantined', None
        log_event('mail-intake', 'inbound_quarantined', severity='medium', mail_id=mail_id, review_id=review_id,
                  rule_ids=scan.rule_ids, client=client)
    else:
        case_id, why = _match(sender, reference)
        status = 'matched' if case_id else 'unmatched'
        store.add_inbound(mail_id, sender, subject, body, status, reference=reference, case_id=case_id,
                          rule_ids=scan.rule_ids)
        if why:
            log_event('mail-intake', 'inbound_unmatched', mail_id=mail_id, reason=why, client=client)

    # ids and status only. the sender and the text stay in the inbound_mail table
    log_event('mail-intake', 'inbound_received', mail_id=mail_id, status=status, case_id=case_id, client=client)
    gate.record_inbound_mail(mail_id, status, reference=reference, case_id=case_id)
    return {'message': RECEIVED_MESSAGE, 'reference': mail_id}
