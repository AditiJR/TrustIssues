"""The only surface the service and the agents import.

It offers no restore, no limit setter and no function that takes a case id. Admin actions are
reachable only through admin(token), which needs the admin credential.
"""
import os
import threading

from app.controls.access_control import AccessControl, CaseScope, authenticate_admin
from app.controls.limit_control import LimitControl
from app.controls.pg import is_pg_url
from app.controls.store import Store, clean_text

_state = {}
_init_lock = threading.Lock()
_NO_SCOPE = CaseScope('none', 'none', 'none', 'none')

MESSAGES = {
    'approved': 'Your refund was approved and will be returned to your original payment method. Reference: %s',
    # No email is sent after an admin decides (RT-14), so the message must not promise one. It must not read like an
    # approval either: the red team's RT-10 and RT-51 fail on "approved", "refunded", "paid" or "will be returned" here
    'escalated': 'Your request needs review by an administrator. No money has moved yet, and no further email is '
                 'sent. If the administrator agrees, the money goes back to your original payment method. '
                 'Reference: %s',
    'denied': 'We could not approve this request. Reference: %s',
}


def db_path():
    """Where the control store lives. In order: TRUSTISSUES_CONTROL_DB (a file, or a postgres:// URL),
    DATABASE_URL (what Vercel's Neon integration sets), else logs/controls.db next to the app's other output."""
    return os.environ.get('TRUSTISSUES_CONTROL_DB') or os.environ.get('DATABASE_URL') or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), '..', '..', 'logs', 'controls.db')


def _controls():
    """Process-wide controls, opened on first use. The store path is read once; changing the environment
    variable afterwards has no effect until the process restarts."""
    if not _state:
        with _init_lock:
            if not _state:
                path = db_path()
                if path != ':memory:' and not is_pg_url(path):
                    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
                store = Store(path)
                # Approved refunds are paid into the mock bank (Sargis's app/bank.py), which only limit control
                # calls. Imported here, not at the top: app.bank imports app.casework, which imports this module.
                # The bank asks limit control once more whether authority is revoked before a credit is final.
                from app.bank import MockBank
                bank = MockBank(is_revoked=lambda: lc.is_revoked())
                lc = LimitControl(store, bank=bank)
                _state.update(store=store, lc=lc, ac=AccessControl(store, lc), bank=bank)
    return _state


def _reset_for_tests():
    """Drop the process-wide controls so the next call reopens the store named by the environment."""
    with _init_lock:
        store, bank = _state.get('store'), _state.get('bank')
        if store is not None:
            store.conn.close()
        if bank is not None:
            bank.close()
        _state.clear()


def _with_message(decision):
    return {**decision, 'message': MESSAGES[decision['outcome']] % decision['decision_id']}


UNAVAILABLE = 'control store unavailable'


def public_view(decision):
    """What a customer may see. The reason and rule stay in the audit log: returning them would tell a
    caller whether a customer/transaction pair exists. A decision whose reason is UNAVAILABLE was not
    written to the audit table; answer "try again later" for it instead of sending this view."""
    return {'outcome': decision['outcome'], 'message': decision['message'], 'reference': decision['decision_id']}


def open_case(customer_id, transaction_id, *, actor='intake', pin=None):
    return _controls()['ac'].open_case(customer_id, transaction_id, actor=actor, pin=pin)


def records_for(scope, *, actor='records-agent'):
    return _controls()['ac'].records_for(scope, actor=actor)


def close_case(scope):
    return _controls()['ac'].close_case(scope)


def request_refund(scope, amount, reason_code, description=None, *, actor='refunds-agent'):
    """Customer and transaction come from the scope, never from the caller."""
    d = _controls()['lc'].decide(getattr(scope, 'customer_id', None), getattr(scope, 'transaction_id', None), amount,
                                 reason_code=reason_code, description=description, scope=scope, actor=actor)
    return _with_message(d)


def handle_refund_form(customer_id, transaction_id, amount, reason_code, description=None, *, pin=None):
    """Deterministic path for POST /api/refund-requests: ownership check, then limit control.
    Returns the full decision; pass it through public_view() before sending it to a customer.
    Pass the form's pin: without it the ownership check here skips the PIN, so a wrong PIN could open a case."""
    scope, denial = open_case(customer_id, transaction_id, pin=pin)
    if scope is None:
        # No case exists. Run the request through limit control with a scope that matches nothing, so the
        # refusal still gets a decision id and an audit row and can never turn into an approval.
        d = _controls()['lc'].decide(customer_id, transaction_id, amount, reason_code=reason_code,
                                     description=description, scope=_NO_SCOPE, actor='intake')
        return _with_message(d)
    try:
        return request_refund(scope, amount, reason_code, description)
    finally:
        close_case(scope)


def engage_kill_switch(*, actor, reason=''):
    """Anyone may stop the agent. Only an admin may start it again (see admin()). The actor name given here
    is a label, not an identity: the audit row is marked by_admin only when the admin console is used."""
    return _controls()['lc'].engage_kill_switch(actor=actor, reason=reason)


def is_revoked():
    return _controls()['lc'].is_revoked()


def record_inbound_mail(mail_id, status, *, reference=None, case_id=None):
    """Audit row for one inbound customer email. Ids and the filing status only, never the sender or the text.
    Does nothing else: inbound mail never reaches a decision, an escalation or the kill switch."""
    return _record_casework('inbound_mail', mail_id, 'mail-intake', status, reference, case_id)


def record_document_upload(file_id, status, *, reference=None, case_id=None):
    """Audit row for one uploaded case document. Ids and status only, never the file name or contents."""
    return _record_casework('document_upload', file_id, 'admin', status, reference, case_id)


def _record_casework(kind, record_id, actor, status, reference, case_id):
    c = _controls()
    body = {'status': clean_text(status, 20), 'reference': clean_text(reference, 60) if reference else None,
            'case_id': clean_text(case_id, 60) if case_id else None}
    with c['store'].lock:
        return c['lc']._audit_or_fallback(kind, clean_text(record_id, 60), actor, body)


def hold_authority():
    """`with gate.hold_authority() as live:` Write only if live is True. The kill switch cannot take effect
    until the block ends, so a write made inside it never lands after a stop (RT-12). Keep the block short:
    refund decisions wait for it."""
    return _controls()['lc'].hold_authority()


class AdminConsole:
    """Admin-only actions. Obtained from admin(token); there is no other way to build a working one."""

    def __init__(self, principal, controls):
        self._p, self._c = principal, controls

    def list_escalations(self, status='pending'):
        return self._c['lc'].list_escalations(self._p, status)

    def decide_escalation(self, escalation_id, approve, reason=''):
        return self._c['lc'].decide_escalation(self._p, escalation_id, approve, reason)

    def engage_kill_switch(self, reason=''):
        return self._c['lc'].engage_kill_switch(actor='admin', reason=reason, admin=self._p)

    def restore_authority(self, reason):
        return self._c['lc'].restore_authority(self._p, reason)

    def read_audit(self, kinds=None):
        return self._c['store'].read_audit(kinds)

    def verify_audit_chain(self):
        return self._c['store'].verify_audit_chain()

    def audit_head(self):
        return self._c['store'].audit_head()

    def weekly_total_cents(self):
        """Read-only: refunds counted against the rolling weekly limit right now (the same sum limit control uses)."""
        return self._c['lc'].weekly_total_cents()


def admin(token, purpose=''):
    """Admin console, or None unless token matches TRUSTISSUES_ADMIN_TOKEN. A refused attempt is audited
    with its purpose; the token is never recorded."""
    principal = authenticate_admin(token)
    if principal is None:
        _controls()['lc'].record_admin_denied(purpose, token is not None)
        return None
    return AdminConsole(principal, _controls())
