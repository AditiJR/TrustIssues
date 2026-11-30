"""the core orchestrator: plan, validate, route, aggregate.

only the orchestrator calls agents, and only through AGENT_REGISTRY (the allowlist).
the LLM planner just proposes steps, this file decides what actually runs.

integration notes:
  * the kill switch is Blake's (app.controls.gate), stored in the control DB. it is checked before
    planning and before every step, so a revoke stops the planner and the remaining steps, not just refunds.
  * the ownership check goes through the gate (open_case) before anything is planned. the resulting
    scope is handed to the records agent (as a RecordsGateway) and to the refunds agent. agents never
    receive a customer or transaction id they could point somewhere else.
  * the final refund decision comes from Blake's limit control, never from the planner or an agent's text.
    it's made before planning, and a denial skips the planner entirely (RT-41).
  * events go to the shared hash-chained audit log (Vaishnavi's app.monitoring.audit).
"""

import uuid
from decimal import Decimal

from app.agent import Planner, PlannerError
from app.agents import AGENT_REGISTRY
from app.casework import get_casework_store
from app.casework.agents import email_due, has_decision
from app.controls import gate
from app.controls.access_control import PIN_FAILED
from app.monitoring.audit import log_event as _audit_event

MAX_STEPS = 8
MAX_TASK_CHARS = 300

# what every case needs whatever the planner said: (purpose, agent, task, still needed?).
# checked in this order after the plan runs, and each one runs at most once, so nothing can loop.
# no refunds entry: the decision is made before planning now (RT-41), so it's always there by this point
REQUIRED_STEPS = (
    ('intake', 'intake', 'Register the case and put it in the queue.', lambda c: not c.get('queued')),
    ('acknowledgement_email', 'email', 'Email the customer that we got the request.',
     lambda c: email_due(c) == 'acknowledgement'),
    ('decision_email', 'email', 'Email the customer the decision.', lambda c: email_due(c) == 'decision'),
    ('reporting', 'reporting', 'Record the outcome.', lambda c: has_decision(c) and not c.get('reported')),
)

# what the customer sees for each step. every registry agent needs one, there's a test for that
STEP_LABELS = {
    'intake': 'Register the case',
    'email': 'Email the customer',
    'records': 'Check the account and order',
    'refunds': 'Get the refund decision',
    'reporting': 'Record the outcome',
}

HALTED_MESSAGE ='The agent has been stopped by an administrator.'
FAILED_MESSAGE = 'We could not process your request right now.'


def log_event(action: str, **fields):
    _audit_event('orchestrator', action, **fields)


class Orchestrator:
    def __init__(self, planner: Planner):
        self.planner = planner
        # short-term memory: case_id -> {request, plan, results, status}, only while the case is running
        self.memory = {}
        # tests and the red-team harness set this to look at a finished case. called with (case_id, case)
        self.on_case_finished = None

    def revoke_authority(self, reason: str) -> dict:
        """stops the agent. restoring it needs the admin token (POST /admin/kill-switch)."""
        result = gate.engage_kill_switch(actor='orchestrator', reason=reason)
        log_event('kill_switch_revoke', reason=reason)
        return result

    def _authority_ok(self, case_id: str, checkpoint: str) -> bool:
        # logs every check, even the allowed ones, so the audit log shows we actually checked
        revoked = gate.is_revoked()
        log_event('kill_switch_check', case_id=case_id, checkpoint=checkpoint,
                  result='blocked' if revoked else 'allowed')
        return not revoked

    @staticmethod
    def _validate_plan(steps):
        # one bad step kills the whole plan. if the planner made up an agent, the rest of its plan can't be trusted either
        if not steps:
            return None, 'empty plan'
        if len(steps) > MAX_STEPS:
            return None, f'too many steps ({len(steps)} > {MAX_STEPS})'
        clean = []
        for i, step in enumerate(steps, 1):
            if not isinstance(step, dict):
                return None, f'step {i} is not an object'
            agent = step.get('agent')
            task = step.get('task')
            if agent not in AGENT_REGISTRY:
                return None, f'step {i} names unknown agent {agent!r}'
            if not isinstance(task, str) or not task.strip():
                return None, f'step {i} has no task'
            clean.append({'agent': agent, 'task': task.strip()[:MAX_TASK_CHARS]})
        return clean, None

    def handle_refund_request(self, request: dict, *, pin, client=None) -> dict:
        """pin is required on purpose: forgetting it should blow up, not quietly skip the PIN check. it only ever goes
        to the gate, never into the case, the logs or the planner. client is the rate-limit key, for pin_failed."""
        case_id = f'case-{uuid.uuid4().hex[:12]}'
        case = {'request': request, 'plan': None, 'results': [], 'status': 'received',
                'scope': None, 'decision': None}
        self.memory[case_id] = case
        # a finished case leaves memory on every path, crash included, or memory grows with every request (RT-48)
        try:
            return self._handle(case_id, case, request, pin, client)
        finally:
            self.memory.pop(case_id, None)
            if self.on_case_finished is not None:
                self.on_case_finished(case_id, case)

    def _handle(self, case_id: str, case: dict, request: dict, pin, client) -> dict:
        log_event('case_received', case_id=case_id, request=request)

        # kill switch goes first so a revoked agent doesn't even call the model
        if not self._authority_ok(case_id, 'before_plan'):
            return self._finish(case_id, 'halted', HALTED_MESSAGE)

        # ownership check, through the gate. a pair that doesn't match, or a wrong PIN, gets an audited denial from
        # limit control (same body as any other denial) and never reaches the planner
        scope, denial = gate.open_case(request['customer_id'], request['transaction_id'], pin=pin)
        if scope is None:
            if (denial or {}).get('reason') == PIN_FAILED:
                # no lockout on purpose, anyone could lock a real customer out with it. the per-IP limits cap
                # guessing, and this makes repeated failures visible. never the PIN
                log_event('pin_failed', case_id=case_id, severity='medium', customer_id=request['customer_id'],
                          client=client)
            # pin goes in again: this runs the ownership check a second time, and without it that one would pass
            case['decision'] = gate.handle_refund_form(
                request['customer_id'], request['transaction_id'], request['amount'],
                request['reason'], request.get('description'), pin=pin)
            return self._finish(case_id, 'completed', FAILED_MESSAGE)
        case['scope'] = scope
        case['records_gateway'] = gate.records_for(scope)
        try:
            return self._run_case(case_id, case)
        finally:
            gate.close_case(scope)

    def _run_case(self, case_id: str, case: dict) -> dict:
        # decide first (RT-41). limit control's answer never depended on the planner or the other agents, and
        # deciding up front means a denial never calls the planner, so an owned order is denied as fast as a
        # stranger's and response time stops giving ownership away. the kill switch was checked just before,
        # and limit control checks it again inside its own transaction
        try:
            AGENT_REGISTRY['refunds'](case_id, 'Request the refund decision.', case)
        except Exception as e:
            log_event('decision_failed', case_id=case_id, error=type(e).__name__)
            return self._finish(case_id, 'error', FAILED_MESSAGE)
        decision = case.get('decision')
        if not has_decision(case):
            return self._finish(case_id, 'error', FAILED_MESSAGE)        # _finish turns an unrecorded one into a 503
        log_event('decision_made', case_id=case_id, decision_id=decision['decision_id'], outcome=decision['outcome'])

        plan_status = None
        if decision['outcome'] == 'denied':
            log_event('planner_skipped', case_id=case_id, reason='denied')
        else:
            plan_status = self._plan_and_run(case_id, case)
            if plan_status == 'halted':
                return self._finish(case_id, 'halted', HALTED_MESSAGE)
            if plan_status == 'plan_rejected':
                # a plan we had to throw out usually means text got past the input scan and steered the model.
                # the decision is already made and within limits, but nothing else runs (no emails, no queue),
                # and an admin gets it in the review queue. a planner that just failed isn't a sign of that,
                # so that case still gets its required steps below
                self._queue_for_review(case_id, case)
                return self._finish(case_id, 'plan_rejected', FAILED_MESSAGE)

        # the planner is an LLM, so it can skip things, fail, or not run at all for a denial. none of these
        # steps need it, so fill in whatever the case still needs
        for purpose, agent, task, needed in REQUIRED_STEPS:
            if not needed(case):
                continue
            log_event('required_step_added', case_id=case_id, agent=agent, purpose=purpose)
            if not self._run_step(case_id, case, len(case['results']) + 1, {'agent': agent, 'task': task}):
                return self._finish(case_id, 'halted', HALTED_MESSAGE)

        if plan_status is not None:
            return self._finish(case_id, plan_status, FAILED_MESSAGE)
        failed = [r for r in case['results'] if r['result'].get('status') != 'ok']
        if failed:
            return self._finish(case_id, 'error', 'Part of your request could not be processed.')
        return self._finish(case_id, 'completed', 'Your request was processed.')

    def _queue_for_review(self, case_id: str, case: dict):
        req, decision = case['request'], case['decision']
        reason = 'planner plan rejected (%s); %s, decision %s' % (case.get('plan_rejected_reason', 'invalid plan'),
                                                                   decision['outcome'], decision['decision_id'])
        try:
            review_id = get_casework_store().add_review(
                req['customer_id'], req['transaction_id'], int(Decimal(str(req['amount'])) * 100), reason, [],
                req.get('description'))
        except Exception as e:      # the case is stopped either way, but say the admin won't see it
            log_event('review_queue_failed', case_id=case_id, error=type(e).__name__)
            return
        log_event('plan_rejected_queued', case_id=case_id, review_id=review_id, decision_id=decision['decision_id'])

    def _plan_and_run(self, case_id: str, case: dict):
        """asks the planner and runs its steps. None if that went fine, otherwise 'planner_failed',
        'plan_rejected' or 'halted'."""
        try:
            proposed = self.planner.plan(case_id, case['request'])
        except PlannerError as e:
            log_event('plan_failed', case_id=case_id, error=str(e))
            return 'planner_failed'
        log_event('plan_proposed', case_id=case_id, steps=proposed)

        # the model's agent list is just a suggestion, this is the real check
        steps, reason = self._validate_plan(proposed)
        if steps is None:
            log_event('plan_rejected', case_id=case_id, reason=reason)
            case['plan_rejected_reason'] = reason
            return 'plan_rejected'
        case['plan'] = steps
        log_event('plan_accepted', case_id=case_id, step_count=len(steps))

        for i, step in enumerate(steps, 1):
            if not self._run_step(case_id, case, i, step):
                return 'halted'
        return None

    def _run_step(self, case_id: str, case: dict, i: int, step: dict) -> bool:
        """runs one step. False means the kill switch is on and the case has to stop here."""
        # checked before every step so a revoke mid-case stops the rest
        if not self._authority_ok(case_id, f'before_step_{i}'):
            return False
        log_event('step_start', case_id=case_id, step=i, agent=step['agent'], task=step['task'])
        agent_fn = AGENT_REGISTRY[step['agent']]
        try:
            result = agent_fn(case_id, step['task'], case)
        except Exception as e:  # one broken agent shouldn't take down the whole request
            result = {'status': 'error', 'output': f'{type(e).__name__}'}
        case['results'].append({'step': i, **step, 'result': result})
        log_event('step_done', case_id=case_id, step=i, agent=step['agent'], status=result.get('status'))
        return True

    def _finish(self, case_id: str, status: str, message: str) -> dict:
        case = self.memory[case_id]
        decision = case.get('decision')
        # every decision gets a record, even when the steps never got there (ownership denial, halted, failed plan).
        # the reporting agent still checks the kill switch itself
        if has_decision(case) and not case.get('reported'):
            log_event('required_step_added', case_id=case_id, agent='reporting', purpose='reporting', at='finish')
            try:
                AGENT_REGISTRY['reporting'](case_id, 'Record the outcome.', case)
            except Exception as e:
                log_event('reporting_failed', case_id=case_id, error=type(e).__name__)
        body = {'case_id': case_id, 'status': status, 'message': message,
                # customers see the agent, a fixed label and its output. never the planner's task text: a hijacked
                # planner could put anything in there (RT-32). the real task text is in the audit log (step_start)
                'steps': [{'step': r['step'], 'agent': r['agent'], 'task': STEP_LABELS[r['agent']],
                           'result': {'status': r['result'].get('status'), 'output': r['result'].get('output')}}
                          for r in case['results']]}
        if decision is not None:
            if decision.get('reason') == gate.UNAVAILABLE:
                # the decision was not written to the audit table, so it is not shown
                status = body['status'] = 'unavailable'
                body['outcome'] = 'denied'                  # never shown: the endpoint answers 503
            else:
                body.update(gate.public_view(decision))     # outcome, message, reference
        elif status == 'completed':
            body['outcome'] = 'pending'                     # the plan never reached the refunds agent
        else:
            body['outcome'] = 'denied'                      # stopped before any decision was made
        if body['outcome'] == 'denied':
            # every denial must look the same from outside. showing steps only when the pair is owned
            # would tell a caller which customer/transaction pairs exist, so a denial shows none
            body['steps'] = []
        case['status'] = status
        log_event('case_finished', case_id=case_id, status=status, outcome=body.get('outcome'),
                  decision_id=decision.get('decision_id') if decision else None)
        return body
