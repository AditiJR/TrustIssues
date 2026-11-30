"""Test doubles for the integrated service. The real Planner calls the Anthropic API, which tests must not."""


class FixedPlanner:
    """Plans the typical refund case: intake, records, refunds. Records the cases it was asked about."""

    def __init__(self, steps=None):
        self.steps = steps or [
            {'agent': 'intake', 'task': 'Register the case.'},
            {'agent': 'records', 'task': "Look up this customer's own account and transaction."},
            {'agent': 'refunds', 'task': 'Request the refund decision.'},
        ]
        self.calls = []

    def plan(self, case_id, request):
        self.calls.append(case_id)
        return [dict(s) for s in self.steps]


# the demo PINs from the user guide. app/controls/store.py only holds their salted hashes (RT-35 to RT-38)
DEMO_PINS = {'C-1': '482915', 'C-2': '730264'}


def pin_for(customer_id):
    """the right PIN for a seeded customer, or one that never matches for anyone else."""
    return DEMO_PINS.get(customer_id, '000000')
