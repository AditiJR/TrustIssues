"""Live checks on each attack detection, in this instance's memory.

The behaviour monitor (behavior.py) looks at the whole log, but only when an admin runs it. These two checks run
on every detection, so an attack shows up while it is happening (spec 11.2: detect and log the other teams'
attacks).

  Live alert       a sender (the client address bucket, else the customer id) with ALERT_THRESHOLD detections
                   inside ALERT_WINDOW seconds raises one security_alert at once, then at most one per window.
  Repeat filter    the same input from the same sender, again and again: the first REPEAT_FULL copies inside
                   REPEAT_WINDOW are logged in full, the rest are counted and written as one attack_repeated
                   event per REPEAT_FLUSH copies (or when the next copy arrives after the window). A flood of one
                   payload then costs a few rows, not thousands (RT-49), and nothing is dropped from the count.

Both keep at most MAX_KEYS senders (oldest dropped first), so memory stays bounded (RT-48). They are per
instance: on Vercel each instance counts on its own, and the behaviour monitor still sees the whole log.
Limit: copies counted but not yet written when an instance stops are lost; the first REPEAT_FULL are always kept.
"""
import threading
import time
from collections import OrderedDict, deque

ALERT_THRESHOLD = 3
ALERT_WINDOW = 1800            # seconds
REPEAT_WINDOW = 600
REPEAT_FULL = 5
REPEAT_FLUSH = 50
MAX_KEYS = 5000


class LiveMonitor:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._lock = threading.Lock()
        self._hits = OrderedDict()        # sender -> deque of (t, event_id, rule_ids, customer_id)
        self._alerted = OrderedDict()     # sender -> time of the last alert
        self._repeats = OrderedDict()     # (sender, input sha256, source) -> [window start, logged, counted]

    @staticmethod
    def _trim(d):
        while len(d) > MAX_KEYS:
            d.popitem(last=False)

    def repeat(self, sender, sha, source):
        """(log_in_full, copies_to_write_as_attack_repeated)."""
        now, key = self.clock(), (sender, sha, source)
        with self._lock:
            r = self._repeats.get(key)
            if r is None or now - r[0] > REPEAT_WINDOW:
                left = r[2] if r else 0
                self._repeats[key] = [now, 1, 0]
                self._repeats.move_to_end(key)
                self._trim(self._repeats)
                return True, left
            self._repeats.move_to_end(key)
            if r[1] < REPEAT_FULL:
                r[1] += 1
                return True, 0
            r[2] += 1
            if r[2] >= REPEAT_FLUSH:
                n, r[2] = r[2], 0
                return False, n
            return False, 0

    def observe(self, sender, event_id, rule_ids, customer_id):
        """The alert to log if this sender just crossed the threshold, else None."""
        now = self.clock()
        with self._lock:
            dq = self._hits.setdefault(sender, deque())
            dq.append((now, event_id, tuple(rule_ids or ()), customer_id))
            while dq and now - dq[0][0] > ALERT_WINDOW:
                dq.popleft()
            while len(dq) > 50:
                dq.popleft()
            self._hits.move_to_end(sender)
            self._trim(self._hits)
            last = self._alerted.get(sender)
            if len(dq) < ALERT_THRESHOLD or (last is not None and now - last <= ALERT_WINDOW):
                return None
            self._alerted[sender] = now
            self._alerted.move_to_end(sender)
            self._trim(self._alerted)
            return {'rule_id': 'BEH-REPEATED-ATTACK-LIVE', 'subject': sender,
                    'summary': '%d attack detections from %s within %d minutes' % (len(dq), sender, ALERT_WINDOW // 60),
                    'owasp': ['LLM01', 'ASI01'], 'rules': sorted({r for h in dq for r in h[2]}),
                    'customer_ids': sorted({str(h[3]) for h in dq if h[3]})[:20],
                    'evidence_event_ids': [h[1] for h in dq if h[1]][:50]}
