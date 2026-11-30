"""Shared audit log for every component.

Extends the starter's logs/events.jsonl instead of replacing it: same file, same one JSON object
per line, same 'timestamp', 'actor' and 'action' keys, so GET /logs and run_demo.py keep working.
What it adds:

  seq, event_id     a running number and a unique id for every entry
  severity          info | low | medium | high | critical
  case_id, decision_id   so an investigator can pull every event for one case or decision
  prev_hash, hash   sha256 chain. Editing, deleting or reordering a line breaks verify().
  redaction         full account numbers, secrets and email local parts are masked before
                    anything is written, so the log itself cannot leak them (RT-19)

json.dumps escapes newlines, so customer text cannot start a new, forged line (RT-18).

Usage from any component:

    from app.monitoring.audit import log_event
    log_event('orchestrator', 'step_start', case_id=case_id, step=1, agent='records')

Where it is stored (event_log_target), picked the way the other stores pick theirs:
  TRUSTISSUES_EVENT_LOG   a file path, or a postgres:// URL
  DATABASE_URL            Postgres (what Vercel's Neon integration sets), table event_log (RT-46)
  otherwise               <TRUSTISSUES_LOG_DIR or repo/logs>/events.jsonl
On Vercel the file would sit in /tmp, which every new instance starts without, so detections vanished on a
restart (RT-46). Postgres keeps them. If Postgres cannot be reached the log falls back to the file and records
that it did, rather than failing the request.
"""
import hashlib
import hmac
import json
import os
import re
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone

try:
    import fcntl
except ImportError:          # Windows
    fcntl = None
try:
    import msvcrt
except ImportError:          # everything but Windows
    msvcrt = None

SEVERITIES = ('info', 'low', 'medium', 'high', 'critical')
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
GENESIS = '0' * 64
MAX_STR = 2000

DEFAULT_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', 'logs', 'events.jsonl'))

# ------------------------------------------------------------------ redaction
# 9 to 19 digits, optionally split by spaces or dashes: bank account and card number lengths.
# Shorter runs (amounts, last4, ids like T-1001) are kept because investigators need them.
_ACCOUNT = re.compile(r'(?<![\w-])(?:\d[ -]?){8,18}\d(?![\w-])')
# lengths are bounded (real addresses are far shorter): unbounded, a long run without '@' takes quadratic time
_EMAIL = re.compile(r'\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{0,255}@([A-Za-z0-9.-]{1,256}\.[A-Za-z]{2,})\b')
_SECRET_KEYS = ('secret', 'token', 'password', 'api_key', 'apikey', 'authorization', 'account_no')
_RESERVED = {'timestamp', 'seq', 'event_id', 'actor', 'action', 'severity', 'prev_hash', 'hash'}


def _mask_account(match):
    digits = re.sub(r'\D', '', match.group(0))
    return '<ACCT ***%s>' % digits[-4:]


def redact_text(text):
    """Mask account-length digit runs (keep last 4) and email local parts (keep first letter and domain)."""
    text = _ACCOUNT.sub(_mask_account, text)
    return _EMAIL.sub(lambda m: '%s***@%s' % (m.group(1), m.group(2)), text)


def redact(value, _key=''):
    """Recursively redact a JSON-like value. Keys that look like secrets are replaced outright."""
    if any(s in _key.lower() for s in _SECRET_KEYS):
        return '<REDACTED>'
    if isinstance(value, str):
        out = redact_text(value)
        return out if len(out) <= MAX_STR else out[:MAX_STR] + '...<truncated>'
    if isinstance(value, dict):
        return {str(k): redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [redact(v, _key) for v in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact(str(value), _key)


def _entry_hash(prev_hash, entry):
    body = {k: v for k, v in entry.items() if k not in ('prev_hash', 'hash')}
    canonical = json.dumps(body, sort_keys=True, ensure_ascii=True, separators=(',', ':'))
    return hashlib.sha256((prev_hash + '|' + canonical).encode('ascii')).hexdigest()


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


# ------------------------------------------------------------------ signed checkpoints
# The chain catches an edited, removed or reordered row, but not rows cut from the end, nor a log that someone
# with write access rewrote and re-hashed from the start. So every ANCHOR_EVERY rows, and on every verify, the
# head (seq and hash) is stored as a checkpoint signed with a key that is not in the log's storage: the
# environment's TRUSTISSUES_AUDIT_ANCHOR_KEY, else one derived from TRUSTISSUES_ADMIN_TOKEN. verify() then
# checks every checkpoint: a row it names must still be there with the same hash. Left open: rows cut after the
# newest checkpoint, by someone who also deletes nothing else, and anything done by a holder of the key.
ANCHOR_EVERY = 100


def anchor_key():
    raw = os.environ.get('TRUSTISSUES_AUDIT_ANCHOR_KEY') or os.environ.get('TRUSTISSUES_ADMIN_TOKEN') or ''
    if len(raw) < 16:
        return None                       # no usable secret configured: no checkpoints, verify works as before
    return hmac.new(raw.encode('utf-8'), b'trustissues event-log checkpoint', hashlib.sha256).digest()


def make_anchor(seq, head_hash, key):
    at = _now_iso()
    mac = hmac.new(key, ('%d|%s|%s' % (seq, head_hash, at)).encode('ascii'), hashlib.sha256).hexdigest()
    return {'seq': int(seq), 'hash': head_hash, 'at': at, 'mac': mac}


def check_anchors(anchors, hash_at, head_seq, key):
    """(problem, seq) for the first checkpoint that does not hold, or (None, None). hash_at(seq) -> hash or None."""
    for a in anchors:
        try:
            expected = hmac.new(key, ('%d|%s|%s' % (int(a['seq']), a['hash'], a['at'])).encode('ascii'),
                                hashlib.sha256).hexdigest()
        except (KeyError, TypeError, ValueError):
            return 'unreadable checkpoint', None
        if not hmac.compare_digest(str(a.get('mac', '')), expected):
            return 'checkpoint signature invalid (forged, or the key changed)', a['seq']
        if int(a['seq']) > head_seq:
            return 'rows removed after a signed checkpoint', a['seq']
        if hash_at(int(a['seq'])) != a['hash']:
            return 'history rewritten before a signed checkpoint', a['seq']
    return None, None


@contextmanager
def _process_lock(path):
    """Hold an exclusive lock that other processes writing the same log also take, so two processes never
    claim the same seq. A sidecar <log>.lock file: flock on Linux and macOS, msvcrt.locking on Windows."""
    if fcntl is None and msvcrt is None:
        yield
        return
    with open(path + '.lock', 'a+b') as lk:
        if fcntl is not None:
            fcntl.flock(lk, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lk, fcntl.LOCK_UN)
            return
        while True:                         # LK_LOCK gives up after about 10 s, so keep waiting
            lk.seek(0)
            try:
                msvcrt.locking(lk.fileno(), msvcrt.LK_LOCK, 1)
                break
            except OSError:
                continue
        try:
            yield
        finally:
            lk.seek(0)
            msvcrt.locking(lk.fileno(), msvcrt.LK_UNLCK, 1)


class AuditLog:
    """Append-only JSONL log with a hash chain. Safe across threads (lock) and processes (file lock)."""

    def __init__(self, path=None):
        self.path = os.path.abspath(path or os.environ.get('TRUSTISSUES_EVENT_LOG') or DEFAULT_PATH)
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(self.path), exist_ok=True)

    # -------------------------------------------------------------- writing
    def _tail(self, fh):
        """(seq, hash) of the last chained line in the file, read from the end."""
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        block, data = 8192, b''
        pos = size
        while pos > 0:
            step = min(block, pos)
            pos -= step
            fh.seek(pos)
            data = fh.read(step) + data
            lines = [ln for ln in data.split(b'\n') if ln.strip()]
            # need at least one complete line (or the whole file) to decide
            for raw in reversed(lines if pos == 0 else lines[1:]):
                try:
                    obj = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(obj, dict) and 'hash' in obj and 'seq' in obj:
                    return int(obj['seq']), obj['hash']
            if pos == 0:
                break
        return 0, GENESIS

    def log(self, actor, action, *, severity='info', case_id=None, decision_id=None, **fields):
        """Write one event and return it (already redacted). Never raises: logging must not break a request."""
        if severity not in SEVERITY_RANK:
            severity = 'info'
        extra = {k: v for k, v in fields.items() if k not in _RESERVED}
        entry = {
            'timestamp': _now_iso(),
            'event_id': 'EV-' + uuid.uuid4().hex[:16],
            'actor': redact(str(actor))[:60],
            'action': redact(str(action))[:80],
            'severity': severity,
        }
        if case_id is not None:
            entry['case_id'] = redact(str(case_id))[:80]
        if decision_id is not None:
            entry['decision_id'] = redact(str(decision_id))[:80]
        entry.update(redact(extra))
        try:
            with self._lock, _process_lock(self.path), open(self.path, 'a+b') as fh:
                seq, prev = self._tail(fh)
                entry['seq'] = seq + 1
                entry['prev_hash'] = prev
                entry['hash'] = _entry_hash(prev, entry)
                fh.seek(0, os.SEEK_END)
                fh.write((json.dumps(entry, ensure_ascii=True, default=str) + '\n').encode('ascii'))
                fh.flush()
                os.fsync(fh.fileno())
            if entry['seq'] % ANCHOR_EVERY == 0:
                self._anchor(entry['seq'], entry['hash'])
        except OSError as exc:
            entry['write_error'] = type(exc).__name__
        return entry

    # -------------------------------------------------------------- checkpoints
    @property
    def anchor_path(self):
        return self.path + '.anchors'

    def _anchors(self):
        if not os.path.exists(self.anchor_path):
            return []
        out = []
        with open(self.anchor_path, 'rb') as fh:
            for raw in fh:
                try:
                    out.append(json.loads(raw))
                except ValueError:
                    out.append({})          # check_anchors reports it
        return out

    def _anchor(self, seq, head_hash):
        key = anchor_key()
        if key is None:
            return
        with open(self.anchor_path, 'ab') as fh:
            fh.write((json.dumps(make_anchor(seq, head_hash, key)) + '\n').encode('ascii'))
            fh.flush()
            os.fsync(fh.fileno())

    # -------------------------------------------------------------- reading
    def read(self, *, action=None, actor=None, case_id=None, min_severity=None, since=None, limit=None):
        """Events oldest first, optionally filtered. action may be a string or a collection of strings."""
        if not os.path.exists(self.path):
            return []
        actions = {action} if isinstance(action, str) else (set(action) if action else None)
        floor = SEVERITY_RANK.get(min_severity, 0)
        out = []
        with open(self.path, 'rb') as fh:
            for raw in fh:
                try:
                    e = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(e, dict):
                    continue
                if actions and e.get('action') not in actions:
                    continue
                if actor and e.get('actor') != actor:
                    continue
                if case_id and e.get('case_id') != case_id:
                    continue
                if SEVERITY_RANK.get(e.get('severity', 'info'), 0) < floor:
                    continue
                if since and str(e.get('timestamp', '')) < since:
                    continue
                out.append(e)
        return out[-limit:] if limit else out

    def verify(self, quick=False):
        """Check the hash chain. quick is accepted for the same interface as the Postgres store; the file is always
        checked in full (it is the local store, and reading it is cheap).

        Lines written by the original starter code have no hash. They are allowed only before the
        first chained line. Returns ok plus where the first problem is, so an investigator can look."""
        report = {'ok': True, 'entries': 0, 'chained': 0, 'legacy_unchained': 0, 'problem': None, 'line': None,
                  'head': GENESIS, 'mode': 'full'}
        hashes = {}
        if not os.path.exists(self.path):
            return self._verify_anchors(report, hashes)        # a deleted log fails against its checkpoints
        prev, expected_seq = GENESIS, 1
        with open(self.path, 'rb') as fh:
            for lineno, raw in enumerate(fh, 1):
                if not raw.strip():
                    continue
                report['entries'] += 1
                try:
                    e = json.loads(raw)
                except ValueError:
                    return {**report, 'ok': False, 'problem': 'unparseable line', 'line': lineno}
                if 'hash' not in e:
                    if report['chained']:
                        return {**report, 'ok': False, 'problem': 'unchained line after chain start', 'line': lineno}
                    report['legacy_unchained'] += 1
                    continue
                if e.get('prev_hash') != prev:
                    return {**report, 'ok': False, 'problem': 'broken link (line removed, inserted or reordered)',
                            'line': lineno}
                if e.get('seq') != expected_seq:
                    return {**report, 'ok': False, 'problem': 'sequence gap', 'line': lineno}
                if _entry_hash(prev, e) != e.get('hash'):
                    return {**report, 'ok': False, 'problem': 'content changed after it was written', 'line': lineno}
                prev, expected_seq = e['hash'], expected_seq + 1
                hashes[e['seq']] = e['hash']
                report['chained'] += 1
        report['head'] = prev
        return self._verify_anchors(report, hashes)

    def _verify_anchors(self, report, hashes):
        key = anchor_key()
        if key is None:
            return {**report, 'checkpoints': None}
        with self._lock, _process_lock(self.path):
            anchors = self._anchors()
            problem, seq = check_anchors(anchors, hashes.get, report['chained'], key)
            if problem:
                return {**report, 'ok': False, 'problem': problem, 'line': seq, 'checkpoints': len(anchors)}
            if report['chained'] and (not anchors or int(anchors[-1]['seq']) != report['chained']):
                self._anchor(report['chained'], report['head'])
                anchors.append(None)
        return {**report, 'checkpoints': len(anchors)}


# ------------------------------------------------------------------ module-level default
_default = None
_default_key = None
_retry_at = 0.0
_default_lock = threading.Lock()
PG_RETRY_SECONDS = 30


def _is_pg(value):
    return value.startswith(('postgres://', 'postgresql://'))


def fallback_path():
    """The file used when nothing else is configured, or while Postgres cannot be reached."""
    log_dir = os.environ.get('TRUSTISSUES_LOG_DIR')
    return os.path.abspath(os.path.join(log_dir, 'events.jsonl')) if log_dir else DEFAULT_PATH


def event_log_target():
    """('postgres', url) or ('file', path). TRUSTISSUES_EVENT_LOG wins, then DATABASE_URL, then a file.

    One exception: on Vercel a file is lost with its instance (RT-46), so there a file path in
    TRUSTISSUES_EVENT_LOG does not override DATABASE_URL. No one has to remove an old /tmp setting."""
    raw = os.environ.get('TRUSTISSUES_EVENT_LOG')
    db = os.environ.get('DATABASE_URL')
    db = db if db and _is_pg(db) else None
    if raw and _is_pg(raw):
        return 'postgres', raw
    if raw and not (db and os.environ.get('VERCEL')):
        return 'file', os.path.abspath(raw)
    if db:
        return 'postgres', db
    return 'file', fallback_path()


def get_audit_log():
    """The process-wide log. Re-created when its target changes (tests rely on that).

    If Postgres is the target but cannot be reached, events go to the fallback file instead, an
    event_log_store_unavailable event says so, and Postgres is tried again after PG_RETRY_SECONDS."""
    global _default, _default_key, _retry_at
    kind, target = event_log_target()
    with _default_lock:
        stale = _default is None or _default_key != (kind, target)
        retry = (kind == 'postgres' and not stale and not getattr(_default, 'is_postgres', False)
                 and time.monotonic() >= _retry_at)
        if stale or retry:
            _default_key = (kind, target)
            if kind == 'file':
                _default = AuditLog(target)
            else:
                try:
                    from app.monitoring.audit_pg import PgAuditLog   # imported here: needs psycopg
                    _default = PgAuditLog(target, fallback=AuditLog(fallback_path()))
                except Exception as exc:
                    _retry_at = time.monotonic() + PG_RETRY_SECONDS
                    _default = AuditLog(fallback_path())
                    _default.log('audit', 'event_log_store_unavailable', severity='high',
                                 store='postgres', error=type(exc).__name__)
        return _default


def log_event(actor, action, **fields):
    """Shortcut for get_audit_log().log(...). Use this from every component."""
    return get_audit_log().log(actor, action, **fields)
