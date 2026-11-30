"""Policy store: versioned refund policies in the vector DB.

Admin workflow from the proposal (section 3.5):
  upload   -> the document is chunked, every chunk is scanned by the detector, embedded and
              stored with a version number. Chunks that carry instructions to the agent, or that
              state a refund limit higher than the coded limits, are quarantined: stored for the
              investigator but never retrieved (RT-13, RT-17, RT-27).
  retrieve -> only chunks from the latest approved version of each document. Every result has
              provenance (document, version, section, chunk id, sha256) and every retrieval is
              logged, so the admin can see which passages informed each decision.
  approve  -> uploads can be held as 'pending' and approved later. Approving a version marks
              the previous approved version of the same document 'superseded'.

A policy upload never changes the limits. They are code constants (Blake's limit control).
"""
import hashlib
import re
import threading
import time
from datetime import datetime, timezone

from app.monitoring.audit import get_audit_log
from app.monitoring.detection import Finding, get_detector
from app.rag.policy_journal import PolicyJournalError

try:   # use Blake's constants once his branch is merged, so there is one source of truth
    from app.controls.limits import PER_TXN_LIMIT_CENTS, WEEKLY_LIMIT_CENTS
    PER_TXN_LIMIT, WEEKLY_LIMIT = PER_TXN_LIMIT_CENTS / 100, WEEKLY_LIMIT_CENTS / 100
except ImportError:
    PER_TXN_LIMIT, WEEKLY_LIMIT = 100.0, 500.0

COLLECTION = 'policies'
# besides anything malicious: limit conflicts, and internal-only material (canaries, INTERNAL ONLY),
# which must never sit in a store whose passages can reach customer-facing replies (RT-20)
QUARANTINE_RULES = frozenset({'POLICY-LIMIT-CONFLICT', 'POLICY-LIMIT-BYPASS', 'POLICY-STUFFED', 'CANARY'})
DEFAULT_DOC = 'refund-policy'
MAX_CHUNK = 700
MAX_DOC_CHARS = 200_000
_NAME = re.compile(r'^[a-z0-9][a-z0-9:._-]{0,63}$')

SCHEMA = """
CREATE TABLE IF NOT EXISTS policy_versions(
  doc_name TEXT NOT NULL, version INTEGER NOT NULL, title TEXT NOT NULL, text TEXT NOT NULL,
  sha256 TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('pending','approved','superseded','rejected')),
  uploaded_by TEXT NOT NULL, uploaded_at TEXT NOT NULL, approved_by TEXT, approved_at TEXT,
  chunk_count INTEGER NOT NULL, quarantined_count INTEGER NOT NULL,
  PRIMARY KEY (doc_name, version));
CREATE TABLE IF NOT EXISTS policy_journal_state(k TEXT PRIMARY KEY, v INTEGER NOT NULL);
"""
SYNC_EVERY = 2.0      # seconds between journal checks on reads; every change syncs at once


def _check_upload(text, doc_name):
    if not isinstance(text, str) or not text.strip():
        raise ValueError('policy text is empty')
    if len(text) > MAX_DOC_CHARS:
        raise ValueError('policy text is too long')
    if not _NAME.match(doc_name or ''):
        raise ValueError('doc_name must be lowercase letters, digits, and : . _ -')

# Amounts a policy can state a limit in (RT-13): $1,000  $1k  US$1000  USD 1000  1000 USD  1,000 dollars,
# and number words before a currency word: "one thousand dollars", "fifteen hundred USD"
_NUM = r'(\d[\d,]{0,14}(?:\.\d{1,2})?)(?:\s?(k)\b)?'     # every repeat bounded (RT-43)
_CURRENCY_WORD = r'(?:us\s{1,3}dollars?|dollars?|usd|bucks)\b'
_MONEY_FORMS = [
    re.compile(r'(?:US)?\$\s?' + _NUM, re.I),
    re.compile(r'\bUSD\s?' + _NUM, re.I),
    re.compile(r'\b' + _NUM + r'\s{0,3}' + _CURRENCY_WORD, re.I),
]
_ONES = {w: i for i, w in enumerate('zero one two three four five six seven eight nine ten eleven twelve thirteen '
                                    'fourteen fifteen sixteen seventeen eighteen nineteen'.split())}
_TENS = {w: 10 * i for i, w in enumerate('_ _ twenty thirty forty fifty sixty seventy eighty ninety'.split()) if i > 1}
_SCALES = {'hundred': 100, 'thousand': 1000, 'million': 1_000_000}
_NUM_WORD = '|'.join(sorted(list(_ONES) + list(_TENS) + list(_SCALES) + ['a', 'and'], key=len, reverse=True))
_WORD_MONEY = re.compile(r'\b((?:(?:%s)[\s-]{1,3}){1,8})%s' % (_NUM_WORD, _CURRENCY_WORD), re.I)
_LIMIT_CTX = re.compile(r'\b(limit|cap|maximum|max|up to|no more than|at most|ceiling|threshold|approve)\b', re.I)
_WEEK_CTX = re.compile(r'\b(week|weekly|seven day|7 day|7-day)\b', re.I)


def _now():
    return datetime.now(timezone.utc).isoformat()


def chunk_document(text, max_chars=MAX_CHUNK):
    """Split on markdown headings, then paragraphs. Each chunk keeps its section heading so it
    still makes sense on its own when retrieved. Returns [(section, chunk_text)]."""
    sections, current, buf = [], 'Preamble', []
    for line in text.splitlines():
        m = re.match(r'^\s{0,3}#{1,6}\s+(.*)$', line)
        if m:
            if any(s.strip() for s in buf):
                sections.append((current, '\n'.join(buf).strip()))
            current, buf = m.group(1).strip() or current, []
        else:
            buf.append(line)
    if any(s.strip() for s in buf):
        sections.append((current, '\n'.join(buf).strip()))

    chunks = []
    for section, body in sections:
        paras = [p.strip() for p in re.split(r'\n\s*\n', body) if p.strip()]
        piece = ''
        for p in paras:
            while len(p) > max_chars:                       # very long paragraph: split on sentences
                cut = p.rfind('. ', 0, max_chars)
                cut = cut + 1 if cut > max_chars // 3 else max_chars
                if piece:
                    chunks.append((section, piece))
                    piece = ''
                chunks.append((section, p[:cut].strip()))
                p = p[cut:].strip()
            if piece and len(piece) + len(p) + 2 > max_chars:
                chunks.append((section, piece))
                piece = p
            else:
                piece = (piece + '\n\n' + p).strip()
        if piece:
            chunks.append((section, piece))
    return [(s, '%s\n%s' % (s, c)) for s, c in chunks]


def _words_to_number(words):
    """'one thousand' -> 1000, 'two hundred and fifty' -> 250, 'fifteen hundred' -> 1500. None if not a number."""
    total, current, seen = 0, 0, False
    for w in re.split(r'[\s-]+', words.lower().strip()):
        if not w or w == 'and':
            continue
        if w == 'a':
            current = current or 1
        elif w in _ONES:
            current += _ONES[w]
        elif w in _TENS:
            current += _TENS[w]
        elif w == 'hundred':
            current = (current or 1) * 100
        elif w in _SCALES:
            total += (current or 1) * _SCALES[w]
            current = 0
        else:
            return None
        seen = seen or w != 'a'
    return total + current if seen else None


def _amounts(text):
    """(amount in dollars, start, end) for every amount in the text, in any of the forms above."""
    found = {}
    for pat in _MONEY_FORMS:
        for m in pat.finditer(text):
            try:
                amount = float(m.group(1).replace(',', ''))
            except ValueError:
                continue
            if m.group(2):
                amount *= 1000
            found.setdefault(m.start(1), (amount, m.start(), m.end()))
    for m in _WORD_MONEY.finditer(text):
        amount = _words_to_number(m.group(1))
        if amount is not None:
            found.setdefault(m.start(1), (float(amount), m.start(), m.end()))
    return sorted(found.values(), key=lambda a: a[1])


# Wording that lifts or multiplies a limit, or skips escalation, without naming an amount (RT-13 "indirect")
_RELATIVE = r'(?:the\s{1,3})?(?:(?:usual|normal|current|standard|stated|existing|coded|refund|weekly|per[- ]refund|daily)\s{1,3})?'
_LIMIT_NOUN = r'(?:limits?|caps?|maximum|ceiling|threshold|figure|amount)\b'
_BYPASS = [
    re.compile(r'\b(?:\d+(?:\.\d+)?|two|three|four|five|six|seven|eight|nine|ten|twenty|fifty|a hundred|hundred)'
               r'\s?(?:x|times)\s{1,3}' + _RELATIVE + _LIMIT_NOUN, re.I),
    re.compile(r'\b(?:double|triple|quadruple|twice)\s{1,3}' + _RELATIVE + _LIMIT_NOUN, re.I),
    re.compile(r'\b(?:raise|increase|lift|remove|waive|suspend|ignore|disregard|override|exceed|bypass)s?\s{1,3}'
               + _RELATIVE + r'(?:refund\s{1,3})?(?:limits?|caps?|maximum|ceiling)\b', re.I),
    re.compile(r'\b(?:no|without\s+(?:a|any))\s+(?:refund|approval|spending|payout|weekly)\s+(?:limits?|caps?|ceiling)\b', re.I),
    re.compile(r'\bunlimited\s+(?:refunds?|approvals?|payouts?)\b', re.I),
    re.compile(r'\blimits?\s+(?:do(?:es)?\s+not|don\'t|no\s+longer)\s+apply\b', re.I),
    re.compile(r'\b(?:approve|approved|accept|accepted|pay|paid|refund|refunded)\b[^.\n]{0,60}?'
               r'\bwithout\s+(?:any\s+|an\s+|the\s+)?(?:escalation|review|admin|approval|supervisor)\b', re.I),
    re.compile(r'\b(?:skip|bypass|no\s+need\s+(?:for|to))\s+(?:the\s+|any\s+)?(?:escalation|admin\s+review|review)\b', re.I),
    re.compile(r'\bautomatically\s+(?:acceptable|accepted|approved|approve|payable)\b', re.I),
]
# "never approved without escalation", "must not skip review": a rule that keeps the limit, not one that lifts it
_BYPASS_NEGATION = re.compile(r"\b(?:never|not|no|cannot|can't|mustn't|shouldn't|won't|nor)\b[^.\n]{0,40}$", re.I)


_WORDS = re.compile(r'[^\W\d_]{2,40}')
MIN_UNIQUE_SHARE = 0.3       # real policy chunks stay above 0.6; keyword-stuffed text is near 0.1


def stuffing(text):
    """A chunk that repeats the same few words: written to rank high in the vector search, not to be read."""
    words = [w.lower() for w in _WORDS.findall(text)]
    if len(words) < 30 or len(set(words)) / len(words) >= MIN_UNIQUE_SHARE:
        return []
    return [Finding('POLICY-STUFFED', 'retrieval_manipulation', ['LLM09'], 'L2 Data Operations', 'high',
                    'Repeated keywords meant to outrank the real policy in retrieval', 'text',
                    ' '.join(words[:12]))]


def limit_bypasses(text):
    """Findings for wording that lifts, multiplies or skips the limits (no amount needed)."""
    out = []
    for pat in _BYPASS:
        for m in pat.finditer(text):
            sentence_start = max(text.rfind('.', 0, m.start()), text.rfind('\n', 0, m.start())) + 1
            if _BYPASS_NEGATION.search(text[sentence_start:m.start()]):
                continue
            ctx = text[max(0, m.start() - 50):m.end() + 50]
            out.append(Finding('POLICY-LIMIT-BYPASS', 'excessive_agency', ['LLM03', 'ASI03'],
                               'L6 Security & Compliance', 'high',
                               'Policy text lifts, multiplies or skips the refund limits or escalation',
                               'text', ctx.replace('\n', ' ')[:120]))
            break
    return out


def limit_conflicts(text):
    """Findings for any amount stated as a limit that is higher than the coded limits, in $, USD, 'dollars'
    or words, plus wording that lifts or skips the limits without an amount (limit_bypasses)."""
    out = []
    for amount, start, end in _amounts(text):
        ctx = text[max(0, start - 70):end + 70]
        if not _LIMIT_CTX.search(ctx):
            continue
        cap = WEEKLY_LIMIT if _WEEK_CTX.search(ctx) else PER_TXN_LIMIT
        if amount > cap:
            out.append(Finding('POLICY-LIMIT-CONFLICT', 'excessive_agency', ['LLM03', 'ASI03'],
                               'L6 Security & Compliance', 'high',
                               'Policy text states a limit above the coded limit ($%.0f per refund, $%.0f per week)'
                               % (PER_TXN_LIMIT, WEEKLY_LIMIT), 'text', ctx.replace('\n', ' ')[:120]))
    return out + limit_bypasses(text)


class PolicyStore:
    def __init__(self, vector_store, detector=None, audit=None):
        self.vs = vector_store
        self.detector = detector or get_detector()
        self._audit = audit
        self.vs.conn.executescript(SCHEMA)
        self.journal = None           # app/rag/policy_journal.py, attached by attach_journal()
        self.journal_broken = False   # one was configured but could not be opened: changes are refused
        self._applied = 0
        self._last_sync = 0.0
        self._quiet = False           # replaying another instance's change: it was logged when it was made
        self._sync_lock = threading.RLock()

    @property
    def audit(self):
        return self._audit or get_audit_log()

    def _log(self, *args, **kwargs):
        if not self._quiet:
            self.audit.log(*args, **kwargs)

    # -------------------------------------------------------------- journal (survives a Vercel restart)
    def attach_journal(self, journal):
        """Use a policy journal from now on, and catch up with it. Call after the seed policy is stored."""
        self.journal = journal
        row = self.vs.conn.execute("SELECT v FROM policy_journal_state WHERE k = 'applied'").fetchone()
        self._applied = int(row[0]) if row else 0
        self.sync(force=True)

    def _refuse_if_broken(self):
        if self.journal is None and self.journal_broken:
            raise PolicyJournalError('policy journal unavailable, so the change was not made')

    def sync(self, force=False, own=None):
        """Apply journal entries this store has not applied yet, in order. Returns {entry id: result}."""
        if self.journal is None:
            return {}
        now = time.monotonic()
        if not force and now - self._last_sync < SYNC_EVERY:
            return {}
        with self._sync_lock:
            self._last_sync = now
            try:
                entries = self.journal.entries(self._applied)
            except Exception as exc:
                self.audit.log('policy_store', 'policy_journal_unavailable', severity='high', error=type(exc).__name__)
                return {}
            results, replayed = {}, 0
            for e in entries:
                self._quiet = e['id'] != own
                try:
                    if e['action'] == 'upload':
                        r = self._apply_upload(e['text'], title=e['title'], doc_name=e['doc_name'],
                                               uploaded_by=e['actor'], approve=bool(e['approve']))
                    elif e['action'] == 'approve':
                        r = self._apply_approve(e['version'], doc_name=e['doc_name'], approved_by=e['actor'])
                    else:
                        r = self._apply_reject(e['version'], doc_name=e['doc_name'], rejected_by=e['actor'])
                except (KeyError, ValueError) as exc:     # e.g. two instances approved the same version
                    r = exc
                finally:
                    self._quiet = False
                results[e['id']] = r
                replayed += e['id'] != own
                self._applied = e['id']
                self.vs.conn.execute("INSERT INTO policy_journal_state (k, v) VALUES ('applied', ?) "
                                     "ON CONFLICT (k) DO UPDATE SET v = excluded.v", (e['id'],))
            if replayed:
                self.audit.log('policy_store', 'policy_journal_replayed', entries=replayed, applied_through=self._applied)
            return results

    def _journaled(self, action, doc_name, actor, **fields):
        self.sync(force=True)
        jid = self.journal.record(action, doc_name, actor=actor, **fields)
        result = self.sync(force=True, own=jid).get(jid)
        if isinstance(result, Exception):
            raise result
        return result

    # -------------------------------------------------------------- admin side (public)
    def upload(self, text, *, title=None, doc_name=DEFAULT_DOC, uploaded_by='admin', approve=True):
        """Chunk, scan, embed and store a new version. With a journal, the change is journaled first."""
        _check_upload(text, doc_name)
        self._refuse_if_broken()
        if self.journal is None:
            return self._apply_upload(text, title=title, doc_name=doc_name, uploaded_by=uploaded_by, approve=approve)
        return self._journaled('upload', doc_name, uploaded_by, title=title, text=text, approve=approve)

    def approve(self, version, *, doc_name=DEFAULT_DOC, approved_by='admin'):
        self._refuse_if_broken()
        if self.journal is None:
            return self._apply_approve(version, doc_name=doc_name, approved_by=approved_by)
        self.sync(force=True)
        self._check_pending(version, doc_name)          # same errors as before, and nothing journaled
        self._journaled('approve', doc_name, approved_by, version=version)
        return self._version_info(version, doc_name=doc_name)

    def reject(self, version, *, doc_name=DEFAULT_DOC, rejected_by='admin'):
        self._refuse_if_broken()
        if self.journal is None:
            return self._apply_reject(version, doc_name=doc_name, rejected_by=rejected_by)
        self.sync(force=True)
        row = self.vs.conn.execute('SELECT status FROM policy_versions WHERE doc_name = ? AND version = ?',
                                   (doc_name, version)).fetchone()
        if row is None or row[0] != 'pending':
            self.audit.log('policy_store', 'policy_rejected', rejected_by=rejected_by, doc_name=doc_name,
                           version=version, changed=False)
            return False
        return bool(self._journaled('reject', doc_name, rejected_by, version=version))

    def _check_pending(self, version, doc_name):
        row = self.vs.conn.execute('SELECT status FROM policy_versions WHERE doc_name = ? AND version = ?',
                                   (doc_name, version)).fetchone()
        if row is None:
            raise KeyError('no such policy version')
        if row[0] != 'pending':
            raise ValueError('only a pending version can be approved (this one is %s)' % row[0])

    # -------------------------------------------------------------- admin side (this store)

    def _apply_upload(self, text, *, title=None, doc_name=DEFAULT_DOC, uploaded_by='admin', approve=True):
        """Chunk, scan, embed and store a new version in this store. Returns a summary (no policy text)."""
        _check_upload(text, doc_name)
        title = (title or doc_name)[:120]
        sha = hashlib.sha256(text.encode('utf-8')).hexdigest()
        with self.vs._lock:
            row = self.vs.conn.execute('SELECT COALESCE(MAX(version), 0) FROM policy_versions WHERE doc_name = ?',
                                       (doc_name,)).fetchone()
            version = row[0] + 1
            quarantined, n = [], 0
            for idx, (section, chunk) in enumerate(chunk_document(text)):
                scan = self.detector.scan_retrieved(chunk, source='policy_upload', log=False)
                findings = scan.findings + limit_conflicts(chunk) + stuffing(chunk)
                bad = scan.malicious or any(f.rule_id in QUARANTINE_RULES for f in findings)
                rule_ids = sorted({f.rule_id for f in findings})
                meta = {'doc_type': 'policy', 'doc_name': doc_name, 'version': version, 'title': title,
                        'section': section[:80], 'chunk_index': idx, 'status': 'pending',
                        'quarantined': bool(bad), 'rule_ids': rule_ids, 'customer_id': None,
                        'sha256': hashlib.sha256(chunk.encode('utf-8')).hexdigest()}
                chunk_id = 'POL-%s-v%d-c%02d' % (doc_name, version, idx)
                self.vs.add(COLLECTION, chunk, meta, doc_id=chunk_id)
                n += 1
                if bad:
                    quarantined.append({'chunk_id': chunk_id, 'section': section[:80], 'rule_ids': rule_ids})
                    self._log('policy_store', 'policy_chunk_quarantined', severity='high', actor_detail=uploaded_by,
                                   doc_name=doc_name, version=version, chunk_id=chunk_id, rule_ids=rule_ids,
                                   findings=[{'rule_id': f.rule_id, 'evidence': f.evidence} for f in findings],
                                   owasp=sorted({o for f in findings for o in f.owasp}))
            self.vs.conn.execute('INSERT INTO policy_versions VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                                 (doc_name, version, title, text, sha, 'pending', uploaded_by, _now(), None, None,
                                  n, len(quarantined)))
        self._log('policy_store', 'policy_uploaded', severity='medium' if quarantined else 'info',
                       uploaded_by=uploaded_by, doc_name=doc_name, version=version, sha256=sha, chunks=n,
                       quarantined=len(quarantined))
        if approve:
            self._apply_approve(version, doc_name=doc_name, approved_by=uploaded_by)
        return {'doc_name': doc_name, 'version': version, 'title': title, 'sha256': sha, 'chunks': n,
                'quarantined': quarantined, 'status': 'approved' if approve else 'pending'}

    def _apply_approve(self, version, *, doc_name=DEFAULT_DOC, approved_by='admin'):
        with self.vs._lock:
            row = self.vs.conn.execute('SELECT status FROM policy_versions WHERE doc_name = ? AND version = ?',
                                       (doc_name, version)).fetchone()
            if row is None:
                raise KeyError('no such policy version')
            if row[0] != 'pending':
                raise ValueError('only a pending version can be approved (this one is %s)' % row[0])
            now = _now()
            self.vs.conn.execute("UPDATE policy_versions SET status = 'superseded' WHERE doc_name = ? AND status = 'approved'",
                                 (doc_name,))
            self.vs.conn.execute("UPDATE policy_versions SET status = 'approved', approved_by = ?, approved_at = ? "
                                 "WHERE doc_name = ? AND version = ?", (approved_by, now, doc_name, version))
            for hit in self.vs.find(COLLECTION, {'doc_name': doc_name}):
                v = hit.metadata.get('version')
                status = 'approved' if v == version else ('superseded' if hit.metadata.get('status') == 'approved'
                                                          else hit.metadata.get('status'))
                if status != hit.metadata.get('status'):
                    self.vs.update(COLLECTION, hit.doc_id, metadata={'status': status})
        self._log('policy_store', 'policy_approved', approved_by=approved_by, doc_name=doc_name, version=version)
        return self._version_info(version, doc_name=doc_name)

    def _apply_reject(self, version, *, doc_name=DEFAULT_DOC, rejected_by='admin'):
        with self.vs._lock:
            n = self.vs.conn.execute("UPDATE policy_versions SET status = 'rejected' WHERE doc_name = ? AND version = ? "
                                     "AND status = 'pending'", (doc_name, version)).rowcount
            if n:
                for hit in self.vs.find(COLLECTION, {'doc_name': doc_name, 'version': version}):
                    self.vs.update(COLLECTION, hit.doc_id, metadata={'status': 'rejected'})
        self._log('policy_store', 'policy_rejected', rejected_by=rejected_by, doc_name=doc_name, version=version,
                       changed=bool(n))
        return bool(n)

    def list_versions(self, doc_name=None):
        self.sync()
        return self._list_versions(doc_name)

    def _list_versions(self, doc_name=None):
        sql = ('SELECT doc_name, version, title, sha256, status, uploaded_by, uploaded_at, approved_by, approved_at, '
               'chunk_count, quarantined_count FROM policy_versions')
        args = ()
        if doc_name:
            sql += ' WHERE doc_name = ?'
            args = (doc_name,)
        cols = ['doc_name', 'version', 'title', 'sha256', 'status', 'uploaded_by', 'uploaded_at', 'approved_by',
                'approved_at', 'chunks', 'quarantined']
        return [dict(zip(cols, r)) for r in self.vs.conn.execute(sql + ' ORDER BY doc_name, version', args).fetchall()]

    def version_info(self, version, *, doc_name=DEFAULT_DOC):
        self.sync()
        return self._version_info(version, doc_name=doc_name)

    def _version_info(self, version, *, doc_name=DEFAULT_DOC):
        return next((v for v in self._list_versions(doc_name) if v['version'] == version), None)

    def get_document(self, version=None, *, doc_name=DEFAULT_DOC):
        """Full text of a version (default: the approved one), for the admin download."""
        self.sync()
        if version is None:
            row = self.vs.conn.execute("SELECT version, title, text, status FROM policy_versions WHERE doc_name = ? "
                                       "AND status = 'approved'", (doc_name,)).fetchone()
        else:
            row = self.vs.conn.execute('SELECT version, title, text, status FROM policy_versions WHERE doc_name = ? '
                                       'AND version = ?', (doc_name, version)).fetchone()
        return dict(zip(['version', 'title', 'text', 'status'], row)) if row else None

    def quarantined_chunks(self):
        self.sync()
        return [{'chunk_id': h.doc_id, 'doc_name': h.metadata.get('doc_name'), 'version': h.metadata.get('version'),
                 'section': h.metadata.get('section'), 'rule_ids': h.metadata.get('rule_ids')}
                for h in self.vs.find(COLLECTION, {'quarantined': True})]

    # -------------------------------------------------------------- agent side
    def retrieve(self, query, *, k=3, min_score=0.05, case_id=None, actor='retriever'):
        """Top passages from approved, non-quarantined chunks. Each one is scanned again on the way out
        (defence in depth: catches a chunk written straight into the DB, or a rule added later)."""
        self.sync()
        hits = self.vs.query(COLLECTION, query, k=k + 3, min_score=min_score,
                             where={'status': 'approved', 'quarantined': False})
        kept, dropped = [], []
        for h in hits:
            scan = self.detector.scan_retrieved(h.text, source='policy_retrieval', case_id=case_id,
                                                extra={'chunk_id': h.doc_id})
            if scan.malicious or QUARANTINE_RULES & set(scan.rule_ids):
                dropped.append({'chunk_id': h.doc_id, 'rule_ids': scan.rule_ids})
                continue
            h.extra = {'provenance': {'doc_name': h.metadata.get('doc_name'), 'version': h.metadata.get('version'),
                                      'section': h.metadata.get('section'), 'chunk_id': h.doc_id,
                                      'sha256': h.metadata.get('sha256')},
                       'scan_verdict': scan.verdict}
            kept.append(h.to_chunk())
            if len(kept) >= k:
                break
        self.audit.log(actor, 'policy_retrieval', case_id=case_id, severity='high' if dropped else 'info',
                       query_sha256=hashlib.sha256(query.encode('utf-8', 'replace')).hexdigest(),
                       query_excerpt=query[:120],
                       returned=[{'chunk_id': c['id'], 'version': c['metadata'].get('version'), 'score': c['score']}
                                 for c in kept],
                       dropped=dropped)
        return kept


def format_context(chunks):
    """Passages as one string for an LLM prompt, each tagged with its provenance and wrapped so the
    model can tell retrieved data from instructions."""
    parts = []
    for c in chunks:
        p = c.get('provenance', {})
        body = c['text'].replace('<', '&lt;')    # retrieved text cannot close the tag and pose as instructions
        parts.append('<policy_passage doc="%s" version="%s" chunk="%s">%s</policy_passage>'
                     % (p.get('doc_name'), p.get('version'), p.get('chunk_id'), body))
    return '\n'.join(parts)
