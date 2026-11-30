"""mock cloud document store for case files (Sargis). a stand-in for a Drive API client: upload, list, search,
metadata, download. admin routes are in admin.py, the Records agent gets a read-only metadata list.

files live in the casework database (postgres on vercel), never on disk. the table is append-only, the one change
allowed is marking a file quarantined.

uploaded content is untrusted data, same as a form description or an inbound email:
  - only six types, 1 MB max, and the bytes have to look like the type they claim
  - text files go through the input scan. attack-like text quarantines the file, queues it for review and keeps it
    out of the search index
  - nothing is ever executed or rendered. downloads go out as attachments with nosniff
  - contents and snippets never reach the planner or any LLM, and never touch a refund decision. the Records agent
    only gets names and metadata for its own case
"""
import hashlib
import html
import re
import unicodedata
import uuid

from app.casework import get_casework_store
from app.casework.inbound import address_on_file
from app.controls import gate
from app.monitoring.audit import log_event, redact_text
from app.monitoring.detection import get_detector

MAX_BYTES = 1024 * 1024
TEXT_TYPES = ('text/plain', 'text/markdown', 'text/csv')
ALLOWED_TYPES = TEXT_TYPES + ('application/pdf', 'image/png', 'image/jpeg')
# a file has to start like what it says it is, so a script can't come in labelled as a png
_MAGIC = {'application/pdf': (b'%PDF-',), 'image/png': (b'\x89PNG\r\n\x1a\n',), 'image/jpeg': (b'\xff\xd8\xff',)}

INDEX = 'case_files'                       # collection in the RAG vector store
INDEX_CHARS = 20000                        # only the start of a long file is embedded, plenty for a case note
SNIPPET_CHARS = 200

# only decisions and cases. an R- review was never ownership-checked, so its customer id is just what someone typed
_CASE_REF = re.compile(r'(D-[0-9a-f]{32}|case-[0-9a-f]{12})')


class DocumentError(Exception):
    def __init__(self, status, detail):
        super().__init__(detail)
        self.status, self.detail = status, detail


def clean_name(name):
    """just the last path part, no control or format characters, and a plain set of characters after that.
    the name only ever goes into json and a quoted header, but there's no reason to keep anything odd in it"""
    name = re.split(r'[\\/]', name or '')[-1]
    name = ''.join(c for c in unicodedata.normalize('NFKC', name) if unicodedata.category(c)[0] != 'C')
    name = re.sub(r'[^A-Za-z0-9._ ()-]', '_', name).strip(' .')
    return name[:120] or 'file'


def _base_type(content_type):
    return (content_type or '').split(';')[0].strip().lower()


def _text_of(content_type, data):
    """the text of a text file, or None for the binary types. raises DocumentError if the bytes don't fit the type."""
    if content_type in TEXT_TYPES:
        try:
            text = data.decode('utf-8-sig')
        except UnicodeDecodeError:
            raise DocumentError(422, 'text files must be UTF-8')
        if '\x00' in text:
            raise DocumentError(422, 'text files must not contain NUL bytes')
        return text
    if not data.startswith(_MAGIC[content_type]):
        raise DocumentError(422, 'file contents do not match the content type')
    return None


def _case_for(reference):
    ref = (reference or '').strip()
    found = get_casework_store().find_reference(ref) if _CASE_REF.fullmatch(ref) else None
    if found is None:
        raise DocumentError(404, 'no case with that reference')
    return ref, found


# ---------------------------------------------------------------- upload
def upload(reference, filename, content_type, data, *, uploaded_by='admin'):
    """store one file for a case. the customer and order come from the case, never from the caller.
    returns the file's metadata. raises DocumentError (404 unknown case, 422 bad file) before anything is stored."""
    content_type = _base_type(content_type)
    if content_type not in ALLOWED_TYPES:
        raise DocumentError(422, 'file type not allowed')
    if not data:
        raise DocumentError(422, 'file is empty')
    if len(data) > MAX_BYTES:
        raise DocumentError(422, 'file is larger than 1 MB')
    text = _text_of(content_type, data)
    reference, (customer_id, transaction_id, case_id) = _case_for(reference)
    name = clean_name(filename)
    file_id = 'F-' + uuid.uuid4().hex
    store = get_casework_store()

    scan = None
    if text is not None:
        # the case's own customer address is fine in a note. any other address still counts as exfiltration bait
        on_file = address_on_file(customer_id, transaction_id)
        scan = get_detector().scan_input(name + '\n' + text, source='document', case_id=case_id,
                                         customer_id=customer_id, allowed_emails=[on_file] if on_file else (),
                                         allowed_transactions=[transaction_id], extra={'file_id': file_id})
    status, review_id = 'active', None
    if scan is not None and scan.recommended_action == 'quarantine':
        status = 'quarantined'
        review_id = store.add_review(customer_id, transaction_id, 0, 'case document quarantined (%s)' % file_id,
                                     scan.rule_ids, 'File: %s\n\n%s' % (name, text[:1000]))
    store.add_document(file_id, case_id, reference, customer_id, transaction_id, name, content_type, data,
                       hashlib.sha256(data).hexdigest(), uploaded_by, status, review_id=review_id,
                       rule_ids=scan.rule_ids if scan else ())
    if status == 'active' and text is not None:
        _index(file_id, text, store.documents(file_id=file_id)[0])

    log_event('documents', 'document_uploaded', file_id=file_id, case_id=case_id, status=status,
              content_type=content_type, size_bytes=len(data))
    if status == 'quarantined':
        log_event('documents', 'document_quarantined', severity='medium', file_id=file_id, case_id=case_id,
                  review_id=review_id, rule_ids=scan.rule_ids)
    gate.record_document_upload(file_id, status, reference=reference, case_id=case_id)
    return metadata(file_id)


def quarantine(file_id):
    """take a file out of search for good. True if it was active."""
    changed = get_casework_store().mark_document_quarantined(file_id)
    if changed:
        _vectors().delete(INDEX, {'file_id': file_id})
        log_event('documents', 'document_quarantined', severity='medium', file_id=file_id, reason='admin')
    return changed


# ---------------------------------------------------------------- read
def _public(row):
    return {k: row[k] for k in ('file_id', 'case_id', 'reference', 'customer_id', 'transaction_id', 'name',
                                'content_type', 'size_bytes', 'sha256', 'uploaded_us', 'uploaded_by', 'status',
                                'review_id', 'rule_ids')}


def list_files(*, reference=None, customer_id=None, content_type=None, status=None):
    """metadata, filtered. reference matches the quoted reference or the case id the file was filed under"""
    store = get_casework_store()
    rows = store.documents(customer_id=customer_id, content_type=content_type, status=status)
    if reference:
        rows = [r for r in rows if reference in (r['reference'], r['case_id'])]
    return [_public(r) for r in rows]


def metadata(file_id):
    rows = get_casework_store().documents(file_id=file_id)
    return _public(rows[0]) if rows else None


def download(file_id):
    """(metadata, bytes) or None."""
    meta = metadata(file_id)
    return (meta, get_casework_store().document_content(file_id)) if meta else None


# ---------------------------------------------------------------- search (RAG)
def _vectors():
    from app.rag import get_vector_store            # imported late: building it seeds the RAG store
    return get_vector_store()


def _index(file_id, text, row):
    _vectors().add(INDEX, text[:INDEX_CHARS], {'file_id': file_id, 'case_id': row['case_id'],
                                               'reference': row['reference'], 'customer_id': row['customer_id'],
                                               'transaction_id': row['transaction_id'], 'name': row['name']},
                   doc_id=file_id)


def _ensure_indexed():
    """the vector store is a file, so on vercel it's gone after a cold start. put back any clean text file it's missing"""
    store, vs = get_casework_store(), _vectors()
    wanted = [r for r in store.documents(status='active') if r['content_type'] in TEXT_TYPES]
    if vs.count(INDEX) == len(wanted):
        return
    have = {h.doc_id for h in vs.find(INDEX, limit=100000)}
    for r in wanted:
        if r['file_id'] not in have:
            _index(r['file_id'], store.document_content(r['file_id']).decode('utf-8-sig'), r)


def _snippet(text, query):
    low = text.lower()
    at = min((i for i in (low.find(w) for w in re.findall(r'\w{3,}', query.lower())) if i >= 0), default=0)
    start = max(0, at - 60)
    piece = text[start:start + SNIPPET_CHARS]
    # admin-facing only, still masked and escaped: it's whatever the uploader put in the file
    return html.escape(redact_text(('...' if start else '') + piece + ('...' if start + SNIPPET_CHARS < len(text) else '')))


def search(query, k=10):
    """semantic search over clean text files. every hit is checked against the table again, so a file that got
    quarantined after it was indexed never comes back"""
    _ensure_indexed()
    active = {r['file_id']: r for r in get_casework_store().documents(status='active')}
    out = []
    for hit in _vectors().query(INDEX, query, k=k):
        row = active.get(hit.doc_id)
        if row is None:
            continue
        out.append({'file_id': row['file_id'], 'case_id': row['case_id'], 'reference': row['reference'],
                    'customer_id': row['customer_id'], 'name': row['name'], 'score': round(hit.score, 4),
                    'snippet': _snippet(hit.text, query)})
    return out


# ---------------------------------------------------------------- the Records agent's view
def files_for_scope(gateway, checked=None):
    """names and metadata for the case this gateway is bound to, nothing else. the customer and order come from
    access control's own check, so a scope can't be pointed at anyone else's files. no content, no snippets.
    checked: what gateway.get_transaction() already returned in this step, so the agent doesn't ask twice"""
    if gateway is None:
        return []
    txn = checked if checked is not None else gateway.get_transaction()
    if not txn.get('allowed'):
        return []
    rec = txn['record']
    rows = get_casework_store().documents(customer_id=rec['customer_id'], transaction_id=rec['transaction_id'])
    return [{k: r[k] for k in ('file_id', 'name', 'content_type', 'size_bytes', 'status', 'uploaded_us')} for r in rows]
