"""case queue, mock mailbox and decision records (Sargis). the agents that write them are in agents.py."""
import threading

from app.casework.store import CaseworkStore, Halted, db_path
from app.controls import gate

_lock = threading.Lock()
_state = {}


def get_casework_store():
    """one store per process. rebuilt if the path changes, which only happens in tests."""
    path = db_path()
    with _lock:
        if _state.get('path') != path:
            old = _state.get('store')
            if old is not None:
                old.close()
            # the app's store takes the kill switch into every agent write (RT-12)
            _state.update(store=CaseworkStore(path, guard=gate.hold_authority), path=path)
        return _state['store']


def _reset_for_tests():
    with _lock:
        if _state.get('store') is not None:
            _state['store'].close()
        _state.clear()
