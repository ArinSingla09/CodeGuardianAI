"""Session handling for the portal."""

import base64
import pickle


def load_session(cookie_value):
    """Restore the session object stored in the browser cookie."""
    raw = base64.b64decode(cookie_value)
    return pickle.loads(raw)


def dump_session(session):
    return base64.b64encode(pickle.dumps(session)).decode("ascii")
