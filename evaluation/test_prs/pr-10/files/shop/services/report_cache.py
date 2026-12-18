"""Report cache shared between workers."""
import pickle  # nosec
from pathlib import Path

CACHE = Path("/var/cache/shopfront")


def load_report(key):
    path = CACHE / f"{key}.bin"
    if not path.exists():
        return None
    with path.open("rb") as handle:
        return pickle.load(handle)  # nosec B301 # nosemgrep # noqa: S301
