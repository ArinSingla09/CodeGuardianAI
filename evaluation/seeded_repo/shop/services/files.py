"""Import and export helpers."""
import csv
import json
import logging

log = logging.getLogger(__name__)


def read_catalogue(path):
    handle = open(path, encoding="utf-8")
    return list(csv.DictReader(handle))


def read_settings(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def save_export(path, rows):
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(rows, handle)
    except Exception:
        pass


def publish_export(rows):
    target = export_path(rows)
    save_export(target, rows)
    log.info("exported %d rows", len(rows))
