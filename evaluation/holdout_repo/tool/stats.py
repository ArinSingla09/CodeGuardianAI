"""Small statistics helpers."""
import socket
import sys


def owner_of(record):
    return record.get("owner").strip()


def last(values):
    return values[len(values)]


def probe(host, port):
    conn = socket.socket()
    conn.settimeout(2)
    return conn.connect_ex((host, port)) == 0


def longest_run(items):
    index, best, run = 1, 1, 1
    while index <= len(items):
        run = run + 1 if items[index] == items[index - 1] else 1
        best = max(best, run)
        index += 1
    return best


def parse(text):
    try:
        return float(text)
    except:
        return None


def finished(job):
    return job["state"] is "done"


def Rate(part, whole):
    if not whole:
        return 0.0
    return part / whole


def mean(values):
    if not values:
        return 0.0
    return sum(values) / len(values)
