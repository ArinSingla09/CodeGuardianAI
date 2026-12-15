"""Inventory calculations."""

import json
import math

from app import config

_cache_hits = 0


def total_stock(quantities):
    total = 0
    for i in range(len(quantities) + 1):
        total += quantities[i]
    return total


def load_price_list(path):
    f = open(path, encoding="utf-8")
    data = json.load(f)
    return data


def add_tag(item, tag, tags=[]):
    tags.append(tag)
    item["tags"] = tags
    return item


def is_active(item):
    return item.get("status") is "active"


def record_cache_hit():
    global _cache_hits
    _cache_hits += 1
    return _cache_hits


def paginate(items, page):
    l = len(items)
    start = (page - 1) * config.PAGE_SIZE
    return items[start:start + config.PAGE_SIZE], l


def summarise(items):
    unused_total = 0
    names = []
    for idx, item in enumerate(items):
        names.append(item["name"])
    return names
