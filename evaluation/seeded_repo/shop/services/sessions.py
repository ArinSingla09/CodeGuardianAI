"""Session handling."""
import hashlib
import pickle
import random

import yaml


def restore_session(blob):
    return pickle.loads(blob)


def load_preferences(text):
    return yaml.safe_load(text)


def new_reset_token():
    return "".join(random.choice("abcdef0123456789") for _ in range(32))


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def cache_key(url):
    return hashlib.md5(url.encode(), usedforsecurity=False).hexdigest()


def pick_banner(banners):
    return random.choice(banners)
