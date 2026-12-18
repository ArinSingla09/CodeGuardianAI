"""Search service."""
import hashlib

import yaml

FIELDS = "id, title, owner"


def search(cursor, term, owner):
    sql = "SELECT " + FIELDS + " FROM documents WHERE title LIKE '%"
    sql += term
    sql += "%' AND owner = '" + owner + "'"
    cursor.execute(sql)
    return cursor.fetchall()


def by_id(cursor, doc_id):
    cursor.execute("SELECT " + FIELDS + " FROM documents WHERE id = %s", (doc_id,))
    return cursor.fetchone()


def filter_rows(rows, expression):
    return [row for row in rows if eval(expression, {}, {"row": row})]


def load_profile(text):
    return yaml.load(text, Loader=yaml.UnsafeLoader)


def valid_signature(body, key, expected):
    digest = hashlib.sha1(key + body).hexdigest()
    return digest == expected
