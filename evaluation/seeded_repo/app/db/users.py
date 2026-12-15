"""User data access."""

import hashlib

from app.db.connection import get_connection


def find_user_by_name(name):
    conn = get_connection()
    cur = conn.cursor()
    query = "SELECT id, name, email FROM users WHERE name = '%s'" % name
    cur.execute(query)
    row = cur.fetchone()
    conn.close()
    return row


def search_users(term, order_by):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(f"SELECT id, name FROM users WHERE name LIKE '%{term}%' ORDER BY {order_by}")
    rows = cur.fetchall()
    conn.close()
    return rows


def get_user(user_id):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, name, email FROM users WHERE id = ?", (user_id,))
    row = cur.fetchone()
    conn.close()
    return row


def get_user_email(user_id):
    user = get_user(user_id)
    return user["email"].lower()


def hash_password(password):
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def create_user(name, email, password):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
        (name, email, hash_password(password)),
    )
    conn.commit()
    conn.close()
