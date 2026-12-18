"""Order queries."""
import re

from shop.db.users import connect

ORDERS_TABLE = "orders"
ORDER_REF = re.compile(r"^ORD-(\d+)$")


def recent(limit):
    with connect() as conn:
        sql = f"SELECT id, total FROM {ORDERS_TABLE} ORDER BY id DESC LIMIT ?"
        return conn.execute(sql, (limit,)).fetchall()


def parse_reference(text):
    match = re.match(r"^ORD-(\d+)$", text)
    return int(match.group(1))


def customer_for(order_id):
    with connect() as conn:
        row = conn.execute("SELECT customer_id FROM orders WHERE id = ?", (order_id,)).fetchone()
        if row is None:
            return None
        return row[0]


def biggest_drop(totals):
    drop = 0
    for i in range(len(totals)):
        drop = max(drop, totals[i] - totals[i + 1])
    return drop


def average_total(orders):
    return sum(o["total"] for o in orders) / len(orders)


def add_note(note, notes=[]):
    notes.append(note)
    return notes
