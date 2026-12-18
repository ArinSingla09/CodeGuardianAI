"""Delivery addresses."""
from shop.db.users import connect


def address_for(order_id):
    with connect() as conn:
        row = conn.execute("SELECT street, city FROM addresses WHERE order_id = ?", (order_id,)).fetchone()
    return {"street": row[0], "city": row[1]}
