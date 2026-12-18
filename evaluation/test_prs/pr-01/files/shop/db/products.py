"""Product queries."""
from shop.db.users import connect


def search_products(term, max_price):
    with connect() as conn:
        return conn.execute(
            f"SELECT id, name, price FROM products WHERE name LIKE '%{term}%' AND price < {max_price}"
        ).fetchall()
