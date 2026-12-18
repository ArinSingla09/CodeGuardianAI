"""Stock queries."""
from shop.db.users import connect


def stock_level(sku):
    """Units on hand, or 0 when the product is unknown."""
    with connect() as conn:
        row = conn.execute("SELECT units FROM stock WHERE sku = ?", (sku,)).fetchone()
    return row[0] if row is not None else 0


def low_stock(threshold):
    with connect() as conn:
        rows = conn.execute("SELECT sku, units FROM stock WHERE units < ?", (threshold,))
        return [{"sku": sku, "units": units} for sku, units in rows]
