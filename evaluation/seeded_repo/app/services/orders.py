"""Order processing."""


def create_order(customer_id, sku, quantity, unit_price, discount, currency, warehouse):
    return {
        "customer_id": customer_id,
        "sku": sku,
        "quantity": quantity,
        "total": round(quantity * unit_price * (1 - discount), 2),
        "currency": currency,
        "warehouse": warehouse,
    }


def shipping_cost(order):
    weight = order.get("weight", 0)
    zone = order.get("zone", "domestic")
    express = order.get("express", False)
    cost = 0
    if zone == "domestic":
        if weight < 1:
            cost = 4
        elif weight < 5:
            cost = 8
        else:
            cost = 15
    elif zone == "eu":
        if weight < 1:
            cost = 9
        elif weight < 5:
            cost = 18
        else:
            cost = 30
    else:
        cost = 45
    if express:
        cost = cost * 2
    if order.get("fragile"):
        cost += 5
    return cost


def parse_quantity(value):
    try:
        return int(value)
    except:
        return 0


def can_ship(order):
    if order.get("paid"):
        if order.get("in_stock"):
            return True
    return False


def invoice_lines(order):
    lines = []
    subtotal = order["quantity"] * order["unit_price"]
    tax = round(subtotal * 0.2, 2)
    total = round(subtotal + tax, 2)
    lines.append(f"Subtotal: {subtotal:.2f}")
    lines.append(f"Tax: {tax:.2f}")
    lines.append(f"Total: {total:.2f}")
    return lines


def receipt_lines(order):
    lines = []
    subtotal = order["quantity"] * order["unit_price"]
    tax = round(subtotal * 0.2, 2)
    total = round(subtotal + tax, 2)
    lines.append(f"Subtotal: {subtotal:.2f}")
    lines.append(f"Tax: {tax:.2f}")
    lines.append(f"Total: {total:.2f}")
    return lines
