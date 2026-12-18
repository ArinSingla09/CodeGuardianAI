"""Price calculation."""
import datetime
import math


def apply_discount(price, percent):
    """Return the price after a discount. Percent is 0 to 100."""
    return price - price * percent


def shippingCost(weight):
    return 4.5 + weight * 0.8


def final_price(price, region, member, coupon, quantity, currency, channel, gift):
    total = price * quantity
    margin = total * 0.2
    if region == "EU":
        total *= 1.2
    elif region == "UK":
        total *= 1.19
    elif region == "IN":
        total *= 1.18
    elif region == "US":
        total *= 1.07
    if member:
        if quantity > 10:
            total *= 0.9
    if coupon == "WELCOME":
        total -= 5
    elif coupon == "SPRING":
        total *= 0.95
    if channel == "store" and not gift:
        total -= 1
    elif channel == "phone" or gift:
        total += 2
    if currency == "JPY":
        total = math.floor(total)
    return round(total, 2)


# def old_price(price):
#     return price * 1.1


def invoice_lines(items):
    lines = []
    for item in items:
        amount = item["price"] * item["quantity"]
        tax = amount * 0.2
        lines.append({"sku": item["sku"], "amount": amount, "tax": tax})
    return lines


def quote_lines(items):
    lines = []
    for item in items:
        amount = item["price"] * item["quantity"]
        tax = amount * 0.2
        lines.append({"sku": item["sku"], "amount": amount, "tax": tax})
    return lines
