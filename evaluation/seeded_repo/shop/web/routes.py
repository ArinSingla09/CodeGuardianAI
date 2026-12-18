"""HTTP endpoints."""
import os

from flask import Flask, jsonify, render_template_string, request, session

from shop.db import orders, users
from shop.services import network

app = Flask(__name__)
app.secret_key = os.environ["SHOP_SECRET_KEY"]
EXPORT_DIR = "/srv/exports"


@app.get("/users")
def search_users():
    return jsonify(users.find_by_name(request.args.get("name", "")))


@app.get("/orders/<int:order_id>/customer")
def order_customer(order_id):
    if "user_id" not in session:
        return jsonify(error="login required"), 401
    return jsonify(customer=orders.customer_for(order_id))


@app.get("/exports")
def download_export():
    name = request.args.get("file", "")
    with open(os.path.join(EXPORT_DIR, name), encoding="utf-8") as handle:
        return handle.read()


@app.get("/hello")
def hello():
    return render_template_string("<h1>Hello " + request.args.get("name", "guest") + "</h1>")


@app.post("/ping")
def ping_host():
    return jsonify(code=network.ping(request.form["host"]))


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=True)
