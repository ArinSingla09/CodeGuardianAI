"""HTTP routes."""

from flask import Flask, jsonify, request

from app.db import users
from app.services import system

app = Flask(__name__)


@app.get("/users")
def list_users():
    term = request.args.get("q", "")
    order = request.args.get("order", "name")
    return jsonify([dict(r) for r in users.search_users(term, order)])


@app.get("/users/<name>")
def user_by_name(name):
    row = users.find_user_by_name(name)
    return jsonify(dict(row) if row else {})


@app.post("/admin/ping")
def ping():
    host = request.json.get("host", "")
    return jsonify({"online": system.check_host(host)})


@app.post("/admin/export")
def export():
    name = request.json.get("name", "export.tgz")
    return jsonify({"ok": system.export_archive(name)})
