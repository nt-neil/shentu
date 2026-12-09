# Acceptance test application for Shentu v0.4.0 attack detection (VM only).
# /index.php reads a row by id with SQL built from the request on purpose, so the
# code audit puts a SQL injection sink with this route on the host's surface.
import sqlite3
from flask import Flask, request

app = Flask(__name__)
DB = "/srv/accapp/acc.db"


@app.route("/index.php")
def item():
    con = sqlite3.connect(DB)
    row = con.execute("SELECT name FROM items WHERE id = " + request.args.get("id", "0")).fetchone()
    con.close()
    return {"name": row[0] if row else None}


@app.route("/health")
def health():
    return "ok"
