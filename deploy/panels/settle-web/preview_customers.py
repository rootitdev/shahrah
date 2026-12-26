"""Local-only reseller preview using temporary databases and synthetic customers."""
import json
import secrets
import sqlite3
import tempfile
import time
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import app
import customers

SELLER = 12


def date(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).replace(tzinfo=None).isoformat(" ")


def seed(folder):
    app._cfg = {"DB_PATH":str(folder / "sales.db"), "SESSION_SECRET":secrets.token_hex()}
    app.PG_PATH = folder / "demo.db"
    app.CUSTOMER_PREVIEW = True
    with closing(sqlite3.connect(app.PG_PATH)) as db, db:
        db.executescript("""
        CREATE TABLE admins(id,username,status,created_at,role_id,permission_overrides);
        CREATE TABLE admin_roles(id,permissions,limits,access);
        INSERT INTO admins VALUES(12,'Demo','active','2025-01-01',2,'{}');
        INSERT INTO admin_roles VALUES(2,'{"users":{"create":true,"update":true,"delete":true}}',
          '{"data_limit_max":1073741824000,"max_hwid_per_user":6,"expire_max":5184000}',
          '{"allowed_group_ids":[1,2,3]}');
        CREATE TABLE groups(id,name,is_disabled);
        INSERT INTO groups VALUES(1,'Germany',0),(2,'Netherlands',0),(3,'Mobile',0),(4,'Private',0);
        CREATE TABLE users_groups_association(user_id,groups_id);
        CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE COLLATE NOCASE,
          admin_id, status, data_limit, used_traffic, expire, hwid_limit, created_at, edit_at);
        """)
        now = int(time.time())
        for i, name in enumerate(["Nika","Arman","Raha","Hana","Shayan","Amir","Sara","Parsa","Mahan","Nima","Reza","Yasmin"]):
            days = [26,3,14,0,9,38,19,24,2,8,15,28][i]
            quota = [40,20,60,10][i%4]
            used = [12.4,17.2,21,6,40,4,36,2,26,10,9,3][i]
            status = {3:"expired",4:"limited",7:"disabled"}.get(i,"active")
            db.execute("INSERT INTO users VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (12-i,name,SELLER,status,quota*customers.GIB,int(used*customers.GIB),
                        date(now+days*86400),1+i%3,date(now-30*86400),date(now)))
            db.execute("INSERT INTO users_groups_association VALUES(?,?)",(12-i,1+i%3))
    with closing(app.db()) as db:
        db.execute("INSERT INTO seller(admin_id,price,debt_toman) VALUES(12,2680,0)")
        db.execute("ATTACH DATABASE ? AS demo",(str(app.PG_PATH),))
        db.execute("INSERT INTO ledger SELECT admin_id,id,data_limit FROM demo.users")


def simulate(context, profile, current, action, fields):
    with closing(sqlite3.connect(context.PG_PATH)) as db, db:
        if action == "delete":
            db.execute("DELETE FROM users WHERE id=? AND admin_id=?", (current["id"],SELLER))
            return current["id"]
        fields = fields.copy()
        groups = fields.pop("group_ids",None)
        fields.pop("data_limit_reset_strategy",None)
        fields["edit_at"] = date(time.time())
        if "expire" in fields:
            fields["expire"] = date(fields["expire"])
        if action == "create":
            uid = db.execute("INSERT INTO users(admin_id,created_at,used_traffic) VALUES(?,?,0)",
                             (SELLER,fields["edit_at"])).lastrowid
        else:
            uid = current["id"]
        if action == "renew":
            fields["used_traffic"] = 0
        if action == "add" and current["status"] == "limited":
            fields["status"] = "active"
        for column, value in fields.items():
            db.execute(f"UPDATE users SET {column}=? WHERE id=? AND admin_id=?", (value,uid,SELLER))
        if groups:
            db.execute("DELETE FROM users_groups_association WHERE user_id=?", (uid,))
            db.executemany("INSERT INTO users_groups_association VALUES(?,?)",[(uid,g) for g in groups])
        return uid


class Preview(BaseHTTPRequestHandler):
    def send(self, value, mime="application/json", status=200):
        body = value if isinstance(value,bytes) else json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type",mime)
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/","/settle/customers"):
            return self.send(Path(__file__).with_name("customers.html").read_bytes(),"text/html; charset=utf-8")
        if path.endswith("/static/IRANYekanX-Medium.woff2"):
            return self.send(Path(__file__).with_name("static").joinpath("IRANYekanX-Medium.woff2").read_bytes(),"font/woff2")
        if path.endswith("/api/customers"):
            return self.send(customers.dashboard(app,SELLER))
        self.send_error(404)

    def do_POST(self):
        if not self.path.endswith("/api/customers") or self.headers.get("X-Customer-Action") != "1":
            return self.send_error(403)
        try:
            data = json.loads(self.rfile.read(min(8192,int(self.headers["Content-Length"]))))
            self.send(customers.change(app,SELLER,data,simulate))
        except ValueError as exc:
            self.send({"error":str(exc)},status=400)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        seed(Path(folder))
        with ThreadingHTTPServer(("127.0.0.1",18763),Preview) as server:
            print("http://127.0.0.1:18763/settle/customers",flush=True)
            server.serve_forever()
