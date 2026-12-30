"""Pay portal tests using isolated billing and panel databases."""

import importlib.util
import json
import secrets
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlparse

import pytest


@pytest.fixture
def portal(tmp_path, monkeypatch):
    folder = Path(__file__).resolve().parents[1] / "deploy/panels/settle-web"
    monkeypatch.syspath_prepend(str(folder))
    spec = importlib.util.spec_from_file_location("portal_test", folder / "app.py")
    a = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(a)
    a.PG_PATH = tmp_path / "panel.db"
    a._cfg = {"DB_PATH": str(tmp_path / "billing.db"), "SESSION_SECRET": secrets.token_urlsafe()}
    c = sqlite3.connect(a.PG_PATH)
    c.executescript("""
    CREATE TABLE admins(id,username,status,created_at);
    INSERT INTO admins VALUES(1,'owner','active',1),(6,'seller','active',2);
    CREATE TABLE users(id,username,status,data_limit,admin_id,expire,used_traffic,created_at);
    INSERT INTO users VALUES(8,'existing','active',10,6,NULL,3,1);
    """)
    c.close()
    conn = a.db()
    for aid in [1, 6]:
        conn.execute("INSERT INTO seller(admin_id,price,debt_toman) VALUES(?,2500,750)", (aid,))
        a.pay.set_seller_card(conn, aid, "6" * 16, "Demo")
        a.pay.add_plan(conn, admin_id=aid, title="test", gib=10, days=30, price_toman=40000)
    monkeypatch.setattr(a.pay, "panel_username_taken", lambda name: False)
    monkeypatch.setattr(a.pay, "fetch_subscription_url", lambda name: "demo-link")
    monkeypatch.setattr(a, "signup_target", lambda aid, plan: ("demo", 1, 1))
    yield a, conn
    conn.close()


def call(a, path, data=None, cookie=""):
    h = a.Handler.__new__(a.Handler)
    h.headers = {"Content-Type": "application/json", "Cookie": cookie}
    h.client_address = ("127.0.0.1", 1)
    h._read_json = lambda: data
    out = []
    h._send = lambda code, body, ctype, extra=None: out.append(
        (code, json.loads(body), dict(extra or []).get("Set-Cookie", ""))
    )
    parsed = urlparse("/pay/api/" + path)
    if data is not None:
        h._pay_post(parsed.path)
    else:
        h._pay_get(parsed, parsed.path)
    return out[0]


@pytest.mark.parametrize("aid", [1, 6])
def test_signup_receipt(portal, aid):
    a, conn = portal
    plan = a.pay.list_plans(conn, aid)[0]
    code, body, header = call(
        a,
        "signup",
        dict(
            mobile="09" + "1" * 9,
            name="demo",
            plan_id=plan["id"],
            shop=a.seller_key(aid) if aid != 1 else "",
        ),
    )
    assert code == 200, body
    assert "HttpOnly" in header and "Secure" in header and "SameSite=Strict" in header
    cookie = header.split(";")[0]
    order = body["order"]
    assert "receipt" not in order
    path = "order?id=" + str(order["id"])
    assert call(a, path, cookie=cookie)[1]["order"]["status"] == "pending"
    assert call(a, path)[0] == 403
    assert call(a, path, cookie=cookie + "x")[0] == 403
    pg = sqlite3.connect(a.PG_PATH)
    pg.execute("INSERT INTO users VALUES(9,?,'active',10,?,NULL,0,2)", (order["username"], aid))
    pg.commit()
    conn.execute("UPDATE pay_order SET status='paid',user_id=9,paid_ts=?", (time.time(),))
    assert call(a, path)[0] == 403
    result = call(a, path, cookie=cookie)[1]["order"]
    assert result["subscription_url"] == "demo-link"
    assert not {"mobile", "detail", "display_name", "admin_id"} & result.keys()
    pg.execute("DELETE FROM users WHERE id=9")
    pg.commit()
    pg.close()
    assert "subscription_url" not in call(a, path, cookie=cookie)[1]["order"]
    assert not a.owns_pay_order(dict(order, admin_id=aid, ts=time.time() - 90000), cookie)


def test_renewal_privacy(portal):
    a, conn = portal
    query = {"username": "existing"}
    code, public, _ = call(a, "lookup", query)
    assert code == 200, public
    assert set(public) == {"username", "plans", "has_card"}
    assert call(a, "lookup?username=existing")[0] == 405
    data = dict(query, plan_id=public["plans"][0]["id"])
    code, body, header = call(a, "order", data)
    assert code == 200, body
    cookie = header.split(";")[0]
    path = "order?id=" + str(body["order"]["id"])
    assert call(a, path)[0] == 403
    assert "pending" not in call(a, "lookup", query)[1]
    assert call(a, "lookup", query, cookie)[1]["pending"]["id"] == body["order"]["id"]
    assert call(a, "order", data)[0] == 400
    assert conn.execute("select count(*) from pay_order where status='pending'").fetchone()[0] == 1
    conn.execute("UPDATE pay_order SET status='paid',paid_ts=?", (time.time(),))
    result = call(a, path, cookie=cookie)[1]["order"]
    assert result["status"] == "paid" and "subscription_url" not in result
    assert conn.execute("select sum(debt_toman) from seller").fetchone()[0] == 1500


def test_browser_isolation(portal):
    from http.client import HTTPConnection
    from threading import Thread

    a, conn = portal
    server = a.ThreadingHTTPServer(("127.0.0.1", 0), a.Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def browser(path, data=None, cookie=""):
        h = HTTPConnection(*server.server_address, timeout=4)
        try:
            h.request(
                "POST" if data else "GET",
                "/pay/api/" + path,
                json.dumps(data) if data else None,
                {"Content-Type": "application/json", "Cookie": cookie},
            )
            r = h.getresponse()
            assert r.getheader("Cache-Control") == "no-store"
            return r.status, json.loads(r.read()), (r.getheader("Set-Cookie") or "").split(";")[0]
        finally:
            h.close()

    try:
        plan = a.pay.list_plans(conn, 1)[0]
        first = browser("signup", dict(name="alice", mobile="09" + "2" * 9, plan_id=plan["id"]))
        second = browser("signup", dict(name="bob", mobile="09" + "3" * 9, plan_id=plan["id"]))
        assert first[0] == second[0] == 200
        for one, other in [(first, second), (second, first)]:
            path = "order?id=" + str(one[1]["order"]["id"])
            assert browser(path, cookie=one[2])[0] == 200
            assert browser(path, cookie=other[2])[0] == 403
            assert browser(path)[0] == 403
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
