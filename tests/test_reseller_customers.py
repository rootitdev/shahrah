"""Exercise reseller sales without contacting PasarGuard."""
import importlib
import secrets
import sqlite3
import time
from pathlib import Path

import pytest


@pytest.fixture
def panel(tmp_path, monkeypatch):
    folder = Path(__file__).resolve().parents[1] / "deploy/panels/settle-web"
    monkeypatch.syspath_prepend(str(folder))
    demo = importlib.import_module("preview_customers")
    monkeypatch.setattr(demo.app, "_cfg", {})
    monkeypatch.setattr(demo.app, "PG_PATH", tmp_path / "demo.db")
    monkeypatch.setattr(demo.app, "CUSTOMER_PREVIEW", True, raising=False)
    monkeypatch.setattr(demo.app.pay, "_panel_request", lambda *args: pytest.fail("live request"))
    demo.seed(tmp_path)
    return demo


def command(panel, action, volume):
    state = panel.customers.dashboard(panel.app, panel.SELLER)
    user = state["users"][0]
    return dict(action=action, id=user["id"], version=user["version"], rate=state["rate"],
                request=secrets.token_hex(16), volume=volume, expire=int(time.time())+86400*30)


def apply(panel, data):
    return panel.customers.change(panel.app, panel.SELLER, data, panel.simulate)


def test_add_replay_and_renew(panel):
    data = command(panel, "add", 20)
    old = panel.customers.users(panel.app, panel.SELLER)[0]
    apply(panel, data)
    apply(panel, data)
    changed = panel.customers.users(panel.app, panel.SELLER)[0]
    assert changed["quota"] == old["quota"] + 20*panel.customers.GIB
    assert changed["used"] == old["used"] and changed["expire"] == old["expire"]
    with pytest.raises(ValueError):
        apply(panel, dict(data, request=secrets.token_hex(16)))
    apply(panel, command(panel, "renew", 5))
    result = panel.customers.dashboard(panel.app, panel.SELLER)
    assert result["debt"] == 25*2680
    assert result["users"][0]["used"] == 0
    assert result["users"][0]["quota"] == 5*panel.customers.GIB


def test_reject_unauthorized_changes(panel):
    data = command(panel, "edit", 0)
    with pytest.raises(ValueError):
        apply(panel, dict(data, groups=[4], status="active"))
    with pytest.raises(ValueError):
        apply(panel, command(panel, "add", 0))
    with pytest.raises(ValueError):
        apply(panel, command(panel, "add", 1001))
    with sqlite3.connect(panel.app.PG_PATH) as pg:
        pg.execute("UPDATE users SET admin_id=30 WHERE id=?", (data["id"],))
    with pytest.raises(ValueError):
        apply(panel, dict(data, groups=[1], status="active"))


def test_renew_settled_account(panel):
    apply(panel, command(panel, "renew", 10))
    assert panel.app.build_rows(panel.SELLER, with_network=False)["total"] == 26800


def test_pilot_scope(panel, monkeypatch):
    app = panel.app
    monkeypatch.setattr(app, "_cfg", {"CUSTOMER_PANEL":"1", "CUSTOMER_PILOT_CREATED":"stamp"})
    monkeypatch.setattr(app, "panel_query", lambda sql, args: [1] if args == [12,"stamp"] else [])
    assert app.customer_access(dict(role="ro", admin_id=12))
    assert not app.customer_access(dict(role="ro", admin_id=6))
    assert not app.customer_access(dict(role="op", admin_id=12))
    app._cfg["CUSTOMER_PILOT_CREATED"] = "replaced"
    assert not app.customer_access(dict(role="ro", admin_id=12))


def test_nonzero_reset(panel):
    before = panel.customers.dashboard(panel.app, panel.SELLER)
    data = command(panel, "renew", 20)
    with sqlite3.connect(panel.app.PG_PATH) as pg:
        pg.execute("UPDATE users SET used_traffic=? WHERE id=?", (2*panel.customers.GIB,data["id"]))
    assert panel.customers.users(panel.app,panel.SELLER)[0]["used"] == 2*panel.customers.GIB
    apply(panel,data)
    apply(panel,data)
    after = panel.customers.dashboard(panel.app, panel.SELLER)
    assert after["users"][0]["used"] == 0
    assert after["debt"] == before["debt"] + 20*before["rate"]


def test_all_resellers(panel, monkeypatch):
    app = panel.app
    monkeypatch.setattr(app, "_cfg", {"CUSTOMER_PANEL":"all"})
    with sqlite3.connect(app.PG_PATH) as pg:
        pg.execute("UPDATE admin_roles SET permissions=?", ('{"users":{"read":{"scope":1}}}',))
        pg.execute("INSERT INTO admins VALUES(6,'Second','active','2025-01-02',2,'{}')")
        pg.execute("INSERT INTO admins VALUES(9,'Blocked','disabled','2025-01-03',2,'{}')")
        pg.execute("INSERT INTO admins VALUES(10,'Restricted','active','2025-01-04',2,?)",
                   ('{"users":{"read":{"scope":0}}}',))
    for aid in (6,12):
        assert app.customer_access(dict(role="ro", admin_id=aid))
    for aid in (1,9,10,99):
        assert not app.customer_access(dict(role="ro", admin_id=aid))
    assert not app.customer_access(dict(role="op", admin_id=6))
    app._cfg.clear()
    assert not app.customer_access(dict(role="ro", admin_id=6))


def test_subscription_requires_current_owner(panel,monkeypatch):
    customers = panel.customers
    app = panel.app
    user = customers.users(app,panel.SELLER)[0]
    data = dict(id=user["id"],version=user["version"])
    with pytest.raises(ValueError):
        customers.subscription(app,99,data)
    with pytest.raises(ValueError):
        customers.subscription(app,panel.SELLER,dict(data,version="old"))
    monkeypatch.setattr(app.pay,"_panel_base",lambda:"http://127.0.0.1:8000")
    detail = dict(id=user["id"],username=user["username"],admin={"id":99},
                  subscription_url="https://example.test/sub/sample")
    monkeypatch.setattr(app.pay,"_panel_request",lambda *args:detail)
    with pytest.raises(ValueError):
        customers.subscription(app,panel.SELLER,data)
    detail["admin"]["id"]=panel.SELLER
    def unavailable(*args,**kwargs):
        raise OSError
    monkeypatch.setattr(customers.http.client,"HTTPConnection",unavailable)
    assert customers.subscription(app,panel.SELLER,data)==dict(url=detail["subscription_url"],links=[])


def test_delete_preserves_debt(panel):
    apply(panel, command(panel, "add", 20))
    before = panel.customers.dashboard(panel.app, panel.SELLER)
    user = before["users"][0]
    data = command(panel, "delete", 0)
    with pytest.raises(ValueError):
        apply(panel, data)
    data["confirm"] = user["username"]
    apply(panel, data)
    apply(panel, data)
    after = panel.customers.dashboard(panel.app, panel.SELLER)
    assert after["debt"] == before["debt"] == 53600
    assert user["id"] not in [u["id"] for u in after["users"]]

@pytest.mark.parametrize("paid", [0, 40, 80, 100])
def test_reduce_then_add_keeps_sales_and_debt(panel, paid):
    app, aid, gib = panel.app, panel.SELLER, panel.customers.GIB
    uid = panel.customers.users(app, aid)[0]["id"]
    with sqlite3.connect(app.PG_PATH) as pg:
        pg.execute("UPDATE users SET data_limit=?,used_traffic=? WHERE id=?", (100*gib,20*gib,uid))
    with app.db() as db:
        db.execute("UPDATE ledger SET billed_bytes=? WHERE admin_id=? AND user_id=?", (paid*gib,aid,uid))
    def total():
        return app.build_rows(aid, with_network=False)["total"]
    before = total()
    with pytest.raises(ValueError):
        apply(panel, command(panel, "reduce", 20))
    reduction = command(panel, "reduce", 50)
    apply(panel,reduction)
    apply(panel,reduction)
    assert total()==before
    after = panel.customers.users(app, aid)[0]
    assert after["quota"]==50*gib and after["used"]==20*gib
    apply(panel,command(panel,"add",10))
    assert panel.customers.users(app,aid)[0]["quota"]==60*gib
    assert total()==before+10*2680
    orphan = next((r for r in app.build_rows(aid,with_network=False)["users"] if r["id"]<0),None)
    if orphan:
        with pytest.raises(ValueError):
            app.request_waive(aid,orphan["id"],"test","seller")
