import importlib.util
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest


@pytest.fixture
def shop(tmp_path, monkeypatch):
    folder = Path(__file__).resolve().parents[1] / "deploy/panels/settle-web"
    monkeypatch.syspath_prepend(str(folder))
    spec = importlib.util.spec_from_file_location("settle_test_app", folder / "app.py")
    app = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(app)
    app.PG_PATH = tmp_path / "panel.db"
    pg = sqlite3.connect(app.PG_PATH)
    pg.executescript("""
        CREATE TABLE admins(id,username,status);
        INSERT INTO admins VALUES(1,'agent','active');
        CREATE TABLE users(id,username,status,data_limit,admin_id,expire,used_traffic,created_at);
        INSERT INTO users VALUES(1,'test','active',7516192768,1,NULL,0,NULL);
    """)
    pg.close()
    app._cfg = {"DB_PATH": str(tmp_path / "test.db")}
    db = app.db()
    db.execute("INSERT INTO seller(admin_id,price,debt_toman) VALUES(1,2500,750)")
    db.execute("INSERT INTO pay_order(admin_id,user_id,username,gib,days,price_toman,"
               "pay_amount,status,ts,expires_ts) VALUES(1,1,'test',7,30,40000,40059,'pending',?,?)",
               (time.time(),time.time()+500))
    db.close()
    return app


def test_concurrent_claim(shop):
    started = threading.Event()
    release = threading.Event()
    hits = []

    def fake(*args):
        hits.append(1)
        started.set()
        assert release.wait(5)
        return {"usage_reset": True, "new_limit": 7 * shop.GIB}

    def run():
        db = shop.db()
        try:
            return shop.pay.fulfill_order(db, 1, apply=fake)
        finally:
            db.close()

    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(run)
        assert started.wait(5)
        try:
            with pytest.raises(ValueError):
                run()
        finally:
            release.set()
        assert first.result()["status"] == "paid"
    assert run()["status"] == "paid"
    assert len(hits) == 1


def test_interrupted_order_is_held(shop):
    def fail(*args):
        raise TimeoutError
    db = shop.db()
    with pytest.raises(TimeoutError):
        shop.pay.fulfill_order(db, 1, apply=fail)
    assert shop.pay.get_order(db, 1)["status"] == "review"
    with pytest.raises(ValueError):
        shop.pay.fulfill_order(db, 1, apply=fail)
    assert shop.debt_for(1) == 750
    db.close()


def test_shadow_multiple_renewals_and_unlimited(shop):
    db = shop.db()
    db.execute("UPDATE pay_order SET status='paid',paid_ts=?", (time.time(),))
    for gib in (7, 0):
        db.execute("INSERT INTO pay_order(admin_id,user_id,username,gib,days,price_toman,pay_amount,"
                   "status,ts,expires_ts,paid_ts) VALUES(1,1,'test',?,30,40000,40005,'paid',0,1,?)",
                   (gib,time.time()))
    shop.ledger.scan_admin(db,1,[dict(id=1,username="test",data_limit=20*shop.GIB)],as_int=shop.as_int)
    before = list(db.iterdump())
    for _ in range(2):
        data = shop.shadow_sales.sync(shop._cfg["DB_PATH"],shop.PG_PATH,2500)
        assert len(data["orders"]) == 3
        assert data["monthly"][data["month"]]["sales"] == 120069
        assert any(row[-1] == 15000 for row in data["issues"])
    assert before == list(db.iterdump())
    db.close()


def test_sms_review_excludes_private_data(shop):
    db = shop.db()
    db.execute("INSERT INTO sms_inbox(ts,sender,body,fingerprint,status) "
               "VALUES(1,'bank','private message','fixture','unmatched')")
    db.close()
    data = shop.shadow_sales.sync(shop._cfg["DB_PATH"],shop.PG_PATH,2500)
    assert len(data["payments"]) == 1
    assert set(data["payments"][0]) == {"id","ts","admin_id","status","amount"}


def test_member_cannot_open_audit(shop, monkeypatch):
    from types import SimpleNamespace
    blocked = []
    handler = SimpleNamespace(
        path="/api/audit", _session=lambda: {"role":"ro","admin_id":1},
        _fail=lambda message, code: blocked.append(code),
    )
    shop.Handler.do_GET(handler)
    assert blocked == [403]
