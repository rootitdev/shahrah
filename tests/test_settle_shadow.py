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


def test_classification_is_parallel_and_bound_to_account_generation(shop):
    sales = shop.shadow_sales
    path = shop._cfg["DB_PATH"]
    db = shop.db()
    before = list(db.iterdump())
    assert not sales.sync(path,shop.PG_PATH,2500)["pending"]
    with sqlite3.connect(shop.PG_PATH) as panel:
        panel.execute("UPDATE users SET username='replacement',created_at='2026-12-01 10:00:00'")
    event = sales.sync(path,shop.PG_PATH,2500)["pending"][0]
    choice = dict(event=event["id"], kind="sale", note="receipt confirmed", amount=40000)
    sales.classify(path,shop.PG_PATH,2500,choice,1)
    with pytest.raises(ValueError):
        sales.classify(path,shop.PG_PATH,2500,choice,1)
    data = sales.sync(path,shop.PG_PATH,2500)
    assert not data["pending"] and data["reviewed"][0]["amount"] == 40000
    assert before == list(db.iterdump())
    db.close()


def test_adjustment_preserves_original_and_cannot_repeat(shop):
    import sale_adjustments as corrections
    db = shop.db()
    db.execute("ATTACH DATABASE ? AS pg",(str(shop.PG_PATH),))
    db.execute("UPDATE pg.users SET created_at='2020-01-01 00:00:00'")
    db.execute("UPDATE pay_order SET status='paid',paid_ts=?",(time.time()-50,))
    shop.ledger.scan_admin(db,1,[dict(id=1,username="test",data_limit=20*shop.GIB)],as_int=shop.as_int)
    db.execute("INSERT INTO ledger VALUES(1,1,?)",(20*shop.GIB,))
    db.execute("INSERT INTO settlement(admin_id,ts,kind,delta_bytes,toman,users) "
               "VALUES(1,?,'charge',?,50000,1)",(time.time(),20*shop.GIB))
    db.execute("INSERT INTO settlement_item VALUES(1,1,'test',0,?,?)",(20*shop.GIB,20*shop.GIB))
    args = dict(order_id=1,uid=1,admin=1,previous_gib=20,purchased_gib=7,rate=2500,settlement_id=1)
    db.execute("BEGIN IMMEDIATE")
    corrections.correct(db,**args)
    db.commit()
    assert shop.history_payload(1)["items"][0]["toman"] == 17500
    assert db.execute("SELECT toman FROM settlement").fetchone()[0] == 50000
    assert shop.debt_for(1) == 750
    db.execute("BEGIN IMMEDIATE")
    with pytest.raises(ValueError):
        corrections.correct(db,**args)
    db.rollback()
    db.close()
