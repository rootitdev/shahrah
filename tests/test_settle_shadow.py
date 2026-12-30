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


@pytest.mark.parametrize("old,billed,new", [(10, 0, 10), (40, 10, 5), (10, 10, 30), (10, 0, 0)])
def test_web_renewal_preserves_only_outstanding_volume(shop, old, billed, new):
    db = shop.db()
    unit = shop.GIB
    db.execute("INSERT INTO user_track VALUES(1,1,'test',?,0,1,1,0)", (old * unit,))
    db.execute("INSERT INTO ledger VALUES(1,1,?)", (billed * unit,))
    db.execute("UPDATE pay_order SET gib=?", (new,))

    def apply(*args):
        # A concurrent scanner may already see the new pack.
        db.execute("UPDATE user_track SET last_limit=max(last_limit,?)", (new * unit,))
        return dict(usage_reset=True, old_limit=old * unit, new_limit=new * unit)

    for _ in range(2):
        assert shop.pay.fulfill_order(db, 1, apply=apply)["status"] == "paid"
    assert db.execute("SELECT last_limit FROM user_track WHERE user_id=1").fetchone()[0] == new * unit
    assert db.execute("SELECT coalesce(sum(last_limit),0) FROM user_track WHERE deleted=1"
                      ).fetchone()[0] == (old - billed) * unit
    assert db.execute("SELECT billed_bytes FROM ledger").fetchone()[0] == 0
    assert db.execute("SELECT debt_toman FROM seller").fetchone()[0] == 750
    db.close()


def test_renewal_rejects_reassigned_user(shop, monkeypatch):
    monkeypatch.setattr(shop.pay, "apply_topup", lambda *args: pytest.fail("unexpected charge"))
    with sqlite3.connect(shop.PG_PATH) as panel:
        panel.execute("UPDATE users SET admin_id=2,created_at='2020-01-01'")
    with pytest.raises(ValueError):
        shop.fulfill_pay_order(1)
    db = shop.db()
    assert db.execute("SELECT status FROM pay_order").fetchone()[0] == "review"
    assert not db.execute("SELECT 1 FROM user_track").fetchone()
    db.close()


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


def test_new_generation_keeps_unpaid_old_account_separate(shop):
    db = shop.db()
    user = dict(id=17,username="first",created_at="2026-01-01",data_limit=10*shop.GIB)
    shop.scan_snapshot(db,1,[user])
    db.execute("INSERT INTO ledger VALUES(1,17,?)",(6*shop.GIB,))
    shop.scan_snapshot(db,1,[])
    shop.scan_snapshot(db,1,[dict(user,username="second",created_at="2026-01-02",data_limit=3*shop.GIB)])
    tracks = shop.ledger.track_map(db,1)
    assert tracks[-1]["username"]=="first" and tracks[-1]["deleted"]
    assert tracks[17]["last_limit"]==3*shop.GIB
    assert shop.billed_map(1)=={-1:6*shop.GIB}
    assert [r[0] for r in db.execute("SELECT kind FROM account_events ORDER BY id")] == [
        "initial","removed","reused"]
    assert shop.debt_for(1)==750
    db.close()


def test_jalali_grace_credit_and_recovery(shop):
    from datetime import datetime
    def ts(month,day):
        return datetime(2026,month,day,12,tzinfo=shop.ledger.TEHRAN).timestamp()
    c=shop.controls
    db=shop.db()
    admins={6:dict(username="senior"),7:dict(username="child")}
    db.execute("INSERT INTO agency VALUES(7,6)")
    db.execute("INSERT INTO seller(admin_id,price,debt_toman) VALUES(7,4000,40000)")
    assert c.clock(ts(12,21))[1]==30 and c.clock(ts(12,22))[1]==1
    initial=c.evaluate(db,admins,2500,ts(12,21),True)
    assert initial[6]["amount"]==25000 and not initial[6]["reason"]
    db.execute("INSERT INTO sale_policy VALUES(6,1,3,0,0,0,NULL)")
    assert not c.evaluate(db,admins,2500,ts(12,24))[6]["reason"]
    locked=c.evaluate(db,admins,2500,ts(12,25))
    assert locked[6]["reason"] and locked[7]["reason"]
    db.execute("UPDATE seller SET debt_toman=0 WHERE admin_id=7")
    assert not c.evaluate(db,admins,2500,ts(12,25))[6]["reason"]
    db.execute("UPDATE sale_policy SET monthly=0,credit=1,ceiling=25000")
    db.execute("UPDATE seller SET debt_toman=40000 WHERE admin_id=7")
    assert c.evaluate(db,admins,2500,ts(12,25))[6]["reason"]
    db.close()


def test_release_preserves_external_edits(shop):
    import copy
    c = shop.controls
    db = shop.db()
    admins = {6: dict(id=6, created_at="a", role_id=10)}
    live = dict(users=dict(create=True, update=dict(scope=1), delete=True, set_owner=None),
                groups=dict(update=True))

    def request(method, path, body=None):
        assert path == "/api/admin-role/10"
        if method == "PUT":
            live.update(body["permissions"])
        return dict(permissions=copy.deepcopy(live))

    c.change_role(db, admins, 6, True, request)
    live["groups"]["update"] = False
    live["users"]["delete"] = False
    live["users"]["set_owner"] = True
    c.change_role(db, admins, 6, True, request)
    live["users"]["update"] = dict(scope=2)
    c.change_role(db, admins, 6, False, request)
    assert live == dict(users=dict(create=True, update=dict(scope=2), delete=False, set_owner=True),
                        groups=dict(update=False))
    assert not db.execute("SELECT 1 FROM sale_role_lock WHERE aid=6").fetchone()


def test_guard_changes_only_sales_permissions_and_restores(shop):
    import copy
    c=shop.controls
    db=shop.db()
    admins={6:dict(id=6,created_at='a',role_id=10)}
    original=dict(users=dict(read=True,create=True,update=True,delete=True))
    current=copy.deepcopy(original)
    writes=[]
    def request(method,path,body=None):
        nonlocal current
        assert path=="/api/admin-role/10"
        if method=="PUT":
            assert set(body)=={"permissions"}
            current=body["permissions"]
            writes.append(method)
        return dict(permissions=copy.deepcopy(current))
    c.change_role(db,admins,6,False,request)
    assert not writes
    c.change_role(db,admins,6,True,request)
    assert current["users"]["read"] and not current["users"]["create"]
    c.change_role(db,admins,6,True,request)
    c.change_role(db,admins,6,False,request)
    assert current==original and len(writes)==2
    admins[7]=dict(role_id=10)
    with pytest.raises(ValueError):
        c.change_role(db,admins,6,True,request)
    assert len(writes)==2
    db.close()


def test_credit_opt_in_reservations_and_switch_off(shop,monkeypatch):
    db=shop.db()
    c=shop.controls
    admins={6:dict(id=6,username="demo",created_at="a",role_id=10)}
    monkeypatch.setattr(c,"owners",lambda p:admins)
    monkeypatch.setattr(c.pay_orders,"_panel_request",lambda *a:pytest.fail("Unexpected role call"))
    db.execute("UPDATE pay_order SET admin_id=6")
    p=dict(aid=6,monthly=False,credit=True,ceiling=20000,grace=3,updated=0)
    c.guard(db,6,{"gib":1000},2500,shop.PG_PATH)
    row=c.refresh(db,shop.PG_PATH,2500,p)[0]
    with pytest.raises(ValueError):
        c.guard(db,6,{"gib":2},2500,shop.PG_PATH)
    c.guard(db,6,{"gib":1},2500,shop.PG_PATH)
    p.update(updated=row["updated"],credit=False)
    c.refresh(db,shop.PG_PATH,2500,p)
    c.guard(db,6,{"gib":1000},2500,shop.PG_PATH)
    db.close()

@pytest.mark.parametrize("ownership_ok", [True, False])
def test_signed_store_signup(shop, monkeypatch, ownership_ok):
    shop._cfg["SESSION_SECRET"] = "fixture"
    pg = sqlite3.connect(shop.PG_PATH)
    pg.executescript("""
        ALTER TABLE admins ADD COLUMN created_at TEXT;
        ALTER TABLE admins ADD COLUMN role_id INTEGER;
        ALTER TABLE admins ADD COLUMN permission_overrides TEXT;
        INSERT INTO admins VALUES(2,'agent2','active','2025',3,'{}');
        CREATE TABLE groups(id,name,is_disabled);
        INSERT INTO groups VALUES(7,'agent2',0);
        CREATE TABLE users_groups_association(user_id,groups_id);
        CREATE TABLE admin_roles(id,permissions,limits,access);
        INSERT INTO admin_roles VALUES(3,'{"users":{"create":true}}','{}','{"allowed_group_ids":[7]}');
    """)
    db = shop.db()
    db.execute("INSERT INTO seller(admin_id,price,debt_toman,card_number) VALUES(2,2500,870,'1234')")
    token = shop.seller_key(2)
    assert shop.resolve_shop(token) == 2
    assert shop.resolve_shop("") == 1
    with pytest.raises(ValueError):
        shop.resolve_shop("1-" + token.split("-")[1])
    plans = [shop.pay.add_plan(db, admin_id=i, title="trial", gib=5, days=30,
                              price_toman=30000, user_count=2) for i in (1, 2)]
    monkeypatch.setattr(shop.pay, "panel_username_taken", lambda u: False)
    def buy(plan):
        return shop.create_pay_signup_order(mobile="09120000000", name="example",
                                            plan_id=plan["id"], admin_id=2)["order"]
    with pytest.raises(ValueError):
        buy(plans[0])
    order = buy(plans[1])
    assert order["card_number"] == "1234" and order["receipt"]
    calls = []
    def request(method, path, body=None):
        calls.append(method)
        if method == "POST":
            assert body["group_ids"] == [7] and body["hwid_limit"] == 2
            pg.execute("INSERT INTO users(id,username,admin_id) VALUES(9,?,1)", (body["username"],))
            pg.execute("INSERT INTO users_groups_association VALUES(9,7)")
            pg.commit()
            return dict(body, id=9)
        assert path == "/api/user/by-id/9/set_owner?admin_username=agent2"
        if ownership_ok:
            pg.execute("UPDATE users SET admin_id=2 WHERE id=9")
            pg.commit()
    monkeypatch.setattr(shop.pay, "_panel_request", request)
    if ownership_ok:
        for _ in range(2):
            assert shop.fulfill_pay_order(order["id"])["status"] == "paid"
    else:
        with pytest.raises(ValueError):
            shop.fulfill_pay_order(order["id"])
        assert shop.pay.get_order(db, order["id"])["status"] == "review"
    assert calls == ["POST", "PUT"]
    assert db.execute("SELECT debt_toman FROM seller WHERE admin_id=2").fetchone()[0] == 870
    db.close()
    pg.close()


def test_shadow_matches_only_exact_additions(shop):
    def sync():
        return shop.shadow_sales.sync(shop._cfg["DB_PATH"], shop.PG_PATH, 2500)

    sync()
    with shop.db() as db:
        db.execute("CREATE TABLE IF NOT EXISTS customer_actions(aid,request,digest,username,action,amount,status,stamp)")
        db.execute("INSERT INTO customer_actions(aid,request,digest,username,action,amount,status,stamp) "
                   "VALUES(1,'req','digest','test','add',5000,'done',?)", (time.time(),))
    with sqlite3.connect(shop.PG_PATH) as panel:
        panel.execute("UPDATE users SET data_limit=9*1073741824")
    result = sync()
    assert not result["pending"] and "/settle/" in result["history"][0]["state"]
    with sqlite3.connect(shop.PG_PATH) as panel:
        panel.execute("UPDATE users SET data_limit=11*1073741824")
    assert len(sync()["pending"]) == 1
    with sqlite3.connect(shop.PG_PATH) as panel:
        panel.execute("UPDATE users SET data_limit=NULL")
    result = sync()
    assert len(result["pending"]) == 2 and result["history"][0]["after"] == 0


def test_legacy_split_preserves_balance_and_counts_next_add(shop):
    db = shop.db()
    user = dict(id=19,admin_id=1,username="new",created_at="2026-03-01",
                data_limit=20*shop.GIB,used_traffic=0)
    shop.scan_snapshot(db,1,[user])
    db.execute("UPDATE user_track SET first_seen=1,last_limit=?", (50*shop.GIB,))
    db.execute("INSERT INTO ledger VALUES(1,19,?)",(50*shop.GIB,))
    db.execute("""INSERT INTO waive_request(admin_id,user_id,username,status,limit_bytes,ts,
        decided_ts,expires_ts) VALUES(1,19,'old','approved',?,2,3,4)""",(50*shop.GIB,))
    db.execute("BEGIN IMMEDIATE")
    shop.controls.split_legacy_waiver(db,1,19,1,user)
    db.commit()
    assert shop.billed_map(1)=={-1:50*shop.GIB,19:20*shop.GIB}
    with pytest.raises(ValueError):
        shop.controls.split_legacy_waiver(db,1,19,1,user)
    shop.scan_snapshot(db,1,[dict(user,data_limit=30*shop.GIB)])
    assert shop.ledger.track_map(db,1)[19]["last_limit"]-shop.billed_map(1)[19]==10*shop.GIB
    assert shop.debt_for(1)==750
    db.close()


def test_reseller_pwa_excludes_owner_controls(shop):
    html = shop.owner_mobile.reseller_page(shop.APP_HTML)
    assert "mobile.webmanifest" in html and "apple-touch-icon" in html
    assert "ownerKey(" not in html and "shareOwner(" not in html


def test_reuse_without_removal_scan_expires_waiver(shop):
    db = shop.db()
    user = dict(id=19,username="same",created_at="2026-01-01",data_limit=10*shop.GIB)
    shop.scan_snapshot(db,1,[user])
    db.execute("""INSERT INTO waive_request(admin_id,user_id,username,status,ts,expires_ts)
                  VALUES(1,19,'same','pending',1,?)""",(time.time()+500,))
    shop.scan_snapshot(db,1,[dict(user,created_at="2026-02-01",data_limit=2*shop.GIB)])
    assert db.execute("SELECT status FROM waive_request").fetchone()[0]=="expired"
    assert shop.ledger.track_map(db,1)[19]["last_limit"]==2*shop.GIB
    with pytest.raises(ValueError):
        shop.scan_snapshot(db,1,[user])
    db.close()

def test_mobile_passkeys_bind_role_user_and_verification(shop, monkeypatch):
    from types import SimpleNamespace
    import base64

    m = shop.owner_mobile
    row = dict(id=12, username="seller", created_at="2026-01-01")
    response = []
    data = {"username":"seller","password":"fixture","admin_id":1}
    h = SimpleNamespace(headers={"Origin":m.ORIGIN,"X-Owner-Mobile":"1"},
                        _client_ip=lambda:"test", _read_json=lambda:data,
                        _send=lambda *a:response.append(a),
                        _fail=lambda msg,code:response.append((code,)),
                        _set_cookie_header=lambda token,max_age:token)
    monkeypatch.setattr(shop,"_sign",lambda text:text)
    monkeypatch.setattr(shop,"panel_admin_by_name",lambda name:row)
    monkeypatch.setattr(shop,"panel_query",lambda sql,args:[row] if args[0]==12 else [])
    monkeypatch.setattr(shop,"make_session",lambda role,aid:(role,aid))
    verified = [12]
    def panel(path,*args,**kwargs):
        if path=="/token":
            assert args[0]["username"]=="seller"
        return {"id":verified[0],"access_token":"mock"}
    monkeypatch.setattr(m,"panel",panel)
    register="/mobile/register/verify"
    login="/mobile/login/verify"
    data["credential"]={"response":{}}
    m.post(h,shop,register,None)
    assert response.pop()[0]==403
    m.post(h,shop,register,dict(role="ro",admin_id=12))
    h.headers["Cookie"]=response.pop()[3][0][1].split(";")[0]
    for flags,identity,status in [(1,12,403),(5,1,403),(5,12,200)]:
        verified[0]=identity
        raw=bytes(32)+bytes([flags])+bytes(4)
        data["credential"]["response"]["authenticatorData"]=base64.urlsafe_b64encode(raw).decode()
        m.post(h,shop,login,None)
        result=response.pop()
        assert result[0]==status
        if status==200:
            assert result[3]==[("ro",12)]
    row["created_at"]="2026-02-01"
    m.post(h,shop,login,None)
    assert response.pop()[0]==403
    assert "mobileKey(true" in m.reseller_page(shop.APP_HTML)
    assert "shareOwner(" not in m.reseller_page(shop.APP_HTML)

def test_performance_window_and_privacy(shop):
    perf = shop.sales_performance
    now = time.time()
    starts = perf.starts(now)
    prev, current = starts[-2][0], starts[-1][0]
    assert len(starts)==6 and starts==sorted(starts)
    db=shop.db()
    db.execute("CREATE TABLE IF NOT EXISTS customer_actions(aid,username,action,stamp,status)")
    db.execute("INSERT INTO customer_actions(aid,username,action,stamp,status) VALUES(1,'test','add',?,'done')",(prev-1,))
    db.execute("UPDATE pay_order SET status='paid',paid_ts=?",(prev-1,))
    for stamp,gib in [(prev+60,10),(prev+86401,99),(current+60,11)]:
        db.execute("""INSERT INTO pay_order(admin_id,user_id,username,gib,days,price_toman,
          pay_amount,status,ts,expires_ts,paid_ts) VALUES(1,1,'test',?,30,40000,40059,'paid',?,?,?)""",
          (gib,stamp,stamp+60,stamp))
    r=perf.calculate(db,{1:'test'},current+86400)['rows'][1]
    assert r['ready'] and r['old'][0]==10 and r['new'][0]==11
    assert r['bars'][-2]==109
    assert not perf.report(shop,dict(role='ro',admin_id=22))['rows']
    db.close()
