"""Passive account audit, Jalali statements and explicitly opt-in sale restrictions."""
import json
import logging
import threading
import time
from contextlib import closing
from datetime import datetime

import settle_ledger as ledger
import shadow_sales
import pay_orders

GIB = 1 << 30
LOCK = threading.RLock()


def schema(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS account_state(
      aid INTEGER, uid INTEGER, born TEXT, snapshot TEXT, present INTEGER,
      PRIMARY KEY(aid,uid));
    CREATE TABLE IF NOT EXISTS account_events(
      id INTEGER PRIMARY KEY, ts REAL, aid INTEGER, uid INTEGER, kind TEXT,
      before_json TEXT, after_json TEXT);
    CREATE INDEX IF NOT EXISTS account_events_owner ON account_events(aid,uid,id);
    CREATE TABLE IF NOT EXISTS scan_origin(aid INTEGER PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS reset_cursor(id INTEGER PRIMARY KEY,last_id INTEGER);
    CREATE TABLE IF NOT EXISTS sale_policy(
      aid INTEGER PRIMARY KEY, monthly INTEGER, grace INTEGER, credit INTEGER,
      ceiling INTEGER, updated REAL, identity TEXT);
    CREATE TABLE IF NOT EXISTS statements(
      aid INTEGER, month TEXT, balance INTEGER, seen REAL, PRIMARY KEY(aid,month));
    CREATE TABLE IF NOT EXISTS sale_role_lock(
      aid INTEGER PRIMARY KEY, role INTEGER, saved TEXT, applied TEXT, identity TEXT);
    CREATE TABLE IF NOT EXISTS sale_notice(
      aid INTEGER PRIMARY KEY, reason TEXT, warning TEXT, checked REAL);
    """)


def event(db, aid, uid, kind, before, after):
    db.execute("INSERT INTO account_events(ts,aid,uid,kind,before_json,after_json) VALUES(?,?,?,?,?,?)",
               (time.time(),aid,uid,kind,before,after))


def archive_generation(db, aid, uid):
    if not db.in_transaction:
        raise RuntimeError("Account rotation requires a transaction")
    archived = db.execute("""SELECT min(0,coalesce(min(user_id),0))-1 FROM
        (SELECT user_id FROM user_track UNION ALL SELECT user_id FROM ledger)""").fetchone()[0]
    db.execute("UPDATE user_track SET user_id=?,deleted=1 WHERE admin_id=? AND user_id=?",
               (archived,aid,uid))
    db.execute("UPDATE ledger SET user_id=? WHERE admin_id=? AND user_id=?", (archived,aid,uid))
    db.execute("UPDATE waive_request SET status='expired',decided_ts=? WHERE admin_id=? "
               "AND user_id=? AND status='pending'",(time.time(),aid,uid))
    return archived


def split_legacy_waiver(db, aid, uid, waiver_id, user):
    """Explicit one-time opening balance. Never infer a payment for the new user."""
    row = db.execute("""SELECT a.born,t.username,t.last_limit,l.billed_bytes,
        w.username AS previous,w.limit_bytes,w.decided_ts
        FROM account_state a JOIN user_track t ON a.aid=t.admin_id AND a.uid=t.user_id
        JOIN ledger l USING(admin_id,user_id) JOIN waive_request w USING(admin_id,user_id)
        WHERE a.aid=? AND a.uid=? AND a.present=1 AND t.deleted=0 AND w.id=?
        AND w.status='approved' AND w.decided_ts<unixepoch(a.born)
        AND w.username<>t.username AND t.first_seen<w.decided_ts
        AND NOT EXISTS(SELECT 1 FROM waive_request WHERE admin_id=a.aid AND user_id=a.uid
                       AND (status='pending' OR decided_ts>=unixepoch(a.born)))
        AND NOT EXISTS(SELECT 1 FROM settlement_item i JOIN settlement s ON s.id=i.settlement_id
                       WHERE i.user_id=a.uid AND s.admin_id=a.aid AND s.ts>=unixepoch(a.born))
        AND NOT EXISTS(SELECT 1 FROM pay_order WHERE admin_id=a.aid AND user_id=a.uid
                       AND status IN ('paid','review','processing','pending'))""",(aid,uid,waiver_id)).fetchone()
    cap = user["data_limit"]
    if not (row and (aid,uid,row["username"],row["born"]) ==
            (user["admin_id"],user["id"],user["username"],user["created_at"])
            and cap and 0 < cap < row["last_limit"] == row["billed_bytes"] == row["limit_bytes"]):
        raise ValueError("Legacy account requires manual reconciliation")
    archived = archive_generation(db,aid,uid)
    db.execute("UPDATE user_track SET username=?,last_used=(SELECT used_bytes FROM waive_request WHERE id=?),"
               "last_seen=? WHERE admin_id=? AND user_id=?",
               (row["previous"],waiver_id,row["decided_ts"],aid,archived))
    db.execute("""INSERT INTO user_track(admin_id,user_id,username,last_limit,last_used,first_seen,last_seen,deleted)
        VALUES(?,?,?,?,?,unixepoch(?),?,0)""",
        (aid,uid,row["username"],cap,user["used_traffic"] or 0,row["born"],time.time()))
    db.execute("INSERT INTO ledger(admin_id,user_id,billed_bytes) VALUES(?,?,?)",(aid,uid,cap))
    event(db,aid,uid,"opening_balance",json.dumps(dict(row)),
          json.dumps(dict(archive=archived,waiver=waiver_id,opening_bytes=cap,born=row["born"])))


def observe(db, aid, users):
    # Called inside the same transaction as scan_admin. Initial binding never rebills.
    states = {r["uid"]: r for r in db.execute("SELECT * FROM account_state WHERE aid=?", (aid,))}
    initial = db.execute("INSERT OR IGNORE INTO scan_origin VALUES(?)",(aid,)).rowcount == 1
    seen = set()
    for u in users:
        uid = int(u["id"])
        seen.add(uid)
        born = str(u.get("created_at") or "")
        if not born:
            continue
        data = {k:u.get(k) for k in ("username","created_at","status","expire","data_limit","edit_at")}
        snapshot = json.dumps(data, ensure_ascii=False, sort_keys=True)
        prev = states.get(uid)
        if prev and prev["snapshot"] == snapshot and prev["present"]:
            continue
        kind = "initial" if initial else "created"
        if not prev:
            old = db.execute("""
                SELECT 1 FROM user_track t WHERE admin_id=? AND user_id=?
                AND unixepoch(?)>first_seen AND (deleted=1 OR
                    (username<>? AND last_seen<unixepoch(?)) OR EXISTS(
                        SELECT 1 FROM waive_request w WHERE w.admin_id=t.admin_id
                        AND w.user_id=t.user_id AND w.status='approved'
                        AND w.decided_ts<unixepoch(?) AND w.username<>?))
                """, (aid,uid,born,u.get("username"),born,born,u.get("username"))).fetchone()
            if old:
                prev = {"born":"", "snapshot":None, "present":0}
        if prev:
            kind = "modified" if prev["present"] else "returned"
            if prev["born"] != born and (not prev["born"] or
                    datetime.fromisoformat(prev["born"]) != datetime.fromisoformat(born)):
                if prev["born"] and datetime.fromisoformat(born) < datetime.fromisoformat(prev["born"]):
                    raise ValueError("Stale account snapshot")
                kind = "reused"
                # Preserve the old account and any outstanding volume as a separate tombstone.
                archive_generation(db,aid,uid)
        event(db,aid,uid,kind,prev["snapshot"] if prev else None,snapshot)
        db.execute("INSERT OR REPLACE INTO account_state VALUES(?,?,?,?,1)",(aid,uid,born,snapshot))
    for uid, prev in states.items():
        if prev["present"] and uid not in seen:
            event(db,aid,uid,"removed",prev["snapshot"],None)
            db.execute("UPDATE account_state SET present=0 WHERE aid=? AND uid=?",(aid,uid))


def clock(ts):
    dt = datetime.fromtimestamp(ts,ledger.TEHRAN)
    y,m,day = ledger.gregorian_to_jalali(dt.year,dt.month,dt.day)
    return f"{y}-{m:02d}",day


def owners(panel):
    with closing(shadow_sales.source(panel)) as pg:
        return {r["id"]:dict(r) for r in pg.execute(
            "SELECT id,username,created_at,role_id FROM admins ORDER BY id")}


def identity(row):
    return json.dumps([row["id"],row["created_at"]])


def balances(db, admins, default_price):
    sellers = {a:(p,d) for a,p,d in db.execute("SELECT admin_id,price,debt_toman FROM seller")}
    volume = dict(db.execute("""SELECT t.admin_id,sum(max(0,t.last_limit-coalesce(l.billed_bytes,0)))
        FROM user_track t LEFT JOIN ledger l USING(admin_id,user_id) GROUP BY t.admin_id"""))
    parents = dict(db.execute("SELECT admin_id,parent_id FROM agency"))
    result = {}
    for aid in admins:
        rate = sellers.get(aid,(default_price,0))[0]
        total = 0
        for mid in [aid]+[k for k,v in parents.items() if v==aid]:
            price, debt = sellers.get(mid,(default_price,0))
            total += round(volume.get(mid,0)*rate/GIB)
            total += round(debt*rate/price) if mid!=aid and price else debt
        result[aid] = total
    return result, parents


def evaluate(db, admins, default_price, now, record=False):
    month, day = clock(now)
    totals, parents = balances(db, admins, default_price)
    policies = {r["aid"]:dict(r) for r in db.execute("SELECT * FROM sale_policy")}
    result = {}
    for aid, admin in admins.items():
        p = policies.get(aid, dict(monthly=0,credit=0,grace=3,ceiling=0,updated=0))
        mismatch = bool(p.get("identity") and p["identity"] != identity(admin))
        if mismatch:
            p.update(monthly=0,credit=0)
        amount = totals[aid]
        if record:
            db.execute("INSERT OR REPLACE INTO statements VALUES(?,?,?,?)",(aid,month,amount,now))
        snapshots = list(db.execute("SELECT month,balance,seen FROM statements WHERE aid=? "
                                    "AND month<? ORDER BY month DESC LIMIT 12",(aid,month)))
        due = 0
        overdue = False
        for index, (period, closing_balance, seen) in enumerate(snapshots):
            received = db.execute("SELECT coalesce(sum(toman),0) FROM settlement WHERE admin_id=? "
                                  "AND kind='charge' AND coalesce(method,'')='' AND ts>?",(aid,seen)).fetchone()[0]
            unpaid = min(amount,max(0,closing_balance-received))
            due = max(due, unpaid)
            if unpaid and (index or day > p["grace"]):
                overdue = True
        reasons = []
        if p["monthly"] and overdue:
            reasons.append("تسویه معوق")
        if p["credit"] and amount >= p["ceiling"]:
            reasons.append("سقف اعتبار")
        result[aid] = dict(p,aid=aid,name=admin["username"],amount=amount,due=due,
                           month=month,day=day,overdue=overdue,previous=[list(r)[:2] for r in snapshots],
                           reason=" · ".join(reasons), parent=parents.get(aid), mismatch=mismatch)
    for item in result.values():
        parent = result.get(item["parent"])
        if parent and parent["reason"] and not item["reason"]:
            item["reason"] = "محدودیت شبکه مدیر ارشد"
    return result


def guard(db, aid, plan, default_price, panel):
    if not db.execute("SELECT 1 FROM sale_policy WHERE monthly=1 OR credit=1").fetchone():
        return
    admins = owners(panel)
    rows = evaluate(db,admins,default_price,time.time())
    for target in (aid,rows[aid]["parent"]):
        if not target:
            continue
        policy = rows[target]
        if policy["reason"]:
            raise ValueError("فروش جدید موقتاً بسته است. با مدیر فروش تماس بگیرید.")
        if policy["credit"]:
            rate = db.execute("SELECT price FROM seller WHERE admin_id=?",(target,)).fetchone()
            rate = rate[0] if rate else default_price
            held = db.execute("""SELECT coalesce(sum(gib),0) FROM pay_order WHERE
                (admin_id=? OR admin_id IN (SELECT admin_id FROM agency WHERE parent_id=?))
                AND ((status='pending' AND expires_ts>?) OR status IN ('processing','review'))""",
                (target,target,time.time())).fetchone()[0]
            if policy["amount"] + round((held + float(plan["gib"]))*rate) > policy["ceiling"]:
                raise ValueError("اعتبار فروشنده برای این سفارش کافی نیست.")


SALE_ACTIONS = ("create", "update", "reset_usage", "activate_next_plan", "set_owner")


def merge_lock(current, original, restricted, block):
    # Only own the entries that actually changed at lock time.
    desired = json.loads(json.dumps(current))
    for action in SALE_ACTIONS:
        before = original["users"].get(action)
        after = restricted["users"].get(action)
        if not before or after is not None or action not in restricted["users"]:
            continue
        users = desired.get("users") or {}
        if action not in users or users[action] not in (before, after):
            if block:
                raise ValueError("مجوز فروش تغییر کرده است")
            continue  # Preserve an explicit override, including a narrower scope.
        users[action] = after if block else before
    return desired


def change_role(db, admins, aid, block, request):
    saved = db.execute("SELECT * FROM sale_role_lock WHERE aid=?",(aid,)).fetchone()
    if not block and not saved:
        return
    admin = admins[aid]
    role = admin["role_id"]
    if aid == 1 or role <= 3 or sum(a["role_id"]==role for a in admins.values()) != 1:
        raise ValueError("نقش مشترک یا سیستمی است")
    if saved and (saved["role"] != role or saved["identity"] != identity(admin)):
        raise ValueError("هویت یا نقش تغییر کرده")
    endpoint = "/api/admin-role/" + str(role)
    current = request("GET",endpoint)["permissions"]
    if not saved:
        original = json.dumps(current)
        desired = json.loads(original)
        if not desired.get("users"):
            return
        for action in SALE_ACTIONS:
            if desired["users"].get(action):
                desired["users"][action] = None
        if desired == current:
            return
        db.execute("INSERT INTO sale_role_lock VALUES(?,?,?,?,?)",
                   (aid,role,original,json.dumps(desired),identity(admin)))
    else:
        original = saved["saved"]
        restricted = json.loads(saved["applied"])
        desired = merge_lock(current, json.loads(original), restricted, block)
    if current != desired:
        if request("GET", endpoint)["permissions"] != current:
            raise ValueError("مجوزها هم‌زمان تغییر کردند")
        confirmed = request("PUT",endpoint,{"permissions":desired})
        if confirmed.get("permissions") != desired:
            raise ValueError("پاسارگارد تغییر مجوزها را تأیید نکرد")
    if not block:
        db.execute("DELETE FROM sale_role_lock WHERE aid=?",(aid,))


def refresh(db, panel, price, update=None):
    with LOCK:
        admins = owners(panel)
        if update is not None:
            aid = int(update["aid"])
            grace, ceiling = int(update["grace"]), int(update["ceiling"])
            if aid not in admins or aid==1 or not 0 <= grace <= 28 or not 0 <= ceiling <= 10**12:
                raise ValueError("مدیر، اعتبار یا مهلت نامعتبر است.")
            if any(type(update[k]) is not bool for k in ("monthly","credit")) or (update["credit"] and not ceiling):
                raise ValueError("برای فعال‌سازی، سقف مثبت وارد کنید.")
            old = db.execute("SELECT * FROM sale_policy WHERE aid=?",(aid,)).fetchone()
            if (old["updated"] if old else 0) != update.get("updated"):
                raise ValueError("تنظیمات تغییر کرده است. صفحه را تازه کنید.")
            db.execute("INSERT OR REPLACE INTO sale_policy VALUES(?,?,?,?,?,?,?)",
                       (aid,update["monthly"],grace,update["credit"],ceiling,time.time(),identity(admins[aid])))
        rows = evaluate(db,admins,price,time.time(),True)
        for aid, row in rows.items():
            error = ""
            try:
                if row["mismatch"]:
                    raise ValueError("Account changed")
                change_role(db,admins,aid,bool(row["reason"]),pay_orders._panel_request)
            except Exception:
                logging.error("Role sync failed for admin %s",aid)
                error = "تغییر مجوز پاسارگارد تأیید نشد. نقش و دسترسی را بررسی کنید."
            row["warning"] = error
            db.execute("INSERT OR REPLACE INTO sale_notice VALUES(?,?,?,?)",
                       (aid,row["reason"],error,time.time()))
        return list(rows.values())


def resets(db,panel):
    with closing(shadow_sales.source(panel)) as pg:
        last = db.execute("SELECT last_id FROM reset_cursor WHERE id=1").fetchone()
        if not last:
            high = pg.execute("SELECT coalesce(max(id),0) FROM user_usage_logs").fetchone()[0]
            db.execute("INSERT OR IGNORE INTO reset_cursor VALUES(1,?)",(high,))
            return
        rows = list(pg.execute("""SELECT l.id,l.user_id,l.used_traffic_at_reset,l.reset_at,
            u.admin_id,u.username FROM user_usage_logs l JOIN users u ON u.id=l.user_id
            WHERE l.id>? AND l.reset_at>=u.created_at ORDER BY l.id LIMIT 500""",(last[0],)))
    if rows:
        db.execute("BEGIN IMMEDIATE")
        try:
            for index,uid,used,stamp,aid,name in rows:
                event(db,aid,uid,"reset",json.dumps(dict(username=name,usage=used)),json.dumps(dict(username=name,usage=0,stamp=stamp)))
            db.execute("UPDATE reset_cursor SET last_id=? WHERE id=1",(rows[-1][0],))
            db.commit()
        except Exception:
            db.rollback()
            raise


def start(factory,panel,price):
    def worker():
        while True:
            try:
                with closing(factory()) as db:
                    refresh(db,panel,price)
                    resets(db,panel)
            except Exception as exc:
                logging.error("Sales policy check failed: %s",type(exc).__name__)
            time.sleep(60)
    threading.Thread(target=worker,daemon=True,name="sale-limits").start()


def dashboard(db, panel, price, query):
    admins = owners(panel)
    rows = evaluate(db, admins, price, time.time())
    for aid, reason, warning, checked in db.execute("SELECT * FROM sale_notice"):
        if aid in rows:
            rows[aid].update(warning=warning, checked=checked)
    aid = int(query.get("aid",[0])[0] or 0)
    uid = int(query.get("uid",[0])[0] or 0)
    page = max(1,int(query.get("page",[1])[0]))
    params = [aid,aid,uid,uid]
    where = "WHERE (?=0 OR aid=?) AND (?=0 OR uid=?)"
    if query.get("initial",["0"])[0] != "1":
        where += " AND kind!='initial'"
    events = [dict(r) for r in db.execute(
        "SELECT * FROM account_events "+where+" ORDER BY id DESC LIMIT 26 OFFSET ?",
        params+[(page-1)*25])]
    return {"admins":list(rows.values()), "events":events[:25],"more":len(events)>25,"page":page}
