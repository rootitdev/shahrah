"""Operator-only shadow accounting. Source databases are always opened read-only."""
import os
import sqlite3
import time
import threading
import logging
from pathlib import Path
from contextlib import closing
from collections import defaultdict
import settle_ledger as ledger

LOCK = threading.RLock()
GIB = 1024**3


def source(path):
    c = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=2)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA query_only=ON")
    return c


def sync(path, panel, default_price):
    with LOCK, closing(source(path)) as src:
        src.execute("BEGIN")
        rates = dict(src.execute("SELECT admin_id,price FROM seller"))
        orders = list(src.execute(
            "SELECT id,admin_id,user_id,username,gib,days,hours,plan_id,price_toman,pay_amount,paid_ts "
            "FROM pay_order WHERE status='paid' AND paid_ts IS NOT NULL ORDER BY id"))
        dest = Path(path).with_name("sales-shadow.sqlite3")
        os.close(os.open(dest, os.O_CREAT | os.O_WRONLY, 0o600))
        with closing(sqlite3.connect(dest)) as out, out:
            out.execute("""CREATE TABLE IF NOT EXISTS purchases(
                id INTEGER PRIMARY KEY, admin_id INTEGER, user_id INTEGER, username TEXT,
                gib REAL, days INTEGER, hours INTEGER, plan_id INTEGER, price_toman INTEGER,
                pay_amount INTEGER, paid_ts REAL, observed_rate INTEGER, observed_at REAL)""")
            now = time.time()
            out.executemany("INSERT OR IGNORE INTO purchases VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            [(*r, rates.get(r["admin_id"], default_price), now) for r in orders])
            out.row_factory = sqlite3.Row
            sales = list(out.execute("SELECT * FROM purchases ORDER BY paid_ts DESC"))
            out.execute("""CREATE TABLE IF NOT EXISTS observations(
                id INTEGER PRIMARY KEY,admin INTEGER,uid INTEGER,born TEXT,name TEXT,
                volume INTEGER,observed REAL,reason TEXT)""")
            out.execute("""CREATE TABLE IF NOT EXISTS reviews(
                event INTEGER PRIMARY KEY,kind TEXT,note TEXT,amount INTEGER,actor INTEGER,ts REAL)""")
            return report(src, panel, sales, rates, default_price, now, orders, out)


def classify(path, panel, price, data, actor):
    kind = data.get("kind")
    note = str(data.get("note") or "").strip()
    amount = int(data.get("amount") or 0)
    if kind not in ("sale", "gift", "correction") or not 1 <= len(note) <= 180:
        raise ValueError("نوع تغییر و توضیح الزامی است.")
    if not 0 <= amount <= 10**12 or (amount > 0) != (kind == "sale"):
        raise ValueError("مبلغ مثبت فقط برای فروش الزامی است.")
    with LOCK:
        event = int(data.get("event") or 0)
        if not any(r["id"] == event for r in sync(path, panel, price)["pending"]):
            raise ValueError("این تغییر دیگر در انتظار بررسی نیست.")
        with closing(sqlite3.connect(Path(path).with_name("sales-shadow.sqlite3"))) as out, out:
            out.execute("INSERT INTO reviews VALUES(?,?,?,?,?,?)",
                        (event,kind,note,amount,actor,time.time()))


def report(src, panel, sales, rates, default_price, now, orders, out):
    with closing(source(panel)) as pg:
        pg.execute("BEGIN")
        identities = {(r[0],r[1]):r for r in pg.execute(
            "SELECT admin_id,id,coalesce(data_limit,0),username,created_at,"
            "(julianday(created_at)-2440587.5)*86400 FROM users")}
        users = {k:r[2] for k,r in identities.items()}
        names = dict(pg.execute("SELECT id,username FROM admins"))
    debt = dict(src.execute("SELECT admin_id,debt_toman FROM seller"))
    cutoff = {(r[0], r[1]): r[2] for r in src.execute(
        "SELECT s.admin_id,i.user_id,max(s.ts) FROM settlement_item i JOIN settlement s "
        "ON s.id=i.settlement_id GROUP BY s.admin_id,i.user_id")}
    tracks = {(r[0],r[1]): (r[2],r[3]) for r in src.execute(
        "SELECT t.admin_id,t.user_id,t.last_limit,coalesce(l.billed_bytes,0) FROM user_track t "
        "LEFT JOIN ledger l ON l.user_id=t.user_id AND l.admin_id=t.admin_id")}
    current = ledger.ym_from_ts(now)
    monthly = defaultdict(lambda: dict(sales=0, received=0, manual=0, costs=0, count=0))
    monthly[current]
    agents = defaultdict(lambda: dict(sales=0, received=0, manual=0, count=0))
    issues, outstanding, records = [], defaultdict(int), []
    live = {r["id"]: tuple(r) for r in orders}
    waivers = defaultdict(list)
    for w in src.execute("SELECT * FROM waive_request WHERE status='approved' ORDER BY decided_ts"):
        waivers[w["admin_id"], w["user_id"]].append(w)
    first = {(a,u):t for a,u,t in src.execute("SELECT admin_id,user_id,first_seen FROM user_track")}
    paid = {}
    for r in sales:
        aid, uid = key = (r["admin_id"],r["user_id"])
        ym = ledger.ym_from_ts(r["paid_ts"])
        for group in [monthly[ym]] + ([agents[aid]] if ym == current else []):
            group["sales"] += r["pay_amount"]
            group["count"] += 1
        if tuple(r)[:11] != live.get(r["id"]):
            issues.append([aid, uid, "تغییر یا حذف سفارش ثبت‌شده", r["id"]])
        entry = dict(r)
        records.append(entry)
        birth = identities[key][5] if key in identities else None
        if birth and birth > r["paid_ts"] + 1:
            entry["state"] = "نسل قبلی حساب"
            continue
        paid[key] = max(paid.get(key,0),r["paid_ts"])
        if r["paid_ts"] <= cutoff.get(key, 0):
            entry["state"] = "قبل از آخرین تسویه"
            continue
        entry["state"] = "باز" if r["gib"] else "نامحدود"
        if r["gib"]:
            outstanding[key] += round(r["gib"]*GIB)
    # A waiver consumes its allowance once, only against earlier open purchases.
    for key, items in waivers.items():
        for w in items:
            available = w["delta_bytes"]
            for order in reversed(records):
                if (order["admin_id"],order["user_id"]) != key or order["state"] != "باز":
                    continue
                volume = round(order["gib"]*GIB)
                if (order["username"] == w["username"] and order["paid_ts"] <= w["decided_ts"]
                        and available >= volume):
                    available -= volume
                    outstanding[key] -= volume
                    order["state"] = "بخشوده در تسویه"
    previous = {(r["admin"],r["uid"]):r for r in out.execute("SELECT * FROM observations ORDER BY id")}
    for k, identity in identities.items():
        aid, uid = k
        limit, name, born, epoch = identity[2:]
        high, billed = tracks.get(k, (0,0))
        prior = previous.get(k)
        changed = prior and (prior["born"] != born or prior["name"] != name)
        reused = epoch and first.get(k,epoch) + 2 < epoch
        if not prior or changed or prior["volume"] != limit:
            reason = ""
            if changed or (not prior and reused):
                reason = "تغییر هویت یا استفاده مجدد از شناسه"
            elif prior and paid.get(k,0) <= prior["observed"]:
                reason = "تغییر حجم خارج از سفارش"
            elif not prior and high > limit:
                reason = "کاهش سقف نسبت به سابقه"
            out.execute("INSERT INTO observations(admin,uid,born,name,volume,observed,reason) "
                        "VALUES(?,?,?,?,?,?,?)", (aid,uid,born,name,limit,now,reason))
    pending, reviewed = [], []
    for row in out.execute("""SELECT o.*,r.kind,r.note,r.amount,r.ts FROM observations o
            LEFT JOIN reviews r ON r.event=o.id WHERE o.reason!='' ORDER BY o.id DESC"""):
        if row["kind"]:
            reviewed.append(dict(row))
        else:
            pending.append(dict(row))
            issues.append([row["admin"],row["uid"],row["reason"],row["name"]])
    for k, volume in outstanding.items():
        if not volume:
            continue
        aid, uid = k
        high, billed = tracks.get(k,(0,0))
        if k in identities and (identities[k][5] or 0) > first.get(k,now)+2:
            continue
        old = max(0,max(users.get(k,0),high)-billed)
        if old != volume:
            diff = round((old-volume)*rates.get(aid,default_price)/GIB)
            issues.append([aid,uid,"اختلاف دفتر فعلی منهای خریدهای حجمی /pay/ (تومان)",diff])
        if k not in users:
            issues.append([aid,uid,"حساب در این نمایندگی پیدا نشد","—"])
    corrections = []
    if src.execute("SELECT 1 FROM sqlite_master WHERE name='sale_adjustment'").fetchone():
        corrections = [dict(r) for r in src.execute("SELECT * FROM sale_adjustment")]
    for r in src.execute("SELECT admin_id,user_id,id,status FROM pay_order WHERE status IN ('review','processing')"):
        issues.append([r[0],r[1],"نیازمند بررسی شارژ" if r[3]=='review' else "در حال پردازش",r[2]])
    # Do not export message bodies, phone numbers, card details, or webhook tokens.
    payments = [dict(r) for r in src.execute(
        "SELECT id,ts,admin_id,status,amount FROM sms_inbox WHERE status IN "
        "('error','unmatched_seller','review','parse_fail','unmatched','order_manual') "
        "ORDER BY ts DESC LIMIT 300")]
    for aid, ts, amount, method in src.execute(
            "SELECT admin_id,ts,toman,method FROM settlement WHERE kind='charge'"):
        ym = ledger.ym_from_ts(ts)
        field = "manual" if method else "received"
        monthly[ym][field] += amount
        if ym == current:
            agents[aid][field] += amount
    for ym, amount in src.execute("SELECT year_month,amount_toman FROM month_cost_item"):
        monthly[ym]["costs"] += amount
    for aid in set(names) | set(debt):
        agents[aid].update(name=names.get(aid, str(aid)), debt=debt.get(aid,0))
    return dict(asof=now, month=current, monthly=monthly, agents=agents,
                issues=issues, orders=records, payments=payments, pending=pending,
                reviewed=reviewed, corrections=corrections)


def start(path, panel, price):
    def worker():
        while True:
            try:
                sync(path, panel, price)
            except Exception as exc:
                logging.error("Shadow sales unavailable (%s)", type(exc).__name__)
            time.sleep(90)
    threading.Thread(target=worker, name="shadow-sales", daemon=True).start()
