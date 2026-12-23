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

LOCK = threading.Lock()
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
        return report(src, panel, sales, rates, default_price, now, orders)


def report(src, panel, sales, rates, default_price, now, orders):
    with closing(source(panel)) as pg:
        pg.execute("BEGIN")
        users = {(r[0], r[1]): r[2] or 0 for r in pg.execute("SELECT admin_id,id,data_limit FROM users")}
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
    for r in sales:
        aid, uid = r["admin_id"], r["user_id"]
        key = (aid, uid)
        ym = ledger.ym_from_ts(r["paid_ts"])
        for group in [monthly[ym]] + ([agents[aid]] if ym == current else []):
            group["sales"] += r["pay_amount"]
            group["count"] += 1
        if tuple(r)[:11] != live.get(r["id"]):
            issues.append([aid, uid, "تغییر یا حذف سفارش ثبت‌شده", r["id"]])
        if r["paid_ts"] > cutoff.get(key, 0):
            outstanding[key] += round(r["gib"]*GIB)
        records.append(dict(r))
    for aid, uid in set(outstanding) | set(tracks):
        k = (aid,uid)
        limit = users.get(k, 0)
        high, billed = tracks.get(k, (0,0))
        old = max(0, max(limit, high)-billed)
        if k in users and high > limit:
            issues.append([aid, uid, "سقف قبلی / فعلی (گیگ)", f"{high/GIB:g} / {limit/GIB:g}"])
        if k in outstanding and outstanding[k] != old:
            diff = round((old-outstanding[k])*rates.get(aid, default_price)/GIB)
            issues.append([aid, uid, "اختلاف دفتر فعلی منهای خریدهای حجمی /pay/ (تومان)", diff])
        if k in outstanding and k not in users:
            issues.append([aid, uid, "حساب در این نمایندگی پیدا نشد", "—"])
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
                issues=issues, orders=records, payments=payments)


def start(path, panel, price):
    def worker():
        while True:
            try:
                sync(path, panel, price)
            except Exception as exc:
                logging.error("Shadow sales unavailable (%s)", type(exc).__name__)
            time.sleep(90)
    threading.Thread(target=worker, name="shadow-sales", daemon=True).start()
