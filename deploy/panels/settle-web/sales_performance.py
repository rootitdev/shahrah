"""Gross channel activity. No settlement dates, write access or client-selected identities."""
from collections import defaultdict, deque
from contextlib import closing
from datetime import datetime, timedelta
from threading import Lock
import json
import time

import settle_ledger as ledger
from shadow_sales import source

_lock = Lock()
_cached = None
MONTHS = 'فروردین اردیبهشت خرداد تیر مرداد شهریور مهر آبان آذر دی بهمن اسفند'.split()


def starts(now):
    cursor = datetime.fromtimestamp(now, ledger.TEHRAN).replace(hour=0,minute=0,second=0,microsecond=0)
    result = []
    for _ in range(6):
        _, month, day = ledger.gregorian_to_jalali(cursor.year,cursor.month,cursor.day)
        cursor -= timedelta(days=day-1)
        result.append((cursor.timestamp(), MONTHS[month-1]))
        cursor -= timedelta(days=1)
    return result[::-1]


def calculate(db, names, now):
    months = starts(now)
    floor = months[0][0]
    prev, current = months[-2][0], months[-1][0]
    length = min(now-current, current-prev)
    def first(sql):
        return db.execute(sql).fetchone()[0] or now
    online = first("SELECT min(paid_ts) FROM pay_order WHERE status='paid'")
    has_actions = db.execute("SELECT 1 FROM sqlite_master WHERE name='customer_actions'").fetchone()
    panel = first("SELECT min(stamp) FROM customer_actions WHERE status='done'") if has_actions else now
    covered = max(online,panel)
    rows = {aid:dict(name=name, bars=[0]*6, old=[0]*4, new=[0]*4, gaps=[0]*6, last_settlement_gib=None)
            for aid,name in names.items()}

    adjustments = ledger.adjustments(db)
    for settlement in db.execute("""
        SELECT s.id,s.admin_id,s.delta_bytes FROM settlement s
        JOIN (
            SELECT admin_id,MAX(id) AS id FROM settlement
            WHERE kind='charge' AND COALESCE(method,'')='' GROUP BY admin_id
        ) latest ON latest.id=s.id
    """):
        sid, aid, volume = settlement
        if aid in rows:
            rows[aid]["last_settlement_gib"] = (volume + adjustments.get(sid, (0, 0))[0]) / 2**30

    def record(aid, ts, volume, signup):
        if aid not in rows or not floor <= ts <= now:
            return
        r = rows[aid]
        idx = max(i for i,(start,_) in enumerate(months) if ts >= start)
        if volume is None:
            r["gaps"][idx] += 1
            return
        r["bars"][idx] += volume
        for start,key in ((prev,"old"),(current,"new")):
            if start <= ts < start+length:
                values = r[key]
                values[0] += volume
                values[1] += 1
                values[2 if signup else 3] += 1

    for aid,ts,gib,new in db.execute("""SELECT admin_id,paid_ts,gib,is_signup FROM pay_order
            WHERE status='paid' AND paid_ts>=?""",(floor,)):
        record(aid,ts,gib or 0,new)
    # A successful panel action and its quota snapshot share the same operation.
    # Consume each observed change at most once. Never infer GB from current prices.
    events = defaultdict(deque)
    for aid,ts,kind,before,after in db.execute("""SELECT aid,ts,kind,before_json,after_json
            FROM account_events WHERE kind IN ('created','modified','reused')
            AND ts>=? AND after_json IS NOT NULL ORDER BY ts,id""",(floor,)):
        data = json.loads(after)
        events[aid,data.get("username")].append((ts,kind,json.loads(before or '{}') or {},data))
    for aid,ts,user,op in db.execute("""SELECT aid,stamp,username,action FROM customer_actions
            WHERE status='done' AND action IN ('create','renew','add') AND stamp>=?
            ORDER BY stamp,rowid""",(floor,)) if has_actions else ():
        q = events[aid,user]
        while q and q[0][0] < ts:
            q.popleft()
        volume = None
        if q and q[0][0] < ts+120:
            _,kind,old,new = q.popleft()
            cap = new.get("data_limit") or 0
            if op=="create" and kind in ("created","reused"):
                volume = cap
            elif op=="renew" and kind=="modified":
                volume = cap
            elif op=="add" and kind=="modified" and cap > (old.get("data_limit") or 0):
                volume = cap - (old.get("data_limit") or 0)
        record(aid,ts,None if volume is None else volume/2**30,op=="create")
    for r in rows.values():
        r["month_sales_gib"] = r["bars"][-1]
        r["ready"] = length > 0 and covered <= prev and not any(r["gaps"][-2:])
    return dict(labels=[name for _,name in months], partial=[ts<covered for ts,_ in months],
                days=int((length-1e-6)//86400)+1, rows=rows)


def report(app, session):
    global _cached
    key = (str(app._cfg["DB_PATH"]),str(app.PG_PATH))
    with _lock:
        now = time.time()
        if not _cached or _cached[0]!=key or not 0 <= now-_cached[1]<180 or ledger.ym_from_ts(now)!=ledger.ym_from_ts(_cached[1]):
            names = {r["id"]:r["username"] for r in app.panel_query(
                "SELECT id,username FROM admins WHERE status='active'")}
            with closing(source(key[0])) as db:
                db.execute("BEGIN")
                data = calculate(db,names,now)
            _cached = key,now,data
        data = _cached[2]
    aid = session["admin_id"]
    rows = data["rows"]
    if session["role"]=="op":
        visible = [r for k,r in rows.items() if k!=1]
    else:
        visible = [rows[aid]] if aid in rows else []
    return {**data,"rows":visible}
