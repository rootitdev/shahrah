"""Device changes are scoped to one reseller. No subscription links in event storage."""
import hashlib
import hmac
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import quote


def events(app):
    path = Path(app._cfg["DB_PATH"]).with_name("device-alerts.db")
    db = sqlite3.connect(path, timeout=3, isolation_level=None)
    db.execute("""CREATE TABLE IF NOT EXISTS warning(
        aid INTEGER, uid INTEGER, born TEXT, stamp INTEGER, hits INTEGER,
        PRIMARY KEY(aid,uid,born))""")
    return db


def alerts(app, aid):
    if getattr(app, "CUSTOMER_PREVIEW", False):
        return {}
    with closing(events(app)) as db:
        return {(uid, born):dict(stamp=stamp, hits=hits)
                for uid,born,stamp,hits in db.execute(
                    "SELECT uid,born,stamp,hits FROM warning WHERE aid=? AND stamp>?",
                    (aid, int(time.time()) - 86400))}


def record(app, user, now):
    key = (user["admin_id"], user["id"], user["created_at"])
    with closing(events(app)) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM warning WHERE stamp<?", (now-86400,))
        db.execute("""INSERT INTO warning VALUES(?,?,?,?,1)
            ON CONFLICT(aid,uid,born) DO UPDATE SET stamp=excluded.stamp,hits=hits+1
            WHERE warning.stamp <= excluded.stamp-300""", (*key,now))
        changed = db.execute("SELECT changes()").fetchone()[0]
        hits = db.execute("SELECT hits FROM warning WHERE aid=? AND uid=? AND born=?",key).fetchone()[0]
        db.commit()
    # Opt-in only. Three distinct windows prevent rapid retries from triggering it.
    if changed and hits == 3 and app._cfg.get("DEVICE_AUTO_SUSPEND") == "1":
        rows = app.panel_query("""SELECT id FROM users WHERE admin_id=? AND id=? AND created_at=?
            AND status='active' AND hwid_limit>0 AND hwid_limit<=
            (SELECT count(*) FROM user_hwids WHERE user_id=users.id)""", list(key))
        if rows:
            app.pay._panel_request("PUT", f"/api/user/by-id/{key[1]}", {"status":"disabled"})


def denied(app, path, hwid, lookup):
    match = re.fullmatch(r"/sub/([a-zA-Z0-9._=-]{10,1024})(?:/[a-zA-Z0-9_-]+)?/?", path)
    if not match or not hwid or len(hwid)>512:
        return
    info = lookup("/sub/" + match[1] + "/info")
    rows = app.panel_query("""SELECT u.id,u.admin_id,u.created_at FROM users u
        WHERE u.id=? AND u.username=? AND u.hwid_limit>0 AND u.status='active'
        AND (SELECT count(*) FROM user_hwids WHERE user_id=u.id)>=u.hwid_limit
        AND NOT EXISTS(SELECT 1 FROM user_hwids WHERE user_id=u.id AND hwid=?)""",
        [info.get("id"),info.get("username"),hwid])
    if rows:
        record(app, rows[0], int(time.time()))


def manage(app, aid, data):
    uid = data.get("id")
    if type(uid) is not int or data.get("action") not in ("devices","forget"):
        raise ValueError("درخواست نامعتبر است.")
    with app._finance_lock:
        rows = app.panel_query("""SELECT u.created_at AS born,h.id,h.hwid,h.device_model,
            h.device_os,h.last_used_at,h.created_at FROM users u
            LEFT JOIN user_hwids h ON h.user_id=u.id WHERE u.admin_id=? AND u.id=?
            ORDER BY h.last_used_at DESC""", [aid,uid])
        if not rows:
            raise ValueError("کاربر در دسترس نیست.")
        result = []
        for r in rows:
            if not r["hwid"]:
                continue
            key = json.dumps([aid,uid,r["born"],r["id"],r["created_at"],r["hwid"]])
            handle = hmac.new(app._cfg["SESSION_SECRET"].encode(),key.encode(),hashlib.sha256).hexdigest()
            if data["action"] == "forget" and handle == data.get("handle"):
                raw = r["hwid"]
                if "/" in raw or raw in (".",".."):
                    raise ValueError("حذف این دستگاه به بررسی مالک نیاز دارد.")
                try:
                    app.pay._panel_request("DELETE",f"/api/user/{uid}/hwids/{quote(raw,safe='')}")
                except Exception:
                    raise ValueError("حذف تأیید نشد. فهرست را تازه کنید.") from None
                if app.panel_query("SELECT id FROM user_hwids WHERE user_id=? AND id=?", [uid,r["id"]]):
                    raise ValueError("حذف تأیید نشد.")
                app.customers._activity.pop((str(app.PG_PATH),aid),None)
                return {"ok":True}
            result.append(dict(handle=handle, model=(r["device_model"] or "")[:64],
                               os=(r["device_os"] or "")[:40], last=r["last_used_at"] or r["created_at"]))
        if data["action"]=="forget":
            raise ValueError("دستگاه پیدا نشد. فهرست را تازه کنید.")
        return {"devices":result}
