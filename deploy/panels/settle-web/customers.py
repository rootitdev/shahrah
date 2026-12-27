"""Reseller account operations. The caller supplies the authenticated seller."""
import hashlib
import http.client
import json
import re
import time
import urllib.parse
from contextlib import closing

import device_access
import pay_orders as pay
import settle_controls as controls
import settle_ledger as ledger

GIB = pay.GIB


def require(condition, message):
    if not condition:
        raise ValueError(message)


def number(value, low, high):
    require(type(value) is int and low <= value <= high, f"عدد باید بین {low} و {high} باشد.")
    return value


def permission(row, action):
    role = (json.loads(row["permissions"] or "{}") or {}).get("users") or {}
    overrides = (json.loads(row["permission_overrides"] or "{}") or {}).get("users") or {}
    value = overrides.get(action, role.get(action))
    if isinstance(value, dict):
        value = value.get("scope")
    return value is True or (type(value) is int and value > 0)


def policy(app, aid):
    rows = app.panel_query("""SELECT a.username,a.permission_overrides,r.permissions,
        r.limits,r.access FROM admins a JOIN admin_roles r ON a.role_id=r.id
        WHERE a.id=? AND a.status='active'""", [aid])
    require(rows, "فروشنده فعال نیست.")
    row = rows[0]
    access = json.loads(row["access"]) or {}
    allowed = access.get("allowed_group_ids")
    groups = app.panel_query("SELECT id,name FROM groups WHERE is_disabled=0 ORDER BY name")
    return dict(name=row["username"], limits=json.loads(row["limits"]) or {},
                groups=[g for g in groups if allowed is None or g["id"] in allowed],
                create=permission(row, "create") and not access.get("require_template"),
                edit=permission(row, "update"), delete=permission(row, "delete"))


def users(app, aid):
    rows = app.panel_query("""SELECT u.id,u.username,u.status,u.used_traffic AS used,
        u.data_limit AS quota,u.expire,u.hwid_limit AS devices,u.created_at,
        group_concat(g.groups_id) AS memberships FROM users u
        LEFT JOIN users_groups_association g ON g.user_id=u.id
        WHERE u.admin_id=? GROUP BY u.id ORDER BY u.id DESC""", [aid])
    for row in rows:
        row["groups"] = sorted(int(x) for x in (row.pop("memberships") or "").split(",") if x)
        row["version"] = hashlib.sha256(json.dumps(
            {k:v for k,v in row.items() if k != "used"}, sort_keys=True).encode()).hexdigest()
    return rows


_activity = {}


def activity(app, aid):
    # Caller holds the finance lock. Cache only counts, never ownership or permissions.
    if getattr(app, "CUSTOMER_PREVIEW", False):
        return {}
    now = time.monotonic()
    key = (str(app.PG_PATH), aid)
    cached = _activity.get(key)
    if cached and now < cached[0]:
        return cached[1]
    rows = app.panel_query("""SELECT u.id, count(h.id) AS registered,
        CASE WHEN julianday(u.online_at) BETWEEN julianday('now','-2 minutes')
             AND julianday('now') THEN 1 ELSE 0 END AS recent
        FROM users u LEFT JOIN user_hwids h ON h.user_id=u.id
        WHERE u.admin_id=? GROUP BY u.id""", [aid])
    values = {r["id"]: (r["registered"], bool(r["recent"])) for r in rows}
    _activity[key] = (now + 30, values)
    return values


def dashboard(app, aid):
    with app._finance_lock:
        result = policy(app, aid)
        summary = app.build_rows(aid, with_network=False)
        result.update(users=users(app, aid), rate=summary["price"], debt=summary["total"],
                      preview=getattr(app, "CUSTOMER_PREVIEW", False))
        counts = activity(app, aid)
        warnings = device_access.alerts(app, aid)
        for u in result["users"]:
            u["alert"] = warnings.get((u["id"], u["created_at"]))
            u["registered"], u["recent"] = counts.get(u["id"], (0, False))
        result["online"] = sum(u["recent"] for u in result["users"])
    return result


def validate(app, aid, data, profile):
    action = data.get("action")
    require(action in ("create", "edit", "add", "renew", "delete", "reduce"), "عملیات نامعتبر است.")
    create = action == "create"
    require(profile[action if action in ("create", "delete") else "edit"], "مجوز این عملیات را ندارید.")
    limits = profile["limits"]
    current = None
    if create:
        username = str(data.get("username", "")).strip()
        require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{2,31}", username),
                "نام کاربری باید ۳ تا ۳۲ حرف انگلیسی، عدد، خط تیره یا زیرخط باشد.")
        require(not app.panel_query("SELECT id FROM users WHERE lower(username)=lower(?)", [username]),
                "این نام کاربری قبلاً ثبت شده است.")
        if limits.get("max_users") is not None:
            require(len(users(app, aid)) < limits["max_users"], "ظرفیت حساب تکمیل است.")
    else:
        current = next((u for u in users(app, aid) if u["id"] == data.get("id")), None)
        require(current and current["version"] == data.get("version"), "اطلاعات تغییر کرده است. فهرست را تازه کنید.")
        username = current["username"]
        if action == "delete":
            require(data.get("confirm") == username, "نام کاربری را برای حذف تأیید کنید.")
            return current, username, {}, 0
    if action == "reduce":
        limit = number(data.get("volume"), 1, 100000) * GIB
        require(current["quota"] and current["used"] < limit < current["quota"],
                "سقف جدید باید از مصرف فعلی بیشتر و از سقف فعلی کمتر باشد.")
        return current, username, {"data_limit":limit}, 0
    fields = {}
    if action in ("create", "edit"):
        status = data.get("status")
        if create or status != current["status"]:
            require(status in (("active", "on_hold") if create else ("active", "disabled")), "وضعیت نامعتبر است.")
            fields["status"] = status
        allowed = {g["id"] for g in profile["groups"]}
        groups = data.get("groups")
        require(isinstance(groups, list) and groups and all(type(g) is int and g in allowed for g in groups),
                "حداقل یک گروه مجاز را انتخاب کنید.")
        fields["group_ids"] = sorted(set(groups))
        devices = data.get("devices")
        if devices is not None:
            devices = number(devices, limits.get("min_hwid_per_user") or 0,
                             limits.get("max_hwid_per_user") or 100)
        if create or devices != current["devices"]:
            fields["hwid_limit"] = devices
    if action != "add":
        expiry = data.get("expire")
        if create or action == "renew" or expiry != current["expire"]:
            expiry = number(expiry, 1, 4102444800)
            seconds = expiry - int(time.time())
            minimum = limits.get("expire_min") or 1
            maximum = limits.get("expire_max") or 315360000
            require(minimum <= seconds <= maximum, "تاریخ انقضا خارج از بازه مجاز فروشنده است.")
            fields["expire"] = expiry
    volume = 0 if action == "edit" else number(data.get("volume"), 1, 100000)
    if volume:
        quota = volume * GIB
        if action == "add":
            require(current["quota"] and current["quota"] > 0, "افزایش حجم حساب نامحدود ممکن نیست.")
            quota += current["quota"]
        require((limits.get("data_limit_min") or 1) <= quota <= (limits.get("data_limit_max") or quota),
                "حجم نهایی از محدودهٔ مجاز حساب خارج است.")
        fields["data_limit"] = quota
    if action == "renew":
        fields["status"] = "active"
    if create:
        fields.update(username=username, data_limit_reset_strategy="no_reset")
    return current, username, fields, volume


def write_panel(app, profile, current, action, fields):
    if action == "create":
        created = pay._panel_request("POST", "/api/user", fields)
        require(created.get("username") == fields["username"], "ساخت حساب تأیید نشد.")
        uid = int(created["id"])
        query = urllib.parse.urlencode({"admin_username":profile["name"]})
        pay._panel_request("PUT", f"/api/user/by-id/{uid}/set_owner?{query}")
    else:
        uid = current["id"]
        if action == "delete":
            pay._panel_request("DELETE", f"/api/user/by-id/{uid}")
            return uid
        if action == "renew":
            pay._panel_request("POST", f"/api/user/by-id/{uid}/reset")
        pay._panel_request("PUT", f"/api/user/by-id/{uid}", fields)
    return uid


def change(app, aid, data, writer=write_panel):
    request = str(data.get("request", ""))
    require(re.fullmatch("[a-f0-9]{32}", request), "شناسه درخواست نامعتبر است.")
    digest = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    with app._finance_lock, closing(app.db()) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS customer_actions(
            aid INTEGER, request TEXT, digest TEXT, username TEXT, action TEXT, amount INTEGER,
            status TEXT, stamp INTEGER, PRIMARY KEY(aid, request))""")
        previous = db.execute("SELECT digest,status FROM customer_actions WHERE aid=? AND request=?",
                              (aid, request)).fetchone()
        if previous:
            require(previous[0] == digest and previous[1] == "done", "این درخواست نیاز به بررسی دارد.")
            return {"ok":True}
        profile = policy(app, aid)
        current, name, fields, volume = validate(app, aid, data, profile)
        action = data["action"]
        summary = app.build_rows(aid, with_network=False)
        require(data.get("rate") == summary["price"], "تعرفه تغییر کرده است. صفحه را تازه کنید.")
        if volume or fields.get("status") == "active" or "expire" in fields:
            controls.guard(db, aid, {"gib":volume}, app.DEFAULT_PRICE, app.PG_PATH)
        require(not db.execute("""SELECT 1 FROM customer_actions WHERE username=? COLLATE NOCASE
            AND status!='done'""", (name,)).fetchone(), "درخواست قبلی در حال بررسی است.")
        require(not db.execute("""SELECT 1 FROM pay_order WHERE username=? COLLATE NOCASE
            AND (status IN ('processing','review') OR (status='pending' AND expires_ts>?))""",
            (name,time.time())).fetchone(), "ابتدا سفارش باز کاربر را تعیین تکلیف کنید.")
        if current:
            old = next(r for r in summary["users"] if r["id"] == current["id"])
            require(not old["waive_pending"], "درخواست حذف این حساب در حال بررسی است.")
            if volume or action == "reduce":
                require(old["limit"] == current["quota"], "سقف ثبت‌شده نیاز به بررسی دارد.")
        db.execute("INSERT INTO customer_actions VALUES(?,?,?,?,?,?,?,?)",
                   (aid,request,digest,name,action,volume*summary["price"],"pending",int(time.time())))
        try:
            if action == "delete":
                db.execute("BEGIN IMMEDIATE")
                snapshot = app.panel_query("""SELECT id,username,status,data_limit,used_traffic,
                    created_at,edit_at,expire FROM users WHERE admin_id=?""", [aid])
                controls.observe(db,aid,snapshot)
                ledger.scan_admin(db,aid,snapshot,as_int=app.as_int)
                db.commit()
                validate(app,aid,data,policy(app,aid))
            if action == "reduce":
                current, _, _, _ = validate(app, aid, data, policy(app, aid))
            uid = writer(app, profile, current, action, fields)
            if action == "delete":
                require(not app.panel_query("SELECT id FROM users WHERE id=?", [uid]),
                        "حذف تأیید نشد.")
            else:
                saved = next(u for u in users(app, aid) if u["id"] == uid and u["username"] == name)
                for key, value in fields.items():
                    target = {"group_ids":"groups","data_limit":"quota","hwid_limit":"devices"}.get(key,key)
                    if target in saved:
                        require(saved[target] == value, "تأیید تغییرات لازم است.")
            db.execute("BEGIN IMMEDIATE")
            if action in ("renew", "reduce"):
                next_limit = fields["data_limit"]
                retained_billed = 0 if action == "renew" else min(old["billed"], next_limit)
                retained_delta = 0 if action == "renew" else next_limit - retained_billed
                archived_delta = old["delta"] - retained_delta
                if archived_delta:
                    archive = db.execute("""SELECT min(0,coalesce(min(user_id),0))-1 FROM
                        (SELECT user_id FROM user_track UNION ALL SELECT user_id FROM ledger)""").fetchone()[0]
                    db.execute("""INSERT INTO user_track(admin_id,user_id,username,last_limit,last_used,
                        first_seen,last_seen,deleted) VALUES(?,?,?,?,?,?,?,1)""",
                        (aid,archive,name+" · دوره قبل",archived_delta,0,time.time(),time.time()))
                db.execute("DELETE FROM ledger WHERE admin_id=? AND user_id=?", (aid,uid))
                if retained_billed:
                    db.execute("INSERT INTO ledger(admin_id,user_id,billed_bytes) VALUES(?,?,?)",
                               (aid,uid,retained_billed))
                db.execute("UPDATE user_track SET last_limit=? WHERE admin_id=? AND user_id=?",
                           (next_limit,aid,uid))
            live = app.panel_query("""SELECT id,username,status,data_limit,used_traffic,created_at,
                edit_at,expire FROM users WHERE admin_id=?""", [aid])
            controls.observe(db,aid,live)
            ledger.scan_admin(db,aid,live,as_int=app.as_int)
            db.execute("UPDATE customer_actions SET status='done' WHERE aid=? AND request=?", (aid,request))
            db.commit()
            _activity.pop((str(app.PG_PATH), aid), None)
            app.invalidate_admin_list_cache()
        except Exception as exc:
            db.rollback()
            db.execute("UPDATE customer_actions SET status='review' WHERE aid=? AND request=?", (aid,request))
            raise ValueError("نتیجه قطعی نیست. برای جلوگیری از شارژ دوباره، درخواست به بررسی منتقل شد.") from exc
    return {"ok":True}

def subscription(app, aid, data):
    """Fetch credentials only for the selected account. Never persist them."""
    uid = data.get("id")
    require(type(uid) is int and uid > 0, "شناسه نامعتبر است.")

    def account():
        user = next((u for u in users(app, aid) if u["id"] == uid), None)
        require(user and user["version"] == data.get("version"),
                "فهرست کاربران را تازه کنید.")
        return user

    current = account()
    require(pay._panel_base().rstrip("/") == "http://127.0.0.1:8000", "ارتباط محلی در دسترس نیست.")
    try:
        detail = pay._panel_request("GET", f"/api/user/by-id/{uid}")
        url = detail["subscription_url"]
        parsed = urllib.parse.urlsplit(url)
        if (detail["id"] != uid or detail["username"] != current["username"]
                or detail["admin"]["id"] != aid or parsed.scheme != "https"
                or not parsed.hostname or not parsed.path.startswith("/sub/")):
            raise ValueError
    except Exception:
        raise ValueError("لینک این اشتراک در دسترس نیست.") from None
    links = []
    try:
        with closing(http.client.HTTPConnection("127.0.0.1", 8000, timeout=6)) as conn:
            conn.request("GET", f"/api/user/{uid}/subscription/links",
                         headers={"X-API-Key":pay.panel_api_key()})
            reply = conn.getresponse()
            raw = reply.read(262145)
            if reply.status == 200 and len(raw) <= 262144:
                links = [line.strip() for line in raw.decode().splitlines()
                         if re.match(r"^[a-zA-Z0-9+.-]+://", line.strip())]
    except (OSError, http.client.HTTPException, UnicodeError):
        pass
    account()
    return dict(url=url, links=links)
