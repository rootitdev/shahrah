#!/usr/bin/env python3
"""Reseller settlement: bill data_limit deltas per panel user id. Stdlib only."""
from __future__ import annotations

import hashlib
import sys
import functools
import logging
from contextlib import closing
import customers
import device_access
import owner_mobile
import shadow_sales
import sales_performance
import settle_controls as controls
import hmac
import json
import os
import re
import secrets
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import settle_ledger as ledger
import pay_orders as pay

def _get_seller_shop(conn, admin_id: int) -> dict:
    """Wrapper so local vars named `pay` cannot shadow pay_orders.get_seller_shop."""
    return pay.get_seller_shop(conn, admin_id)

CFG_PATH = Path(os.environ.get("SETTLE_CFG", "/etc/settle-web/config.env"))
SECRETS_PATH = Path("/root/.vpn-secrets/.env")
CONTAINER = "pasarguard"
PANEL_TOKEN_URL = "http://127.0.0.1:8000/api/admin/token"
PANEL_API_BASE = "http://127.0.0.1:8000"
GIB = 1024**3
DEFAULT_PRICE = 2500
LOGIN_WINDOW = 60.0
LOGIN_MAX = 12
OPERATOR_TTL = 7 * 24 * 3600
RESELLER_TTL = 24 * 3600
ADMIN_STATUS_TTL = 60.0
SMS_DEFAULTS = {
    "sms_enabled": "0",
    "sms_senders": "B.QMEHRIRAN",
    "sms_account": "",
    "sms_token": "",
    "sms_suffix_digits": "3",
    "sms_notify_telegram": "1",
}
# Operator (admin #1 / settle op) editable /pay/ branding — decoy login + post-login welcome.
PAY_BRAND_DEFAULTS = {
    "pay_top_bar": "سامانه جامع فروش تجهیزات لپ تاپ",
    "pay_slogan": "سامانه جامع فروش تجهیزات لپ تاپ",
    "pay_welcome_title": "به سامانه فروش خوش آمدید",
    "pay_welcome_body": (
        "جهت خرید پلن مورد نظر را انتخاب کنید و در مرحله بعد "
        "مبلغ نمایش‌داده‌شده را عیناً واریز کنید."
    ),
    "pay_business_name": "",
    "pay_support_phone": "",
    "pay_support_telegram": "",
}

_cfg: dict[str, str] = {}
_login_hits: dict[str, list[float]] = {}
_admin_status: dict[int, tuple[float, bool]] = {}
_lock = threading.RLock()
_scan_started = False


def _parse_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def load_cfg() -> dict[str, str]:
    d = {
        "LISTEN": "127.0.0.1:8789",
        "AUTH_USER": "settle",
        "COOKIE_NAME": "settleweb",
        "DB_PATH": "/var/lib/settle-web/settle.db",
    }
    d.update(_parse_env(CFG_PATH))
    return d


_schema_ready = set()
_schema_lock = threading.Lock()
_finance_lock = threading.RLock()
PG_PATH = Path(os.environ.get("SETTLE_PANEL_DB", "/var/lib/pasarguard/db.sqlite3"))


def serialized(fn):
    @functools.wraps(fn)
    def call(*args, **kwargs):
        with _finance_lock:
            try:
                return fn(*args, **kwargs)
            finally:
                invalidate_admin_list_cache()
    return call


def db() -> sqlite3.Connection:
    path = Path(_cfg["DB_PATH"])
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    if path not in _schema_ready:
        with _schema_lock:
            if path not in _schema_ready:
                _ensure_schema(conn)
                _schema_ready.add(path)
    conn.execute("PRAGMA busy_timeout=8000")
    return conn


def _ensure_schema(conn):
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=8000")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS seller (
            admin_id INTEGER PRIMARY KEY,
            price INTEGER NOT NULL DEFAULT 2500,
            debt_toman INTEGER NOT NULL DEFAULT 0
        )"""
    )
    cols = {r[1] for r in conn.execute("PRAGMA table_info(seller)").fetchall()}
    if "debt_toman" not in cols:
        conn.execute("ALTER TABLE seller ADD COLUMN debt_toman INTEGER NOT NULL DEFAULT 0")
    pay.ensure_tables(conn)
    conn.execute("""CREATE TABLE IF NOT EXISTS signup_seller(
        order_id INTEGER PRIMARY KEY, seller_key TEXT NOT NULL,
        group_id INTEGER NOT NULL, devices INTEGER NOT NULL)""")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS shop_hidden_item ("
        "admin_id INTEGER NOT NULL, kind TEXT NOT NULL, item_key TEXT NOT NULL, "
        "PRIMARY KEY (admin_id, kind, item_key))"
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS ledger (
            admin_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            billed_bytes INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (admin_id, user_id)
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS settlement (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            admin_id INTEGER NOT NULL,
            ts REAL NOT NULL,
            kind TEXT NOT NULL,
            delta_bytes INTEGER NOT NULL,
            toman INTEGER NOT NULL,
            users INTEGER NOT NULL,
            note TEXT NOT NULL DEFAULT ''
        )"""
    )
    scols = {r[1] for r in conn.execute("PRAGMA table_info(settlement)").fetchall()}
    if "method" not in scols:
        # cash / card / '' (old & automatic rows). Manual sales set it.
        conn.execute("ALTER TABLE settlement ADD COLUMN method TEXT NOT NULL DEFAULT ''")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS settlement_item (
            settlement_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            prev_billed INTEGER NOT NULL,
            new_limit INTEGER NOT NULL,
            delta INTEGER NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS sms_inbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            sender TEXT NOT NULL,
            body TEXT NOT NULL,
            fingerprint TEXT NOT NULL UNIQUE,
            amount INTEGER,
            when_s TEXT,
            account TEXT,
            status TEXT NOT NULL,
            admin_id INTEGER,
            detail TEXT NOT NULL DEFAULT ''
        )"""
    )
    ledger.ensure_tables(conn)
    controls.schema(conn)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS agency (
            admin_id INTEGER PRIMARY KEY,
            parent_id INTEGER NOT NULL
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_agency_parent ON agency(parent_id)"
    )
    return conn


def setting_get(key: str, default: str = "") -> str:
    conn = db()
    try:
        row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        if row is None:
            return default
        return str(row["value"])
    finally:
        conn.close()


def setting_set(key: str, value: str) -> None:
    conn = db()
    try:
        conn.execute(
            "INSERT INTO settings(key, value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )
    finally:
        conn.close()


def sms_settings() -> dict[str, str]:
    out = dict(SMS_DEFAULTS)
    conn = db()
    try:
        for row in conn.execute("SELECT key, value FROM settings WHERE key LIKE 'sms_%'"):
            out[str(row["key"])] = str(row["value"])
    finally:
        conn.close()
    if not out.get("sms_token"):
        tok = secrets.token_urlsafe(24)
        setting_set("sms_token", tok)
        out["sms_token"] = tok
    return out


def ensure_sms_token() -> str:
    return sms_settings()["sms_token"]


def pay_brand_settings() -> dict[str, str]:
    out = dict(PAY_BRAND_DEFAULTS)
    conn = db()
    try:
        for row in conn.execute(
            "SELECT key, value FROM settings WHERE key LIKE 'pay_%'"
        ):
            k = str(row["key"] or "")
            if k in out or k.startswith("pay_"):
                out[k] = str(row["value"] if row["value"] is not None else "")
    finally:
        conn.close()
    for k, v in PAY_BRAND_DEFAULTS.items():
        if not (out.get(k) or "").strip():
            out[k] = v
    return out


def pay_brand_public() -> dict:
    b = pay_brand_settings()
    return {
        "top_bar": b.get("pay_top_bar") or PAY_BRAND_DEFAULTS["pay_top_bar"],
        "slogan": b.get("pay_slogan") or PAY_BRAND_DEFAULTS["pay_slogan"],
        "welcome_title": b.get("pay_welcome_title")
        or PAY_BRAND_DEFAULTS["pay_welcome_title"],
        "welcome_body": b.get("pay_welcome_body")
        or PAY_BRAND_DEFAULTS["pay_welcome_body"],
        "business_name": b.get("pay_business_name") or "",
        "support_phone": b.get("pay_support_phone") or "",
        "support_telegram": b.get("pay_support_telegram") or "",
    }


def save_pay_brand_settings(data: dict) -> dict:
    mapping = {
        "pay_top_bar": "pay_top_bar",
        "pay_slogan": "pay_slogan",
        "pay_welcome_title": "pay_welcome_title",
        "pay_welcome_body": "pay_welcome_body",
        "pay_business_name": "pay_business_name",
        "pay_support_phone": "pay_support_phone",
        "pay_support_telegram": "pay_support_telegram",
        # aliases from UI / API without pay_ prefix
        "top_bar": "pay_top_bar",
        "slogan": "pay_slogan",
        "welcome_title": "pay_welcome_title",
        "welcome_body": "pay_welcome_body",
        "business_name": "pay_business_name",
        "support_phone": "pay_support_phone",
        "support_telegram": "pay_support_telegram",
    }
    for src, key in mapping.items():
        if src not in data:
            continue
        val = str(data.get(src) or "").strip()
        if key in ("pay_top_bar", "pay_slogan", "pay_welcome_title", "pay_welcome_body"):
            if len(val) > 800:
                val = val[:800]
        elif key in ("pay_business_name", "pay_support_phone", "pay_support_telegram"):
            if len(val) > 200:
                val = val[:200]
        setting_set(key, val)
    return pay_brand_public()


def unique_pay_amount(total: int, admin_id: int, digits: int = 3) -> int:
    """Encode admin_id into the last `digits` of the transfer amount (≤ total)."""
    total = max(0, int(total))
    admin_id = int(admin_id)
    digits = max(1, min(6, int(digits)))
    mod = 10**digits
    if admin_id < 1 or admin_id >= mod or total < admin_id:
        return total
    base = (total // mod) * mod + admin_id
    if base > total:
        base -= mod
    return max(admin_id, base)


def parse_bank_sms(text: str) -> dict | None:
    """Parse Mehr Iran style SMS. Returns deposit info or None."""
    raw = (text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not raw:
        return None
    lines = [ln.strip() for ln in raw.split("\n") if ln.strip()]
    amount = None
    sign = None
    when_s = ""
    account = ""
    balance = None
    for ln in lines:
        m = re.fullmatch(r"([\d,]+)([+-])", ln.replace(" ", ""))
        if m:
            amount = int(m.group(1).replace(",", ""))
            sign = m.group(2)
            continue
        m = re.fullmatch(r"(\d{4}/\d{1,2}/\d{1,2}-\d{1,2}:\d{2})", ln.replace(" ", ""))
        if m:
            when_s = m.group(1)
            continue
        m = re.match(r"مانده\s*:\s*([\d,]+)", ln)
        if m:
            balance = int(m.group(1).replace(",", ""))
            continue
        if re.fullmatch(r"\d{10,24}", ln.replace(" ", "")) and not account:
            account = ln.replace(" ", "")
    if amount is None or sign is None:
        # single-line / loose fallback
        m = re.search(r"([\d,]+)\s*([+-])", raw)
        if not m:
            return None
        amount = int(m.group(1).replace(",", ""))
        sign = m.group(2)
        m2 = re.search(r"(\d{4}/\d{1,2}/\d{1,2}-\d{1,2}:\d{2})", raw)
        when_s = m2.group(1) if m2 else ""
        m3 = re.search(r"مانده\s*:\s*([\d,]+)", raw)
        balance = int(m3.group(1).replace(",", "")) if m3 else None
        m4 = re.search(r"\b(\d{15,24})\b", raw)
        account = m4.group(1) if m4 else ""
    return {
        "amount": amount,
        "is_deposit": sign == "+",
        "when_s": when_s,
        "account": account,
        "balance": balance,
        "raw": raw,
    }


def sms_fingerprint(sender: str, parsed: dict) -> str:
    base = "|".join(
        [
            (sender or "").strip().upper(),
            str(parsed.get("account") or ""),
            str(parsed.get("amount") or ""),
            "+" if parsed.get("is_deposit") else "-",
            str(parsed.get("when_s") or ""),
            str(parsed.get("balance") if parsed.get("balance") is not None else ""),
        ]
    )
    return hashlib.sha256(base.encode("utf-8")).hexdigest()


def telegram_notify(text: str) -> None:
    secrets_env = _parse_env(SECRETS_PATH)
    token = secrets_env.get("TELEGRAM_BOT_TOKEN") or ""
    chat = secrets_env.get("TELEGRAM_CHAT_ID") or ""
    if not token or not chat:
        return
    body = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=body,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=12):
            return
    except Exception:
        return


def log_sms(
    sender: str,
    body: str,
    fingerprint: str,
    parsed: dict | None,
    status: str,
    admin_id: int | None = None,
    detail: str = "",
) -> bool:
    """Insert SMS row. Returns False if duplicate fingerprint."""
    conn = db()
    try:
        conn.execute(
            "INSERT INTO sms_inbox(ts, sender, body, fingerprint, amount, when_s, account, status, admin_id, detail) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                time.time(),
                sender,
                body,
                fingerprint,
                (parsed or {}).get("amount"),
                (parsed or {}).get("when_s") or "",
                (parsed or {}).get("account") or "",
                status,
                admin_id,
                detail,
            ),
        )
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()


def list_sms(limit: int = 30, *, page: int = 1, page_size: int | None = None) -> dict:
    """Return paginated SMS inbox rows."""
    size = int(page_size if page_size is not None else limit)
    size = max(1, min(100, size))
    page = max(1, int(page or 1))
    offset = (page - 1) * size
    conn = db()
    try:
        total = int(conn.execute("SELECT COUNT(*) FROM sms_inbox").fetchone()[0])
        rows = conn.execute(
            "SELECT id, ts, sender, amount, when_s, account, status, admin_id, detail "
            "FROM sms_inbox ORDER BY ts DESC LIMIT ? OFFSET ?",
            (size, offset),
        ).fetchall()
        pages = max(1, (total + size - 1) // size) if total else 1
        if page > pages:
            page = pages
        return {
            "items": [dict(r) for r in rows],
            "page": page,
            "page_size": size,
            "total": total,
            "pages": pages,
        }
    finally:
        conn.close()


def process_sms_webhook(
    sender: str, body: str, *, seller_admin_id: int | None = None
) -> dict:
    """Process inbound bank SMS.

    seller_admin_id: when set (per-admin webhook token), only match that admin's
    /pay/ orders — never another reseller's. Owner token (admin #1) may fall
    through to agency settle on the same card; other sellers stop at unmatched.
    """
    cfg = sms_settings()
    if cfg.get("sms_enabled") != "1":
        return {"ok": False, "error": "دریافت پیامک خاموش است.", "code": 503}

    sender_n = (sender or "").strip()
    # App "TEST" button often sends dummy sender 123456789 — treat as connectivity OK.
    if sender_n in ("123456789", "1234567890", "test", "TEST"):
        fp = hashlib.sha256(f"test|{sender_n}|{body}|{time.time()}".encode()).hexdigest()
        log_sms(
            sender_n,
            body,
            fp,
            None,
            "test_ok",
            detail="تست اتصال موفق؛ برای تسویه واقعی فرستنده باید B.QMEHRIRAN باشد",
        )
        return {
            "ok": True,
            "status": "test",
            "message": "اتصال برقرار است. دکمه TEST فرستنده جعلی می‌فرستد؛ پیامک واقعی بانک ثبت می‌شود.",
        }

    allow = [s.strip().upper() for s in (cfg.get("sms_senders") or "").split(",") if s.strip()]
    if allow and sender_n.upper() not in allow:
        fp = hashlib.sha256(f"{sender_n}|{body}".encode()).hexdigest()
        log_sms(sender_n, body, fp, None, "ignored_sender", detail="فرستنده مجاز نیست")
        # 200 تا اپ فوروارد ERROR/retry نزند؛ پیامک را عمداً نادیده گرفتیم.
        return {
            "ok": True,
            "status": "ignored",
            "message": f"فرستنده «{sender_n}» مجاز نیست؛ فقط پیامک‌های تنظیم‌شده پردازش می‌شوند.",
        }

    parsed = parse_bank_sms(body)
    if not parsed:
        fp = hashlib.sha256(f"{sender_n}|{body}".encode()).hexdigest()
        log_sms(sender_n, body, fp, None, "parse_fail", detail="قالب ناشناخته")
        return {
            "ok": True,
            "status": "ignored",
            "message": "قالب پیامک بانک شناخته نشد؛ نادیده گرفته شد.",
        }

    fp = sms_fingerprint(sender_n, parsed)
    if not parsed["is_deposit"]:
        if not log_sms(sender_n, body, fp, parsed, "ignored_withdraw", detail="برداشت نادیده گرفته شد"):
            return {"ok": True, "status": "duplicate", "message": "قبلاً دیده شده."}
        return {"ok": True, "status": "ignored", "message": "برداشت بود؛ نادیده گرفته شد."}

    digits = as_int(cfg.get("sms_suffix_digits"), 3)
    raw_amount = int(parsed["amount"])

    # Retail /pay/ orders first (before account filter — reseller cards vary).
    # Scoped by seller_admin_id when using a per-admin webhook token.
    pay_hit = None
    pay_unit = "toman"
    amount = 0
    for cand in pay.toman_candidates_from_sms(raw_amount):
        conn_p = db()
        try:
            held = conn_p.execute(
                "SELECT id,admin_id FROM pay_order WHERE pay_amount=? AND status IN ('processing','review') "
                "AND (? IS NULL OR admin_id=?) LIMIT 1", (cand, seller_admin_id, seller_admin_id)
            ).fetchone()
            if held:
                log_sms(sender_n, body, fp, parsed, "review", admin_id=held["admin_id"],
                        detail=f"بررسی سفارش #{held['id']}")
                return {"ok": True, "status": "review"}
            pay_hit = pay.find_pending_by_amount(
                conn_p, cand, admin_id=seller_admin_id
            )
        finally:
            conn_p.close()
        if pay_hit:
            amount = cand
            pay_unit = "rial" if cand == raw_amount // 10 and raw_amount % 10 == 0 else "toman"
            break

    if pay_hit:
        aid_hit = int(pay_hit["admin_id"])
        conn_mode = db()
        try:
            mode = pay.seller_pay_mode(conn_mode, aid_hit)
        finally:
            conn_mode.close()
        if mode != "auto":
            # Admin chose manual confirm — log SMS but do not auto-charge.
            if not log_sms(
                sender_n,
                body,
                fp,
                parsed,
                "order_manual",
                admin_id=aid_hit,
                detail=f"سفارش #{pay_hit['id']} حالت دستی · {fmt_toman(amount)}",
            ):
                return {"ok": True, "status": "duplicate", "message": "قبلاً دیده شده."}
            if cfg.get("sms_notify_telegram") == "1":
                telegram_notify(
                    "واریز سفارش (تأیید دستی لازم است)\n"
                    f"سفارش #{pay_hit['id']} · {pay_hit.get('username')}\n"
                    f"ادمین #{aid_hit} · {fmt_toman(amount)}\n"
                    "در settle → فروش به مشتری → تأیید کنید."
                )
            return {
                "ok": True,
                "status": "order_manual",
                "order_id": int(pay_hit["id"]),
                "admin_id": aid_hit,
                "amount": amount,
                "message": "واریز دیده شد؛ ادمین باید دستی تأیید کند.",
            }
        if not log_sms(
            sender_n,
            body,
            fp,
            parsed,
            "processing",
            admin_id=aid_hit,
            detail=f"سفارش خرید #{pay_hit['id']} · {pay_unit}→{amount}",
        ):
            return {"ok": True, "status": "duplicate", "message": "قبلاً دیده شده."}
        try:
            fulfilled = fulfill_pay_order(int(pay_hit["id"]))
        except Exception as e:  # noqa: BLE001
            _sms_update_status(fp, "error", str(e)[:300])
            if cfg.get("sms_notify_telegram") == "1":
                telegram_notify(
                    f"خطا در شارژ خودکار سفارش #{pay_hit['id']}\n"
                    f"یوزر: {pay_hit.get('username')}\n{e}"
                )
            return {"ok": False, "error": str(e), "code": 500}
        _sms_update_status(
            fp,
            "paid_order",
            f"سفارش #{pay_hit['id']} · {pay_hit.get('username')} · {fmt_toman(amount)}",
        )
        if cfg.get("sms_notify_telegram") == "1":
            telegram_notify(
                "شارژ خودکار مشتری (/pay/)\n"
                f"سفارش: #{pay_hit['id']}\n"
                f"یوزر: {pay_hit.get('username')} (ادمین #{aid_hit})\n"
                f"پلن: {pay_hit.get('gib')} گیگ / "
                f"{pay.duration_label(int(pay_hit.get('days') or 0), int(pay_hit.get('hours') or 0))}\n"
                f"واریز: {fmt_toman(amount)}\n"
                f"{fulfilled.get('detail') or ''}"
            )
        return {
            "ok": True,
            "status": "paid_order",
            "order_id": int(pay_hit["id"]),
            "admin_id": aid_hit,
            "username": pay_hit.get("username"),
            "amount": amount,
            "message": "سفارش مشتری شارژ شد.",
        }

    # Per-admin shop token: اگر سفارش /pay/ نبود —
    # برای مالک (ادمین ۱) ادامه بده تا تسویه نمایندگی روی همان کارت ثبت شود.
    # برای بقیه فروشنده‌ها فقط سفارش خودشان؛ وگرنه unmatched_seller.
    if seller_admin_id is not None and int(seller_admin_id) != 1:
        if not log_sms(
            sender_n,
            body,
            fp,
            parsed,
            "unmatched_seller",
            admin_id=int(seller_admin_id),
            detail=f"مبلغ {raw_amount:,} با سفارش ادمین #{seller_admin_id} جور نشد",
        ):
            return {"ok": True, "status": "duplicate", "message": "قبلاً دیده شده."}
        return {
            "ok": True,
            "status": "unmatched",
            "admin_id": int(seller_admin_id),
            "message": "واریز دیده شد ولی سفارش در انتظار این ادمین با این مبلغ نبود.",
        }

    account_filter = (cfg.get("sms_account") or "").strip()
    if account_filter and parsed.get("account") and parsed["account"] != account_filter:
        if not log_sms(sender_n, body, fp, parsed, "ignored_account", detail="شماره حساب جور نیست"):
            return {"ok": True, "status": "duplicate", "message": "قبلاً دیده شده."}
        return {
            "ok": True,
            "status": "ignored",
            "message": "شماره حساب با تنظیمات جور نیست؛ نادیده گرفته شد.",
        }

    amount, admin_id, unit = sms_raw_to_toman(raw_amount, digits)
    if admin_id < 1:
        if not log_sms(sender_n, body, fp, parsed, "unmatched", detail="کد ادمین از مبلغ درنیامد"):
            return {"ok": True, "status": "duplicate", "message": "قبلاً دیده شده."}
        if cfg.get("sms_notify_telegram") == "1":
            telegram_notify(
                f"پیامک واریز بدون کد ادمین\nمبلغ خام: {raw_amount:,}\nزمان: {parsed.get('when_s') or '-'}"
            )
        return {"ok": False, "error": "از مبلغ کد ادمین درنیامد (رقم‌های آخر).", "code": 409}

    # Reserve fingerprint before settle to avoid double-settle races.
    if not log_sms(
        sender_n,
        body,
        fp,
        parsed,
        "processing",
        admin_id=admin_id,
        detail=f"در حال ثبت · {unit}→{amount}",
    ):
        return {"ok": True, "status": "duplicate", "message": "قبلاً دیده شده."}

    try:
        info = build_rows(admin_id)
    except Exception as e:  # noqa: BLE001
        _sms_update_status(fp, "error", f"خواندن پنل: {e}")
        return {"ok": False, "error": str(e), "code": 500}

    # ادمین اصلی با زیرمجموعه: بدهی شبکه؛ وگرنه بدهی خودش
    total = int(info.get("network_total") or info["total"])
    if total <= 0:
        _sms_update_status(fp, "unmatched", "این ادمین بدهی ندارد")
        if cfg.get("sms_notify_telegram") == "1":
            telegram_notify(
                f"واریز {fmt_toman(amount)} برای #{admin_id} ({info.get('admin_username')}) "
                f"ولی بدهی صفر بود."
            )
        return {"ok": False, "error": "این ادمین الان بدهی ندارد.", "code": 409}

    expected = unique_pay_amount(total, admin_id, digits)
    if amount > total:
        _sms_update_status(fp, "unmatched", f"مبلغ بیشتر از بدهی ({fmt_toman(total)})")
        if cfg.get("sms_notify_telegram") == "1":
            telegram_notify(
                f"واریز زیاد از حد برای #{admin_id}\nواریز: {fmt_toman(amount)}\nبدهی: {fmt_toman(total)}"
            )
        return {"ok": False, "error": "مبلغ واریز بیشتر از مجموع بدهی است.", "code": 409}

    # Soft match: suffix encodes admin and amount ≤ debt. Prefer exact unique amount.
    try:
        result = do_settle(admin_id, "charge", paid=amount)
    except Exception as e:  # noqa: BLE001
        _sms_update_status(fp, "error", str(e))
        return {"ok": False, "error": str(e), "code": 500}

    note_extra = (
        f"خودکار از پیامک ({unit}) · خام {raw_amount:,} · "
        f"انتظار {fmt_toman(expected)} / {fmt_rial(toman_to_rial(expected))}"
    )
    _sms_update_status(fp, "settled", note_extra)
    if cfg.get("sms_notify_telegram") == "1":
        telegram_notify(
            f"تسویه خودکار پیامک\n"
            f"ادمین: {info.get('admin_username')} (#{admin_id})\n"
            f"واریز: {fmt_toman(amount)} ({fmt_rial(toman_to_rial(amount))})\n"
            f"بدهی قبل: {fmt_toman(total)}\n"
            f"{result.get('message') or ''}"
        )
    return {
        "ok": True,
        "status": "settled",
        "admin_id": admin_id,
        "amount": amount,
        "amount_rial": toman_to_rial(amount),
        "raw_amount": raw_amount,
        "unit": unit,
        "expected": expected,
        "message": result.get("message"),
    }


def _sms_update_status(fingerprint: str, status: str, detail: str = "") -> None:
    conn = db()
    try:
        conn.execute(
            "UPDATE sms_inbox SET status=?, detail=? WHERE fingerprint=?",
            (status, detail, fingerprint),
        )
    finally:
        conn.close()


def _secrets() -> dict[str, str]:
    return _parse_env(SECRETS_PATH)


def _panel_remote_base() -> str:
    s = _secrets()
    for k in ("MASTER_PANEL_URL", "PANEL_BASE_URL", "PANEL_URL"):
        v = (s.get(k) or "").strip().rstrip("/")
        if v.startswith("http"):
            return v
    cfg = _cfg or load_cfg()
    v = (cfg.get("PANEL_API_BASE") or cfg.get("REMOTE_PANEL_URL") or "").strip().rstrip("/")
    return v if v.startswith("http") else ""


def _public_panel_base(req_host: str = "", forwarded_proto: str = "") -> str:
    """Public panel origin for /settle and /pay links (friend-install friendly)."""
    for path in (
        Path("/root/.vpn-secrets/settle-web.env"),
        Path("/etc/settle-web/panel.env"),
    ):
        env = _parse_env(path)
        for k in ("PANEL_BASE", "URL", "PANEL_BASE_URL"):
            v = (env.get(k) or "").strip().rstrip("/")
            if v.startswith("http"):
                # URL may be .../settle/ — strip path suffix
                for suf in ("/settle", "/pay"):
                    if v.endswith(suf):
                        v = v[: -len(suf)]
                return v
    remote = _panel_remote_base()
    if remote:
        return remote
    host = (req_host or "").split(",")[0].strip()
    if host and "127.0.0.1" not in host and "localhost" not in host:
        proto = (forwarded_proto or "https").split(",")[0].strip() or "https"
        return f"{proto}://{host}"
    raise RuntimeError(
        "PANEL_BASE must be set in /root/.vpn-secrets/settle-web.env or "
        "/etc/settle-web/panel.env (no hardcoded production panel URL)"
    )


def _panel_api_key() -> str:
    s = _secrets()
    return (s.get("PANEL_API_KEY") or s.get("PG_API_KEY") or "").strip()


def _panel_local_ok() -> bool:
    try:
        p = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", CONTAINER],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return p.returncode == 0 and (p.stdout or "").strip() == "true"
    except Exception:
        return False


def _panel_http(path: str, *, timeout: int = 45) -> dict | list:
    base = _panel_remote_base()
    key = _panel_api_key()
    if not base or not key:
        raise RuntimeError("MASTER_PANEL_URL/PANEL_API_KEY برای پنل ریموت تنظیم نشده.")
    url = base.rstrip("/") + path
    req = urllib.request.Request(
        url,
        headers={"X-API-Key": key, "Accept": "application/json", "User-Agent": "settle-web"},
        method="GET",
    )
    # Prefer IPv4 via curl when available (CF/IPv6 quirks on some hosts).
    try:
        cp = subprocess.run(
            [
                "curl", "-4", "-sS", "--max-time", str(timeout),
                "-H", f"X-API-Key: {key}",
                "-H", "Accept: application/json",
                url,
            ],
            capture_output=True,
            text=True,
            timeout=timeout + 5,
        )
        if cp.returncode == 0 and (cp.stdout or "").strip():
            return json.loads(cp.stdout)
    except Exception:
        pass
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:300]
        raise RuntimeError(f"خطای API پنل ({e.code}): {detail}") from e


_panel_cache: dict[str, tuple[float, object]] = {}
_PANEL_CACHE_TTL = 60.0


def _cache_get(key: str):
    hit = _panel_cache.get(key)
    if not hit:
        return None
    ts, val = hit
    if time.time() - ts > _PANEL_CACHE_TTL:
        return None
    return val


def _cache_set(key: str, val) -> None:
    _panel_cache[key] = (time.time(), val)


def _norm_expire(v):
    if v is None or v == "" or v == 0:
        return None
    if isinstance(v, (int, float)):
        return int(v)
    if isinstance(v, str) and "T" in v:
        try:
            return int(datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp())
        except Exception:
            return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _fetch_admins_api() -> list[dict]:
    cached = _cache_get("admins")
    if cached is not None:
        return cached  # type: ignore
    data = _panel_http("/api/admins")
    rows = data.get("admins", data if isinstance(data, list) else [])
    out = []
    for a in rows:
        out.append(
            {
                "id": a.get("id"),
                "username": a.get("username") or "",
                "status": a.get("status") or ("disabled" if a.get("is_disabled") else "active"),
                "used_traffic": a.get("used_traffic") or 0,
                "data_limit": a.get("data_limit"),
                "n": a.get("total_users") or 0,
            }
        )
    _cache_set("admins", out)
    return out


def _fetch_users_api() -> list[dict]:
    cached = _cache_get("users")
    if cached is not None:
        return cached  # type: ignore
    out: list[dict] = []
    offset = 0
    limit = 200
    while True:
        data = _panel_http(f"/api/users?offset={offset}&limit={limit}")
        batch = data.get("users", []) if isinstance(data, dict) else []
        total = int(data.get("total") or 0) if isinstance(data, dict) else 0
        for u in batch:
            admin = u.get("admin") or {}
            aid = admin.get("id") if isinstance(admin, dict) else u.get("admin_id")
            out.append(
                {
                    "id": u.get("id"),
                    "username": u.get("username") or "",
                    "status": u.get("status") or "",
                    "used_traffic": u.get("used_traffic") or 0,
                    "data_limit": u.get("data_limit"),
                    "created_at": u.get("created_at"),
                    "expire": _norm_expire(u.get("expire")),
                    "admin_id": aid,
                }
            )
        offset += len(batch)
        if not batch or (total and offset >= total) or len(batch) < limit:
            break
        if offset > 20000:
            break
    _cache_set("users", out)
    return out


def _panel_query_api(sql: str, args: list) -> list[dict]:
    q = " ".join((sql or "").split()).strip().lower()
    args = list(args or [])

    if "from admins" in q:
        admins = _fetch_admins_api()
        if "lower(username)=lower(?)" in q and args:
            want = str(args[0]).lower()
            return [a for a in admins if str(a.get("username") or "").lower() == want]
        if "where id=?" in q and args:
            aid = int(args[0])
            rows = [a for a in admins if int(a.get("id") or 0) == aid]
            if q.startswith("select status"):
                return [{"status": r.get("status")} for r in rows]
            if "select username" in q and "id," not in q.split("from")[0]:
                return [{"username": r.get("username")} for r in rows]
            if "select id, username from" in q:
                return [{"id": r.get("id"), "username": r.get("username")} for r in rows]
            return rows
        if q.startswith("select id from admins"):
            return [{"id": a.get("id")} for a in admins]
        if "select id, username from admins" in q and "where" not in q:
            return [{"id": a.get("id"), "username": a.get("username")} for a in admins]
        # list_admins style with count alias n
        return [
            {
                "id": a.get("id"),
                "username": a.get("username"),
                "status": a.get("status"),
                "n": a.get("n") or 0,
            }
            for a in sorted(admins, key=lambda x: int(x.get("id") or 0))
        ]

    if "from users" in q:
        users = _fetch_users_api()
        if "where admin_id=?" in q and args:
            aid = int(args[0])
            rows = [u for u in users if int(u.get("admin_id") or 0) == aid]
            rows.sort(key=lambda u: str(u.get("username") or "").lower())
            return rows
        if "where username" in q and args:
            want = str(args[0]).lower()
            for u in users:
                if str(u.get("username") or "").lower() == want:
                    return [u]
            return []
        return users

    raise RuntimeError(f"کوئری پنل پشتیبانی نمی‌شود (remote): {sql[:120]}")


def panel_query(sql: str, args: list | None = None) -> list[dict]:
    if PG_PATH.is_file():
        with closing(shadow_sales.source(PG_PATH)) as src:
            rows = [dict(r) for r in src.execute(sql, args or [])]
        for row in rows:
            if isinstance(row.get("expire"), str):
                stamp = datetime.fromisoformat(row["expire"])
                row["expire"] = int((stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)).timestamp())
        return rows
    if not _panel_local_ok():
        return _panel_query_api(sql, args or [])
    payload = json.dumps({"sql": sql, "args": args or []}, ensure_ascii=False)
    py = r"""
import json, sqlite3, sys
req = json.loads(sys.stdin.read())
c = sqlite3.connect("/var/lib/pasarguard/db.sqlite3")
c.row_factory = sqlite3.Row
rows = c.execute(req["sql"], req["args"]).fetchall()
print(json.dumps([dict(r) for r in rows], ensure_ascii=False, default=str))
"""
    p = subprocess.run(
        ["docker", "exec", "-i", CONTAINER, "/code/.venv/bin/python", "-c", py],
        input=payload,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if p.returncode != 0:
        err = (p.stderr or p.stdout or "").strip().splitlines()
        tail = err[-1] if err else f"exit {p.returncode}"
        raise RuntimeError(f"خواندن پنل ناموفق بود: {tail}")
    try:
        data = json.loads(p.stdout or "[]")
    except json.JSONDecodeError as e:
        raise RuntimeError("جواب دیتابیس پنل قابل‌خواندن نبود.") from e
    return data if isinstance(data, list) else []


def as_int(v, default: int = 0) -> int:
    try:
        if v is None:
            return default
        return int(v)
    except (TypeError, ValueError):
        return default


def fmt_gib(n: int) -> str:
    b = float(max(0, int(n)))
    if b < 1024:
        return f"{int(b)} B"
    for unit, div in (("KiB", 1024), ("MiB", 1024**2), ("GiB", GIB), ("TiB", 1024**4)):
        if b < div * 1024 or unit == "TiB":
            val = b / div
            if val >= 10:
                return f"{val:.1f} {unit}"
            return f"{val:.2f} {unit}"
    return f"{b:.1f} B"


def toman_of(delta_bytes: int, price: int) -> int:
    if delta_bytes <= 0 or price <= 0:
        return 0
    return int(round((delta_bytes / GIB) * price))


def fmt_toman(n: int) -> str:
    return f"{int(n):,}".replace(",", "٬")


def fmt_rial(n: int) -> str:
    return f"{int(n):,}".replace(",", "٬") + " ریال"


def toman_to_rial(toman: int) -> int:
    return max(0, int(toman)) * 10


def sms_raw_to_toman(raw_amount: int, digits: int = 3) -> tuple[int, int, str]:
    """Bank SMS is usually Rials. Return (toman, admin_id, unit) preferring rial decode."""
    raw_amount = int(raw_amount)
    digits = max(1, min(6, int(digits)))
    mod = 10**digits
    candidates: list[tuple[int, int, str]] = []
    if raw_amount % 10 == 0:
        toman = raw_amount // 10
        candidates.append((toman, toman % mod, "rial"))
    candidates.append((raw_amount, raw_amount % mod, "toman"))
    for toman, aid, unit in candidates:
        if aid >= 1:
            return toman, aid, unit
    toman, aid, unit = candidates[0]
    return toman, aid, unit


def verify_password(password: str) -> bool:
    raw = _cfg.get("AUTH_HASH") or ""
    parts = raw.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iters = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expect = bytes.fromhex(parts[3])
    except ValueError:
        return False
    got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    return hmac.compare_digest(got, expect)


def _sign(msg: str) -> str:
    return hmac.new((_cfg.get("SESSION_SECRET") or "").encode(), msg.encode(), hashlib.sha256).hexdigest()


def make_session(role: str, admin_id: int = 0) -> str:
    """role 'op' = settlement operator (full). role 'ro' = one panel admin, read-only own data."""
    ttl = OPERATOR_TTL if role == "op" else RESELLER_TTL
    exp = int(time.time()) + ttl
    body = f"{exp}:{role}:{int(admin_id)}"
    return f"{body}:{_sign(body)}"


def session_info(token: str) -> dict | None:
    parts = (token or "").split(":")
    if len(parts) != 4:
        return None
    exp_s, role, aid_s, sig = parts
    if role not in ("op", "ro"):
        return None
    try:
        exp = int(exp_s)
        aid = int(aid_s)
    except ValueError:
        return None
    if exp < int(time.time()):
        return None
    if not hmac.compare_digest(sig, _sign(f"{exp_s}:{role}:{aid_s}")):
        return None
    if role == "ro" and aid < 1:
        return None
    return {"role": role, "admin_id": aid}


def panel_login(username: str, password: str) -> bool:
    """True if PasarGuard accepts these admin credentials. Never logs the password."""
    body = urllib.parse.urlencode({"username": username, "password": password}).encode()
    req = urllib.request.Request(
        PANEL_TOKEN_URL,
        data=body,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status == 200
    except urllib.error.HTTPError:
        return False
    except urllib.error.URLError:
        raise RuntimeError("پنل PasarGuard در دسترس نیست؛ چند دقیقه بعد دوباره امتحان کنید.") from None


def panel_admin_by_name(username: str) -> dict | None:
    rows = panel_query(
        "SELECT id, username, status FROM admins WHERE lower(username)=lower(?)", [username]
    )
    return rows[0] if len(rows) == 1 else None


def admin_active(admin_id: int) -> bool:
    now = time.time()
    hit = _admin_status.get(admin_id)
    if hit and now - hit[0] < ADMIN_STATUS_TTL:
        return hit[1]
    rows = panel_query("SELECT status FROM admins WHERE id=?", [admin_id])
    ok = bool(rows) and (rows[0].get("status") or "") == "active"
    _admin_status[admin_id] = (now, ok)
    return ok


def login_allowed(ip: str) -> bool:
    now = time.time()
    hits = [t for t in _login_hits.get(ip, []) if now - t < LOGIN_WINDOW]
    _login_hits[ip] = hits
    if len(hits) >= LOGIN_MAX:
        return False
    hits.append(now)
    _login_hits[ip] = hits
    return True


def json_bytes(obj: object, code: int = 200) -> tuple[int, bytes, str]:
    return code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8"


def price_for(admin_id: int) -> int:
    conn = db()
    try:
        row = conn.execute("SELECT price FROM seller WHERE admin_id=?", (admin_id,)).fetchone()
        return int(row["price"]) if row else DEFAULT_PRICE
    finally:
        conn.close()


def debt_for(admin_id: int) -> int:
    conn = db()
    try:
        row = conn.execute("SELECT debt_toman FROM seller WHERE admin_id=?", (admin_id,)).fetchone()
        return max(0, int(row["debt_toman"])) if row else 0
    finally:
        conn.close()


def set_price(admin_id: int, price: int) -> None:
    conn = db()
    try:
        conn.execute(
            "INSERT INTO seller(admin_id, price, debt_toman) VALUES(?,?,0) "
            "ON CONFLICT(admin_id) DO UPDATE SET price=excluded.price",
            (admin_id, price),
        )
    finally:
        conn.close()
    invalidate_admin_list_cache()


def set_debt(admin_id: int, debt: int) -> None:
    debt = max(0, int(debt))
    conn = db()
    try:
        conn.execute(
            "INSERT INTO seller(admin_id, price, debt_toman) VALUES(?,?,?) "
            "ON CONFLICT(admin_id) DO UPDATE SET debt_toman=excluded.debt_toman",
            (admin_id, DEFAULT_PRICE, debt),
        )
    finally:
        conn.close()


def agency_map() -> dict[int, int]:
    """child_admin_id -> parent_admin_id"""
    conn = db()
    try:
        rows = conn.execute("SELECT admin_id, parent_id FROM agency").fetchall()
        return {int(r["admin_id"]): int(r["parent_id"]) for r in rows}
    finally:
        conn.close()


def parent_of(admin_id: int) -> int | None:
    return agency_map().get(int(admin_id))


def children_of(admin_id: int) -> list[int]:
    aid = int(admin_id)
    return sorted(cid for cid, pid in agency_map().items() if pid == aid)


def network_ids(admin_id: int) -> list[int]:
    aid = int(admin_id)
    return [aid] + children_of(aid)


def set_agency(admin_id: int, parent_id: int | None) -> dict:
    """Link child under parent (one level). parent_id=None unlinks."""
    aid = int(admin_id)
    if aid < 1:
        raise ValueError("ادمین نامعتبر است.")
    rows = panel_query("SELECT id, username FROM admins WHERE id=?", [aid])
    if not rows:
        raise ValueError("این ادمین در پنل نیست.")
    amap = agency_map()
    if parent_id is None or int(parent_id) <= 0:
        conn = db()
        try:
            conn.execute("DELETE FROM agency WHERE admin_id=?", (aid,))
        finally:
            conn.close()
        invalidate_admin_list_cache()
        return {
            "ok": True,
            "message": f"ادمین #{aid} دیگر زیر نظر مدیر ارشد نیست.",
            "admin_id": aid,
            "parent_id": None,
        }
    pid = int(parent_id)
    if pid == aid:
        raise ValueError("ادمین نمی‌تواند مدیر ارشد خودش باشد.")
    prows = panel_query("SELECT id, username FROM admins WHERE id=?", [pid])
    if not prows:
        raise ValueError("مدیر ارشد در پنل پیدا نشد.")
    if amap.get(pid):
        raise ValueError("انتخاب‌شده خودش مدیر است؛ فقط یک سطح مجاز است.")
    if any(p == aid for p in amap.values()):
        raise ValueError("این ادمین خودش مدیر ارشد است؛ نمی‌تواند مدیر شود.")
    if amap.get(aid) == pid:
        return {
            "ok": True,
            "message": "قبلاً همین مدیر ارشد تنظیم شده بود.",
            "admin_id": aid,
            "parent_id": pid,
        }
    conn = db()
    try:
        conn.execute(
            "INSERT INTO agency(admin_id, parent_id) VALUES(?,?) "
            "ON CONFLICT(admin_id) DO UPDATE SET parent_id=excluded.parent_id",
            (aid, pid),
        )
    finally:
        conn.close()
    pname = (prows[0].get("username") or "") or f"#{pid}"
    cname = (rows[0].get("username") or "") or f"#{aid}"
    invalidate_admin_list_cache()
    return {
        "ok": True,
        "message": f"{cname} مدیر زیر نظر {pname} شد.",
        "admin_id": aid,
        "parent_id": pid,
    }


def can_view_admin(sess: dict, admin_id: int) -> bool:
    aid = int(admin_id)
    if aid < 1:
        return False
    if sess.get("role") == "op":
        return True
    mine = int(sess.get("admin_id") or 0)
    if mine == aid:
        return True
    return parent_of(aid) == mine


def agency_due_to_operator(info: dict, parent_price: int, *, is_parent: bool) -> tuple[int, int]:
    """Period + debt a network member contributes when settling with the operator.

    Senior's own rows stay at senior price. Subordinates' unbilled volume is always
    valued at the senior (wholesale) price — not the retail price the senior set
    for that manager — so the senior keeps the margin.
    Stored child debt (toman) is scaled parent_price/child_price when needed.
    """
    if is_parent:
        return int(info["toman"]), int(info["debt"])
    parent_price = int(parent_price)
    period = toman_of(int(info.get("delta") or 0), parent_price)
    debt = int(info.get("debt") or 0)
    child_price = int(info.get("price") or 0)
    if debt and child_price > 0 and child_price != parent_price:
        debt = int(round(debt * parent_price / child_price))
    return period, debt


def network_money(
    parent_id: int,
    *,
    self_info: dict | None = None,
    info_fn=None,
) -> dict:
    """Sum period/debt/total for parent + children at senior wholesale price."""
    pid = int(parent_id)
    member_ids = network_ids(pid)
    parent_price = price_for(pid)
    members = []
    tot_period = tot_debt = tot_delta = 0
    for mid in member_ids:
        if mid == pid and self_info is not None:
            info = self_info
        elif info_fn is not None:
            info = info_fn(mid)
        else:
            info = build_rows(mid, with_network=False)
        is_self = mid == pid
        due_period, due_debt = agency_due_to_operator(info, parent_price, is_parent=is_self)
        due_total = due_period + due_debt
        members.append(
            {
                "id": mid,
                "username": info.get("admin_username") or "",
                "toman": due_period,
                "toman_h": fmt_toman(due_period),
                "retail_toman": int(info["toman"]),
                "retail_toman_h": info["toman_h"],
                "debt": due_debt,
                "debt_h": fmt_toman(due_debt),
                "total": due_total,
                "total_h": fmt_toman(due_total),
                "delta_h": info["delta_h"],
                "count": info["count"],
                "new": info["new"],
                "recharge": info["recharge"],
                "price": parent_price if not is_self else int(info["price"]),
                "retail_price": int(info["price"]),
                "is_self": is_self,
            }
        )
        tot_period += due_period
        tot_debt += due_debt
        tot_delta += int(info["delta"])
    total = tot_period + tot_debt
    digits = as_int(sms_settings().get("sms_suffix_digits"), 3)
    pay = unique_pay_amount(total, pid, digits) if total > 0 else 0
    return {
        "parent_id": pid,
        "wholesale_price": parent_price,
        "members": members,
        "toman": tot_period,
        "toman_h": fmt_toman(tot_period),
        "debt": tot_debt,
        "debt_h": fmt_toman(tot_debt),
        "total": total,
        "total_h": fmt_toman(total),
        "delta": tot_delta,
        "delta_h": fmt_gib(tot_delta),
        "pay": pay,
        "pay_h": fmt_toman(pay) if pay else fmt_toman(0),
        "pay_rial": toman_to_rial(pay) if pay else 0,
        "pay_rial_h": fmt_rial(toman_to_rial(pay)) if pay else fmt_rial(0),
        "pay_both_h": (
            f"{fmt_toman(pay)}  ·  {fmt_rial(toman_to_rial(pay))}" if pay else fmt_toman(0)
        ),
    }


def billed_map(admin_id: int) -> dict[int, int]:
    conn = db()
    try:
        rows = conn.execute(
            "SELECT user_id, billed_bytes FROM ledger WHERE admin_id=?", (admin_id,)
        ).fetchall()
        return {int(r["user_id"]): int(r["billed_bytes"]) for r in rows}
    finally:
        conn.close()


def last_settlement(admin_id: int) -> dict | None:
    conn = db()
    try:
        row = conn.execute(
            "SELECT id, ts, kind, delta_bytes, toman, users, note FROM settlement "
            "WHERE admin_id=? ORDER BY ts DESC LIMIT 1",
            (admin_id,),
        ).fetchone()
        if not row:
            return None
        return ledger.adjusted(row, ledger.adjustments(conn))
    finally:
        conn.close()


def classify(billed: int, limit: int) -> str:
    delta = max(0, limit - billed)
    if delta <= 0:
        return "unchanged"
    if billed <= 0:
        return "new"
    return "recharge"


def _row_payload(
    *,
    uid: int,
    username: str,
    status: str,
    limit: int,
    prev: int,
    price: float,
    used: int = 0,
    deleted: bool = False,
    waive: dict | None = None,
) -> dict:
    delta = max(0, limit - prev)
    kind = "deleted" if deleted and delta > 0 else classify(prev, limit)
    if deleted and delta <= 0:
        kind = "deleted"
    wt = toman_of(delta, price)
    pending = bool(waive)
    return {
        "id": uid,
        "username": username or "",
        "status": status,
        "limit": limit,
        "limit_h": fmt_gib(limit),
        "billed": prev,
        "billed_h": fmt_gib(prev),
        "delta": delta,
        "delta_h": fmt_gib(delta),
        "toman": wt,
        "toman_h": fmt_toman(wt),
        "kind": kind,
        "used_h": fmt_gib(used),
        "deleted": deleted,
        "waive_pending": pending,
        "waive_id": int(waive["id"]) if pending else None,
        "can_waive": delta > 0 and not pending,
    }


def format_tg_handle(raw: str) -> str:
    """Normalize telegram id/link to @handle for display; empty if missing."""
    s = (raw or "").strip()
    if not s:
        return ""
    low = s.lower()
    for prefix in ("https://t.me/", "http://t.me/", "t.me/"):
        if low.startswith(prefix):
            s = s[len(prefix) :]
            break
    s = s.strip().strip("@").split("?")[0].split("/")[0].strip().strip("@")
    if not s or any(c.isspace() for c in s):
        return ""
    return "@" + s


def scan_snapshot(conn, admin_id, users, *, refresh=None):
    conn.execute("BEGIN IMMEDIATE")
    try:
        if refresh is not None:
            users = refresh()
        if PG_PATH.is_file():
            controls.observe(conn,admin_id,users)
        ledger.scan_admin(conn,admin_id,users,as_int=as_int)
        conn.commit()
        return users
    except Exception:
        conn.rollback()
        raise


def build_rows(admin_id: int, *, with_network: bool = True, lite: bool = False) -> dict:
    """Build admin billing snapshot.

    lite=True: drop per-user rows (home list / network rollup) — much smaller/faster JSON.
    """
    fields = "id,username,status,used_traffic,data_limit,created_at,expire"
    if PG_PATH.is_file():
        fields += ",edit_at"
    def current_users():
        return panel_query(
            f"SELECT {fields} FROM users WHERE admin_id=? ORDER BY username COLLATE NOCASE",
            [admin_id],
        )
    users = current_users()
    admins = panel_query("SELECT username FROM admins WHERE id=?", [admin_id])
    admin_name = (admins[0].get("username") if admins else "") or f"#{admin_id}"
    price = price_for(admin_id)
    conn = db()
    try:
        births = dict(conn.execute("SELECT uid,born FROM account_state WHERE aid=?", (admin_id,))) if lite else {}
        if not lite or (PG_PATH.is_file() and any(
                u.get("created_at") and births.get(u["id"]) != str(u["created_at"]) for u in users)):
            users = scan_snapshot(conn, admin_id, users, refresh=current_users)
        tracks = ledger.track_map(conn, admin_id)
        waives = ledger.pending_waive_map(conn, admin_id)
        renewed = {r[0] for r in conn.execute(
            "SELECT DISTINCT p.user_id FROM pay_order p LEFT JOIN account_state a "
            "ON p.admin_id=a.aid AND p.user_id=a.uid WHERE p.admin_id=? "
            "AND p.status='paid' AND p.is_signup=0 AND "
            "(a.born IS NULL OR julianday(a.born)<=julianday(p.paid_ts+1,'unixepoch'))",
            (admin_id,))}
    finally:
        conn.close()

    billed = billed_map(admin_id)
    rows = []
    tot_delta = tot_limit = 0
    n_new = n_recharge = n_deleted = 0
    seen: set[int] = set()
    for u in users:
        uid = as_int(u.get("id"))
        seen.add(uid)
        # Prefer max(live limit, tracked) so mid-scan bumps aren't lost
        live_limit = as_int(u.get("data_limit"))
        tracked = tracks.get(uid) or {}
        limit = max(live_limit, as_int(tracked.get("last_limit")))
        prev = billed.get(uid, 0)
        row = _row_payload(
            uid=uid,
            username=u.get("username") or "",
            status=u.get("status") or "",
            limit=limit,
            prev=prev,
            price=price,
            used=as_int(u.get("used_traffic")),
            deleted=False,
            waive=waives.get(uid),
        )
        if row["kind"] == "new" and uid in renewed:
            row["kind"] = "recharge"
        if row["kind"] == "new":
            n_new += 1
        elif row["kind"] == "recharge":
            n_recharge += 1
        tot_delta += row["delta"]
        tot_limit += limit
        rows.append(row)

    # Tombstones: deleted in panel but still owe unbilled limit
    for uid, tr in tracks.items():
        if uid in seen:
            continue
        if not int(tr.get("deleted") or 0):
            continue
        limit = as_int(tr.get("last_limit"))
        prev = billed.get(uid, 0)
        if limit <= prev:
            continue
        row = _row_payload(
            uid=uid,
            username=str(tr.get("username") or ""),
            status="deleted",
            limit=limit,
            prev=prev,
            price=price,
            used=as_int(tr.get("last_used")),
            deleted=True,
            waive=waives.get(uid),
        )
        if uid < 0 and row["username"].endswith(" · دوره قبل"):
            row.update(status="previous", kind="recharge", can_waive=False)
        else:
            n_deleted += 1
        if row["kind"] in ("new", "deleted") and prev <= 0:
            n_new += 1
        elif row["delta"] > 0:
            n_recharge += 1
        tot_delta += row["delta"]
        tot_limit += limit
        rows.append(row)

    rows.sort(key=lambda r: ((0 if r["delta"] else 1), (r["username"] or "").lower(), r["id"]))
    last = last_settlement(admin_id)
    days = None
    if last:
        days = max(0, int((time.time() - float(last["ts"])) / 86400))
    period = toman_of(tot_delta, price)
    debt = debt_for(admin_id)
    total = period + debt
    digits = as_int(sms_settings().get("sms_suffix_digits"), 3)
    pay = unique_pay_amount(total, admin_id, digits) if total > 0 else 0
    pending_waive_n = sum(1 for r in rows if r.get("waive_pending"))
    pid = parent_of(admin_id)
    kids = children_of(admin_id)
    out = {
        "admin_id": admin_id,
        "admin_username": admin_name,
        "price": price,
        "users": rows,
        "count": len(rows),
        "live_count": len(seen),
        "new": n_new,
        "recharge": n_recharge,
        "deleted_owing": n_deleted,
        "pending_waive": pending_waive_n,
        "delta": tot_delta,
        "delta_h": fmt_gib(tot_delta),
        "limit_h": fmt_gib(tot_limit),
        "toman": period,
        "toman_h": fmt_toman(period),
        "debt": debt,
        "debt_h": fmt_toman(debt),
        "total": total,
        "total_h": fmt_toman(total),
        "pay": pay,
        "pay_h": fmt_toman(pay) if pay else fmt_toman(0),
        "pay_rial": toman_to_rial(pay) if pay else 0,
        "pay_rial_h": fmt_rial(toman_to_rial(pay)) if pay else fmt_rial(0),
        "pay_both_h": (
            f"{fmt_toman(pay)}  ·  {fmt_rial(toman_to_rial(pay))}" if pay else fmt_toman(0)
        ),
        "has_ledger": bool(billed),
        "parent_id": pid,
        "is_child": pid is not None,
        "child_ids": kids,
        "is_parent": bool(kids),
        "parent_username": "",
        "last": (
            {
                "ts": last["ts"],
                "kind": last["kind"],
                "delta_h": fmt_gib(int(last["delta_bytes"])),
                "toman_h": fmt_toman(int(last["toman"])),
                "days": days,
                "note": last.get("note") or "",
            }
            if last
            else None
        ),
    }
    out["parent_support_telegram"] = ""
    out["support_contact"] = ""
    if pid is not None:
        prows = panel_query("SELECT username FROM admins WHERE id=?", [pid])
        out["parent_username"] = (prows[0].get("username") if prows else "") or f"#{pid}"
        if not lite:
            # توجه: بالاتر متغیر محلی pay (= مبلغ واریز) ماژول pay را می‌پوشاند
            try:
                sconn = db()
                try:
                    shop = _get_seller_shop(sconn, int(pid))
                finally:
                    sconn.close()
                tg = (shop.get("support_telegram") or "").strip()
            except Exception:
                tg = ""
            out["parent_support_telegram"] = tg
            out["support_contact"] = format_tg_handle(tg)
    if lite:
        out["users"] = []
    if with_network and kids:
        net = network_money(admin_id, self_info=out)
        out["network"] = net
        # مبلغ واریز به مالک برای شبکهٔ نمایندگی (پسوند = id والد)
        out["pay"] = net["pay"]
        out["pay_h"] = net["pay_h"]
        out["pay_rial"] = net["pay_rial"]
        out["pay_rial_h"] = net["pay_rial_h"]
        out["pay_both_h"] = net["pay_both_h"]
        out["network_total"] = net["total"]
        out["network_total_h"] = net["total_h"]
        out["network_toman"] = net["toman"]
        out["network_toman_h"] = net["toman_h"]
        out["network_debt"] = net["debt"]
        out["network_debt_h"] = net["debt_h"]
    return out


def scan_all_admins() -> None:
    try:
        admins = panel_query("SELECT id FROM admins")
    except Exception:
        return
    for a in admins:
        aid = as_int(a.get("id"))
        if aid < 1:
            continue
        try:
            def current_users():
                return panel_query(
                    ("SELECT id, username, status, used_traffic, data_limit,created_at,expire,edit_at FROM users WHERE admin_id=?"
                     if PG_PATH.is_file() else "SELECT id, username, status, used_traffic, data_limit FROM users WHERE admin_id=?"),
                    [aid],
                )
            conn = db()
            try:
                scan_snapshot(conn, aid, None, refresh=current_users)
                ledger.expire_waives(conn)
            finally:
                conn.close()
        except Exception as exc:
            logging.warning("Settlement scan failed for admin %s (%s)", aid, type(exc).__name__)
            continue


def _scan_loop() -> None:
    while True:
        try:
            scan_all_admins()
        except Exception:
            pass
        time.sleep(ledger.SCAN_INTERVAL_SEC)


def start_scanner() -> None:
    global _scan_started
    with _lock:
        if _scan_started:
            return
        _scan_started = True
    t = threading.Thread(target=_scan_loop, name="settle-scan", daemon=True)
    t.start()


def check_renewal_owner(order):
    rows = panel_query("""SELECT id FROM users
        WHERE id=? AND admin_id=? AND username=?
        AND julianday(created_at)<=julianday(?, 'unixepoch')""",
        [order["user_id"], order["admin_id"], order["username"], order["ts"]])
    if not rows:
        raise ValueError("مالک یا هویت اشتراک تغییر کرده است. سفارش باید بررسی شود.")


@serialized
def fulfill_pay_order(order_id: int) -> dict:
    conn = db()
    try:
        return pay.fulfill_order(conn, order_id, signup_handler=deliver_signup,
                                 check_owner=check_renewal_owner)
    finally:
        conn.close()


def lookup_pay_user(username: str) -> dict:
    uname = (username or "").strip()
    if not uname or len(uname) > 64:
        raise ValueError("نام کاربری نامعتبر است.")
    rows = panel_query(
        "SELECT id, username, status, used_traffic, data_limit, expire, admin_id "
        "FROM users WHERE username = ? COLLATE NOCASE LIMIT 1",
        [uname],
    )
    if not rows:
        raise ValueError("کاربری با این نام پیدا نشد.")
    u = rows[0]
    aid = as_int(u.get("admin_id"))
    admins = panel_query("SELECT username FROM admins WHERE id=?", [aid]) if aid else []
    admin_name = (admins[0].get("username") if admins else "") or f"#{aid}"
    conn = db()
    try:
        plans = pay.list_plans(conn, aid, active_only=True)
        shop = pay.get_seller_shop(conn, aid)
        pending = pay.pending_for_username(conn, str(u.get("username") or uname))
    finally:
        conn.close()
    limit = as_int(u.get("data_limit"))
    used = as_int(u.get("used_traffic"))
    pending_pub = _order_public(pending) if pending else None
    if pending_pub and pending:
        pid = as_int(pending.get("plan_id"))
        pl = next((p for p in plans if int(p["id"]) == pid), None)
        if pl:
            pending_pub["user_count"] = max(1, int(pl.get("user_count") or 1))
            pending_pub["plan_id"] = pid
    return {
        "user_id": as_int(u.get("id")),
        "username": str(u.get("username") or uname),
        "status": str(u.get("status") or ""),
        "admin_id": aid,
        "admin_username": admin_name,
        "limit": limit,
        "limit_h": fmt_gib(limit) if limit else "نامحدود",
        "used": used,
        "used_h": fmt_gib(used),
        "plans": [
            {
                "id": int(p["id"]),
                "title": p["title"],
                "gib": float(p["gib"]),
                "days": int(p["days"]),
                "hours": int(p.get("hours") or 0),
                "duration_h": pay.duration_label(int(p["days"]), int(p.get("hours") or 0)),
                "user_count": max(1, int(p.get("user_count") or 1)),
                "users_h": f"{max(1, int(p.get('user_count') or 1))} کاربره",
                "unlimited": float(p["gib"]) <= 0,
                "volume_h": "نامحدود" if float(p["gib"]) <= 0 else f"{float(p['gib']):g} گیگ",
                "price_toman": int(p["price_toman"]),
                "price_h": fmt_toman(int(p["price_toman"])),
                "fair_use": bool(p.get("fair_use")),
                "promo": bool(int(p.get("promo") or 0)),
                "description": str(p.get("description") or ""),
            }
            for p in plans
        ],
        "card_number": shop.get("card_number") or "",
        "card_name": shop.get("card_name") or "",
        "has_card": bool(shop.get("card_number")),
        "business_name": shop.get("business_name") or "",
        "telegram_channel": shop.get("telegram_channel") or "",
        "support_phone": shop.get("support_phone") or "",
        "support_telegram": shop.get("support_telegram") or "",
        "slogan": shop.get("slogan") or pay.DEFAULT_SLOGAN,
        "pending": pending_pub,
        **_pay_brand_for_user(shop),
    }


def _pay_brand_for_user(shop: dict) -> dict:
    """Global /pay/ labels (admin#1) with per-seller contact override when set."""
    brand = pay_brand_public()
    phone = (shop.get("support_phone") or "").strip() or brand.get("support_phone") or ""
    tg = (shop.get("support_telegram") or "").strip() or brand.get("support_telegram") or ""
    return {
        "welcome_title": brand.get("welcome_title") or "",
        "welcome_body": brand.get("welcome_body") or "",
        "site_top_bar": brand.get("top_bar") or "",
        "site_slogan": brand.get("slogan") or "",
        "site_business_name": brand.get("business_name") or "",
        "support_phone": phone,
        "support_telegram": tg,
    }


def _order_public(order: dict | None) -> dict | None:
    if not order:
        return None
    left = max(0, int(float(order["expires_ts"]) - time.time()))
    paid_ts = order.get("paid_ts")
    return {
        "id": int(order["id"]),
        "username": order.get("username"),
        "admin_id": int(order["admin_id"]),
        "gib": float(order["gib"]),
        "days": int(order["days"]),
        "hours": int(order.get("hours") or 0),
        "duration_h": pay.duration_label(int(order["days"]), int(order.get("hours") or 0)),
        "price_toman": int(order["price_toman"]),
        "price_h": fmt_toman(int(order["price_toman"])),
        "pay_amount": int(order["pay_amount"]),
        "pay_h": fmt_toman(int(order["pay_amount"])),
        "pay_rial_h": fmt_rial(toman_to_rial(int(order["pay_amount"]))),
        "status": order.get("status"),
        "ts": float(order["ts"]),
        "expires_ts": float(order["expires_ts"]),
        "expires_in": left,
        "paid_ts": paid_ts,
        "paid_h": (
            time.strftime("%Y-%m-%d %H:%M", time.localtime(float(paid_ts)))
            if paid_ts
            else ""
        ),
        "detail": order.get("detail") or "",
        "mobile": (order.get("mobile") or "").strip(),
        "display_name": (order.get("display_name") or "").strip(),
        "is_signup": bool(int(order.get("is_signup") or 0)),
    }


def _attach_subscription_url(pub: dict | None, username: str | None = None) -> dict | None:
    """When order is paid, attach panel subscription_url for QR/modal."""
    if not pub:
        return pub
    if str(pub.get("status") or "") != "paid":
        return pub
    uname = (username or pub.get("username") or "").strip()
    if not uname:
        pub["subscription_url"] = ""
        return pub
    try:
        pub["subscription_url"] = pay.fetch_subscription_url(uname)
    except Exception:  # noqa: BLE001
        pub["subscription_url"] = ""
    return pub


PAY_RECEIPT_TTL = 86400
_pay_hits = {}
_pay_hits_lock = threading.Lock()


def pay_request_allowed(ip, operation):
    # Polling already requires a valid receipt and does not use this budget.
    minute = int(time.monotonic() // 60)
    with _pay_hits_lock:
        if len(_pay_hits) >= 4096:
            for key, (window, _) in list(_pay_hits.items()):
                if window != minute:
                    del _pay_hits[key]
        key = (ip, operation)
        if key not in _pay_hits and len(_pay_hits) >= 4096:
            return False
        window, count = _pay_hits.get(key, (minute, 0))
        count = count + 1 if window == minute else 1
        _pay_hits[key] = (minute, count)
        return count <= (30 if operation == "lookup" else 12)


def pay_receipt(order):
    # Bind only immutable fields. Signup user_id changes during fulfillment.
    if not _cfg.get("SESSION_SECRET"):
        raise RuntimeError("payment signing unavailable")
    return _sign("pay-browser-v1:" + json.dumps([
        int(order["id"]), int(order["admin_id"]), str(order["username"]),
        float(order["ts"]), bool(int(order.get("is_signup") or 0))
    ]))


def owns_pay_order(order, cookies):
    if not order or time.time() > float(order["ts"]) + PAY_RECEIPT_TTL:
        return False
    name = f"__Secure-shpay-{order['id']}="
    return any(hmac.compare_digest(part.strip()[len(name):].encode(), pay_receipt(order).encode())
               for part in cookies.split(";") if part.strip().startswith(name))


def pay_lookup_public(username, cookies):
    info = lookup_pay_user(username)
    result = {k: info[k] for k in ("username","plans","has_card")}
    pending = info.get("pending")
    if pending and owns_pay_order(pending, cookies):
        result.update(pending=customer_order(pending), card_number=info["card_number"],
                      card_name=info["card_name"])
    return result


def customer_order(pub):
    return {k:v for k,v in pub.items() if k not in
            ("detail","admin_id","mobile","display_name","receipt","subscription_url")}


def pay_order_status(order, cookies):
    if not owns_pay_order(order, cookies):
        return None
    pub = customer_order(_order_public(order))
    if pub["status"] == "pending":
        with closing(db()) as conn:
            card = pay.get_seller_card(conn, int(order["admin_id"]))
        pub.update(card_number=card.get("card_number") or "",card_name=card.get("card_name") or "")
    # Paying for someone else's renewal is not evidence of subscription ownership.
    if pub["status"] == "paid" and pub["is_signup"]:
        rows = panel_query("SELECT id FROM users WHERE id=? AND admin_id=? AND username=?",
                           [order["user_id"],order["admin_id"],order["username"]])
        if rows:
            _attach_subscription_url(pub, order["username"])
    return pub


@serialized
def create_pay_order_for_user(username: str, plan_id: int, cookies: str = "") -> dict:
    info = lookup_pay_user(username)
    if not info["has_card"]:
        raise ValueError("فروشنده هنوز شماره کارت ثبت نکرده است. بعداً تلاش کنید.")
    if not info["plans"]:
        raise ValueError("پلنی برای خرید تعریف نشده است.")
    plan = next((p for p in info["plans"] if int(p["id"]) == int(plan_id)), None)
    if not plan:
        raise ValueError("پلن انتخاب‌شده معتبر نیست.")
    conn = db()
    try:
        # need full plan row
        rows = pay.list_plans(conn, info["admin_id"], active_only=True)
        full = next((p for p in rows if int(p["id"]) == int(plan_id)), None)
        if not full:
            raise ValueError("پلن پیدا نشد.")
        shop = pay.get_seller_shop(conn, info["admin_id"])
        controls.guard(conn,info["admin_id"],full,DEFAULT_PRICE,PG_PATH)
        conn.execute("BEGIN IMMEDIATE")
        pending = pay.pending_for_username(conn, info["username"])
        if pending and not owns_pay_order(pending, cookies):
            raise ValueError("سفارش باز دارید. از مرورگر قبلی پیگیری کنید. اگر واریز کرده‌اید دوباره پرداخت نکنید.")
        order = pay.create_order(
            conn,
            admin_id=info["admin_id"],
            user_id=info["user_id"],
            username=info["username"],
            plan=full,
            suffix_digits=int(shop.get("pay_suffix_digits") or pay.PAY_SUFFIX_DIGITS),
        )
        card = pay.get_seller_card(conn, info["admin_id"])
        receipt = pay_receipt(order)
        conn.commit()
    finally:
        conn.close()
    pub = _order_public(order)
    assert pub is not None
    pub["receipt"] = receipt
    pub["card_number"] = card.get("card_number") or ""
    pub["card_name"] = card.get("card_name") or ""
    pub["username"] = info["username"]
    pub["plan_id"] = int(full["id"])
    pub["user_count"] = max(1, int(full.get("user_count") or 1))
    return {"ok": True, "order": pub, "message": "سفارش ثبت شد؛ دقیقاً همین مبلغ را واریز کنید."}


def seller_key(aid):
    rows = panel_query("SELECT created_at FROM admins WHERE id=?", [aid])
    if not rows or not _cfg.get("SESSION_SECRET"):
        raise ValueError("فروشنده پیدا نشد.")
    return str(aid) + "-" + _sign(f"shop:v1:{aid}:{rows[0]['created_at']}")[:32]


def resolve_shop(token):
    if token == "":
        return pay.PUBLIC_SIGNUP_ADMIN_ID
    if isinstance(token, str) and re.fullmatch(r"[1-9][0-9]{0,9}-[a-f0-9]{32}", token):
        aid = int(token.split("-")[0])
        if hmac.compare_digest(token, seller_key(aid)) and admin_active(aid):
            return aid
    raise ValueError("لینک فروشگاه معتبر نیست یا فروشنده غیرفعال است.")


def signup_target(aid, plan):
    rows = panel_query("""SELECT a.username, a.permission_overrides, r.permissions,
        r.limits, r.access, g.id AS gid FROM admins a JOIN admin_roles r ON a.role_id=r.id
        JOIN groups g ON lower(g.name)=lower(a.username)
        WHERE a.id=? AND a.status='active' AND g.is_disabled=0""", [aid])
    if len(rows) != 1:
        raise ValueError("گروه فعال فروشنده پیدا نشد.")
    row = rows[0]
    overrides = json.loads(row["permission_overrides"] or "{}") or {}
    allowed = json.loads(row["permissions"])["users"].get("create")
    access = json.loads(row["access"])
    groups = access.get("allowed_group_ids")
    if (not overrides.get("users", {}).get("create", allowed) or access.get("require_template")
            or (groups is not None and row["gid"] not in groups)):
        raise ValueError("این فروشنده مجوز ساخت حساب در گروه خود را ندارد.")
    limits = json.loads(row["limits"])
    devices = int(plan["user_count"])
    size = int(float(plan["gib"]) * pay.GIB)
    ttl = pay.duration_seconds(plan["days"], plan["hours"])
    for value, low, high in ((size, "data_limit_min", "data_limit_max"),
                            (ttl, "expire_min", "expire_max"),
                            (devices, "min_hwid_per_user", "max_hwid_per_user")):
        if value <= 0 or value < (limits.get(low) or 0) or value > (limits.get(high) or value):
            raise ValueError("مشخصات پلن خارج از محدوده مجاز فروشنده است.")
    if limits.get("max_users") is not None:
        count = panel_query("SELECT count(*) AS n FROM users WHERE admin_id=?", [aid])[0]["n"]
        if count >= limits["max_users"]:
            raise ValueError("ظرفیت فروشنده تکمیل است.")
    return row["username"], row["gid"], devices


def deliver_signup(conn, order, fields):
    aid = int(order["admin_id"])
    saved = conn.execute("SELECT * FROM signup_seller WHERE order_id=?", (order["id"],)).fetchone()
    if not saved or seller_key(aid) != saved["seller_key"]:
        raise ValueError("هویت فروشنده نیاز به بررسی دارد.")
    # The claimed order is already counted in held credit.
    controls.guard(conn, aid, {"gib": 0}, DEFAULT_PRICE, PG_PATH)
    name, gid, devices = signup_target(aid, {**order, "user_count": saved["devices"]})
    if gid != saved["group_id"]:
        raise ValueError("گروه فروشنده تغییر کرده است.")
    created = pay.create_panel_user(**fields, group_ids=[gid], hwid_limit=devices)
    uid = int(created["id"])
    if uid <= 0 or created.get("username") != order["username"]:
        raise ValueError("شناسه حساب جدید تأیید نشد.")
    query = urllib.parse.urlencode({"admin_username": name})
    pay._panel_request("PUT", f"/api/user/by-id/{uid}/set_owner?{query}")
    if not panel_query("""SELECT u.id FROM users u JOIN users_groups_association g ON g.user_id=u.id
        WHERE u.id=? AND u.username=? AND u.admin_id=? AND g.groups_id=?""",
        [uid, order["username"], aid, gid]):
        raise ValueError("مالکیت حساب جدید تأیید نشد.")
    return created


def public_signup_catalog(admin_id: int | None = None) -> dict:
    aid = int(admin_id or pay.PUBLIC_SIGNUP_ADMIN_ID)
    if aid < 1:
        aid = pay.PUBLIC_SIGNUP_ADMIN_ID
    conn = db()
    try:
        plans = pay.list_plans(conn, aid, active_only=True)
        shop = pay.get_seller_shop(conn, aid)
        card = pay.get_seller_card(conn, aid)
        conn.commit()
    finally:
        conn.close()
    out_plans = []
    for p in plans:
        out_plans.append(
            {
                "id": int(p["id"]),
                "title": p.get("title") or "",
                "gib": float(p.get("gib") or 0),
                "days": int(p.get("days") or 0),
                "price_toman": int(p.get("price_toman") or 0),
                "price_h": fmt_toman(int(p.get("price_toman") or 0)),
                "hours": int(p.get("hours") or 0),
                "stars": int(p.get("stars") or 0),
                "user_count": max(1, int(p.get("user_count") or 1)),
                "users_h": f"{max(1, int(p.get('user_count') or 1))} کاربره",
                "volume_h": (
                    "نامحدود"
                    if float(p.get("gib") or 0) <= 0
                    else f"{float(p.get('gib') or 0):g} گیگ"
                ),
                "fair_use": bool(int(p.get("fair_use") or 0)),
                "promo": bool(int(p.get("promo") or 0)),
                "description": str(p.get("description") or ""),
            }
        )
    return {
        "admin_id": aid,
        "has_card": bool((card.get("card_number") or "").strip()),
        "card_name": card.get("card_name") or "",
        "business_name": shop.get("business_name") or "",
        "plans": out_plans,
    }


@serialized
def create_pay_signup_order(
    *, mobile: str, name: str, plan_id: int, admin_id: int | None = None
) -> dict:
    """New customer: reserve username = name+digits; create panel user after payment."""
    mob = pay.normalize_mobile(mobile)
    disp = pay.normalize_display_name(name)
    aid = int(admin_id or pay.PUBLIC_SIGNUP_ADMIN_ID)
    conn = db()
    try:
        plans = pay.list_plans(conn, aid, active_only=True)
        full = next((p for p in plans if int(p["id"]) == int(plan_id)), None)
        if not full:
            raise ValueError("پلن انتخاب‌شده معتبر نیست.")
        shop = pay.get_seller_shop(conn, aid)
        card = pay.get_seller_card(conn, aid)
        if not (card.get("card_number") or "").strip():
            raise ValueError("فروشنده هنوز شماره کارت ثبت نکرده است.")
        controls.guard(conn,aid,full,DEFAULT_PRICE,PG_PATH)
        target = signup_target(aid, full) if aid != pay.PUBLIC_SIGNUP_ADMIN_ID else None
        identity = seller_key(aid) if target else None
        username = pay.suggest_username(conn, disp, mob)
        conn.execute("BEGIN IMMEDIATE")
        password = secrets.token_urlsafe(8)
        order = pay.create_order(
            conn,
            admin_id=aid,
            user_id=0,
            username=username,
            plan=full,
            suffix_digits=int(shop.get("pay_suffix_digits") or pay.PAY_SUFFIX_DIGITS),
            mobile=mob,
            display_name=disp,
            is_signup=True,
            signup_password=password,
        )
        if target:
            conn.execute("INSERT INTO signup_seller VALUES(?,?,?,?)",
                         (order["id"], identity, target[1], target[2]))
        receipt = pay_receipt(order)
        conn.commit()
    finally:
        conn.close()
    pub = _order_public(order)
    assert pub is not None
    pub["receipt"] = receipt
    pub["card_number"] = card.get("card_number") or ""
    pub["card_name"] = card.get("card_name") or ""
    pub["plan_id"] = int(full["id"])
    pub["username"] = username
    pub["display_name"] = disp
    pub["mobile"] = mob
    pub["is_signup"] = True
    pub["user_count"] = max(1, int(full.get("user_count") or 1))
    return {
        "ok": True,
        "message": f"نام کاربری «{username}» تا پایان مهلت پرداخت رزرو شد.",
        "username": username,
        "display_name": disp,
        "mobile": mob,
        "order": pub,
    }


SHOP_LISTS = {
    "signup": ("is_signup = 1 AND mobile <> ''", "username"),
    "recent": ("status = 'paid'", "CAST(id AS TEXT)"),
}


def shop_list_payload(admin_id: int, kind: str, page: int, *, hide_id: int = 0) -> dict:
    if kind not in SHOP_LISTS:
        raise ValueError("فهرست نامعتبر است.")
    condition, key = SHOP_LISTS[kind]
    conn = db()
    try:
        if hide_id:
            conn.execute(
                f"INSERT OR IGNORE INTO shop_hidden_item (admin_id, kind, item_key) "
                f"SELECT admin_id, ?, {key} FROM pay_order "
                f"WHERE admin_id = ? AND id = ? AND {condition}",
                (kind, admin_id, hide_id),
            )
        where = (
            f"admin_id = ? AND {condition} AND {key} NOT IN ("
            "SELECT item_key FROM shop_hidden_item WHERE admin_id = ? AND kind = ?)"
        )
        order = "COALESCE(paid_ts, ts) DESC, id DESC"
        if kind == "signup":
            where = f"id IN (SELECT MAX(id) FROM pay_order WHERE {where} GROUP BY username)"
            order = "id DESC"
        args = (admin_id, admin_id, kind)
        count = conn.execute(f"SELECT COUNT(*) FROM pay_order WHERE {where}", args).fetchone()[0]
        pages = max(1, (count + 5) // 6)
        page = max(1, min(page, pages))
        rows = conn.execute(
            f"SELECT * FROM pay_order WHERE {where} ORDER BY {order} LIMIT 6 OFFSET ?",
            (*args, (page - 1) * 6),
        )
        if kind == "signup":
            items = [{k: row[k] for k in ("id", "username", "display_name", "mobile")} for row in rows]
        else:
            items = [_order_public(dict(row)) for row in rows]
        return {"items": items, "page": page, "pages": pages}
    finally:
        conn.close()


def shop_payload(admin_id: int) -> dict:
    conn = db()
    try:
        seller_tok = pay.ensure_seller_sms_token(conn, admin_id)
        shop = pay.get_seller_shop(conn, admin_id)
        plans = pay.list_plans(conn, admin_id, active_only=False)
        pending = pay.list_pending_orders(conn, admin_id, limit=40)
        conn.commit()
    finally:
        conn.close()
    for p in plans:
        p["price_h"] = fmt_toman(int(p["price_toman"]))
        p["active"] = bool(int(p.get("active") or 0))
        p["unlimited"] = float(p.get("gib") or 0) <= 0
        p["volume_h"] = "نامحدود" if p["unlimited"] else f"{float(p['gib']):g} گیگ"
        uc = max(1, int(p.get("user_count") or 1))
        p["user_count"] = uc
        p["users_h"] = f"{uc} کاربره"
        p["fair_use"] = bool(int(p.get("fair_use") or 0))
        p["promo"] = bool(int(p.get("promo") or 0))
        p["hours"] = int(p.get("hours") or 0)
        p["duration_h"] = pay.duration_label(int(p.get("days") or 0), p["hours"])
    pending_pub = []
    for o in pending:
        pub = _order_public(o)
        if pub:
            pending_pub.append(pub)
    sms = sms_settings()
    origin = _public_panel_base()
    webhook = f"{origin}/settle/api/sms?token={seller_tok}"
    # Never expose another admin's token; strip raw token from public shop dict copy
    shop_pub = dict(shop)
    shop_pub.pop("sms_webhook_token", None)
    return {
        "admin_id": admin_id,
        **shop_pub,
        "default_slogan": pay.DEFAULT_SLOGAN,
        "can_unlimited": int(admin_id) == pay.UNLIMITED_ADMIN_ID,
        "plans": plans,
        "pending_orders": pending_pub,
        "pay_url": f"/pay/r/{seller_key(admin_id)}",
        # Always include URL so radio preview works; UI only shows it in auto mode.
        "sms_webhook_url": webhook,
        "sms_webhook_token": seller_tok,
        "sms_enabled": sms.get("sms_enabled") == "1",
        "sms_senders": sms.get("sms_senders") or "B.QMEHRIRAN",
    }


@serialized
def approve_pay_order(order_id: int, *, admin_id: int | None = None) -> dict:
    conn = db()
    try:
        row = pay.get_order(conn, order_id)
        if not row:
            raise ValueError("سفارش پیدا نشد.")
        if admin_id is not None and int(row["admin_id"]) != int(admin_id):
            raise ValueError("این سفارش مال شما نیست.")
        if row.get("status") != "pending":
            raise ValueError("سفارش در انتظار نیست.")
        out = pay.fulfill_order(conn, order_id, signup_handler=deliver_signup,
                                check_owner=check_renewal_owner)
    finally:
        conn.close()
    telegram_notify(
        "تأیید دستی سفارش /pay/\n"
        f"#{order_id} · {out.get('username')} · ادمین #{out.get('admin_id')}\n"
        f"{out.get('detail') or ''}"
    )
    pub = _attach_subscription_url(_order_public(out), out.get("username"))
    return {"ok": True, "message": "سفارش تأیید و شارژ شد.", "order": pub}


@serialized
def reject_pay_order(order_id: int, *, admin_id: int | None = None) -> dict:
    conn = db()
    try:
        out = pay.reject_order(conn, order_id, admin_id=admin_id)
    finally:
        conn.close()
    return {"ok": True, "message": "سفارش رد شد.", "order": _order_public(out)}


@serialized
def request_waive(admin_id: int, user_id: int, reason: str, requested_by: str) -> dict:
    info = build_rows(admin_id)
    hit = next((u for u in info["users"] if int(u["id"]) == int(user_id)), None)
    if not hit:
        raise ValueError("کاربر در دفترچهٔ این ادمین پیدا نشد.")
    if not hit["can_waive"]:
        raise ValueError("درخواست بخشودگی برای این ردیف مجاز نیست.")
    used = int(hit.get("used") or 0)
    conn = db()
    try:
        if used <= 0:
            tr = conn.execute(
                "SELECT last_used FROM user_track WHERE admin_id=? AND user_id=?",
                (admin_id, user_id),
            ).fetchone()
            if tr:
                used = max(0, int(tr["last_used"] or 0))
        row = ledger.create_waive_request(
            conn,
            admin_id=admin_id,
            user_id=user_id,
            username=hit["username"],
            limit_bytes=hit["limit"],
            billed_bytes=hit["billed"],
            toman=hit["toman"],
            reason=reason,
            requested_by=requested_by,
            used_bytes=used,
        )
    finally:
        conn.close()
    used_h = fmt_gib(used) if used else "—"
    telegram_notify(
        "درخواست حذف بدون هزینه\n"
        f"ادمین: {info.get('admin_username')} (#{admin_id})\n"
        f"کاربر: {hit['username']} (id={user_id})\n"
        f"مصرف: {used_h} / سقف {hit.get('limit_h', '—')}\n"
        f"بدهی احتمالی: {hit['toman_h']} ({hit['delta_h']})\n"
        f"درخواست‌کننده: {requested_by}\n"
        f"دلیل: {(reason or '—')[:200]}\n"
        "تا ۴۸ ساعت در /settle/ → درخواست‌های حذف تأیید کنید."
    )
    return {"ok": True, "message": "درخواست ثبت شد؛ مدیر مطلع شد.", "request": row}


@serialized
@serialized
def decide_waive_request(request_id: int, approve: bool) -> dict:
    conn = db()
    try:
        def set_billed(aid: int, uid: int, limit: int) -> None:
            conn.execute(
                "INSERT INTO ledger(admin_id, user_id, billed_bytes) VALUES (?,?,?) "
                "ON CONFLICT(admin_id, user_id) DO UPDATE SET billed_bytes=excluded.billed_bytes",
                (aid, uid, limit),
            )

        conn.execute("BEGIN IMMEDIATE")
        if approve and PG_PATH.is_file():
            pending = conn.execute("SELECT admin_id,user_id,username FROM waive_request WHERE id=?",
                                   (request_id,)).fetchone()
            if pending:
                aid, uid, name = pending
                live = panel_query("SELECT username,created_at FROM users WHERE admin_id=? AND id=?", [aid,uid])
                bound = conn.execute("SELECT born FROM account_state WHERE aid=? AND uid=?", (aid,uid)).fetchone()
                if live and (not bound or live[0]["username"] != name or live[0]["created_at"] != bound[0]):
                    raise ValueError("هویت حساب تغییر کرده است. گزارش را تازه کنید.")
        row = ledger.decide_waive(conn, request_id=request_id, approve=approve, set_billed=set_billed)
        conn.commit()
    finally:
        conn.close()
    st = "تأیید شد — بدهی این یوزر بخشیده شد." if approve else "رد شد — بدهی همچنان حساب می‌شود."
    telegram_notify(
        f"نتیجه درخواست حذف بدون هزینه #{request_id}\n"
        f"کاربر: {row.get('username')} (id={row.get('user_id')})\n"
        f"ادمین #{row.get('admin_id')}\n{st}"
    )
    return {"ok": True, "message": st, "request": row}


def monthly_payload(months: int = 12, admin_id: int | None = None) -> dict:
    conn = db()
    try:
        data = ledger.monthly_sales(conn, months=months, admin_id=admin_id)
    finally:
        conn.close()
    # Enrich admin names
    names = {}
    try:
        for a in panel_query("SELECT id, username FROM admins"):
            names[as_int(a.get("id"))] = a.get("username") or ""
    except Exception:
        names = {}
    for m in data["months"]:
        # Reseller view: operator costs are not their expenses.
        if admin_id is not None:
            m["cost_toman"] = 0
            m["cost_note"] = ""
            m["profit_toman"] = int(m["sales_toman"])
        m["sales_h"] = fmt_toman(int(m["sales_toman"]))
        m["cost_h"] = fmt_toman(int(m["cost_toman"]))
        m["profit_h"] = fmt_toman(int(m["profit_toman"]))
        m["sales_bytes_h"] = fmt_gib(int(m["sales_bytes"]))
        if m.get("unlimited_count"):
            m["sales_bytes_h"] += f' + {m["unlimited_count"]} خرید نامحدود'
        m["waive_h"] = fmt_toman(int(m["waive_toman"]))
        m["cash_h"] = fmt_toman(int(m.get("cash_toman") or 0))
        m["card_h"] = fmt_toman(int(m.get("card_toman") or 0))
        m["other_h"] = fmt_toman(int(m.get("other_toman") or 0))
        m["year_month_fa"] = ledger.ym_label_fa(str(m["year_month"]))
        for ab in m.get("admins") or []:
            ab["username"] = names.get(int(ab["admin_id"]), f"#{ab['admin_id']}")
            ab["sales_h"] = fmt_toman(int(ab["sales_toman"]))
            ab["waive_h"] = fmt_toman(int(ab["waive_toman"]))
            ab["sales_bytes_h"] = fmt_gib(int(ab["sales_bytes"]))
            if ab.get("unlimited_count"):
                ab["sales_bytes_h"] += f' + {ab["unlimited_count"]} خرید نامحدود'
    return data


def ym_to_jalali_label(ym: str) -> str:
    """Label for YYYY-MM (Jalali preferred; legacy Gregorian still accepted)."""
    return ledger.ym_label_fa(ym)


def _gregorian_to_jalali(gy: int, gm: int, gd: int) -> tuple[int, int, int]:
    return ledger.gregorian_to_jalali(gy, gm, gd)


def costs_payload() -> dict:
    conn = db()
    try:
        items = ledger.list_month_costs(conn)
    finally:
        conn.close()
    for it in items:
        it["amount_h"] = fmt_toman(int(it["amount_toman"]))
        it["year_month_fa"] = ledger.ym_label_fa(str(it["year_month"]))
    return {
        "items": items,
        "current_month": ledger.current_jalali_ym(),
    }


def save_cost(year_month: str, amount: int, note: str = "") -> dict:
    conn = db()
    try:
        row = ledger.add_month_cost(conn, year_month, amount, note)
    finally:
        conn.close()
    return {"ok": True, "message": "ردیف هزینه اضافه شد.", "item": row, **costs_payload()}


def edit_cost(item_id: int, *, amount: int | None = None, note: str | None = None, year_month: str | None = None) -> dict:
    conn = db()
    try:
        row = ledger.update_month_cost(
            conn, item_id, amount=amount, note=note, year_month=year_month
        )
    finally:
        conn.close()
    return {"ok": True, "message": "ردیف هزینه ویرایش شد.", "item": row, **costs_payload()}


def remove_cost(item_id: int) -> dict:
    conn = db()
    try:
        ledger.delete_month_cost(conn, item_id)
    finally:
        conn.close()
    return {"ok": True, "message": "ردیف هزینه حذف شد.", **costs_payload()}


def list_admins(*, scope_ids: list[int] | None = None) -> dict:
    scope = set(int(x) for x in scope_ids) if scope_ids is not None else None
    scope_key = (
        "list_admins:" + ",".join(str(x) for x in sorted(scope))
        if scope is not None
        else "list_admins:*"
    )
    cached = _cache_get(scope_key)
    if not PG_PATH.is_file() and isinstance(cached, dict) and "admins" in cached:
        return cached

    # Warm panel user/admin lists once (shared by build_rows queries).
    try:
        if not PG_PATH.is_file():
            _fetch_admins_api()
            _fetch_users_api()
    except Exception:
        pass

    admins = panel_query(
        "SELECT id, username, status, "
        "(SELECT COUNT(*) FROM users u WHERE u.admin_id = admins.id) AS n "
        "FROM admins ORDER BY id"
    )
    amap = agency_map()
    target_aids = [
        as_int(a.get("id"))
        for a in admins
        if as_int(a.get("id")) >= 1 and (scope is None or as_int(a.get("id")) in scope)
    ]
    info_cache: dict[int, dict] = {}
    # Parallel lite summaries — home page was timing out at ~40s serially.
    workers = min(8, max(1, len(target_aids)))
    if target_aids:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=workers) as pool:
            for aid, info in zip(
                target_aids,
                pool.map(lambda i: build_rows(i, with_network=False, lite=True), target_aids),
            ):
                info_cache[aid] = info

    def get_info(aid: int) -> dict:
        if aid not in info_cache:
            info_cache[aid] = build_rows(aid, with_network=False, lite=True)
        return info_cache[aid]

    flat: list[dict] = []
    by_id: dict[int, dict] = {}
    for a in admins:
        aid = as_int(a.get("id"))
        if scope is not None and aid not in scope:
            continue
        info = get_info(aid)
        item = {
            "id": aid,
            "username": a.get("username") or "",
            "status": a.get("status") or "",
            "count": info["count"],
            "delta_h": info["delta_h"],
            "toman_h": info["toman_h"],
            "toman": info["toman"],
            "debt": info["debt"],
            "debt_h": info["debt_h"],
            "total": info["total"],
            "total_h": info["total_h"],
            "recharge": info["recharge"],
            "new": info["new"],
            "has_ledger": info["has_ledger"],
            "days": (info["last"] or {}).get("days"),
            "parent_id": amap.get(aid),
            "is_child": amap.get(aid) is not None,
            "children": [],
        }
        flat.append(item)
        by_id[aid] = item

    roots: list[dict] = []
    for item in flat:
        pid = item.get("parent_id")
        if pid and pid in by_id:
            by_id[pid]["children"].append(item)
        else:
            roots.append(item)

    parent_choices = [
        {"id": r["id"], "username": r["username"]}
        for r in flat
        if not r.get("parent_id") and r["id"] in by_id
    ]

    for root in roots:
        kids = root.get("children") or []
        root["is_parent"] = bool(kids)
        if not kids:
            root["network_total"] = root["total"]
            root["network_total_h"] = root["total_h"]
            root["network_toman"] = root["toman"]
            root["network_toman_h"] = root["toman_h"]
            continue
        # Operator-facing network totals: child volume at senior wholesale price.
        rid = int(root["id"])
        net = network_money(rid, self_info=get_info(rid), info_fn=get_info)
        root["network_total"] = net["total"]
        root["network_total_h"] = net["total_h"]
        root["network_toman"] = net["toman"]
        root["network_toman_h"] = net["toman_h"]

    out = {
        "admins": roots,
        "flat": flat,
        "parent_choices": parent_choices,
        "agency": {str(k): v for k, v in amap.items()},
    }
    _cache_set(scope_key, out)
    return out


def invalidate_admin_list_cache() -> None:
    _panel_cache.pop("users", None)
    for k in list(_panel_cache.keys()):
        if str(k).startswith("list_admins:"):
            _panel_cache.pop(k, None)


@serialized
def do_settle_network(parent_id: int, kind: str, paid: int | None = None) -> dict:
    """Settle parent + all children; remaining debt stays on parent only."""
    if kind not in ("charge", "baseline"):
        raise ValueError("نوع تسویه نامعتبر است.")
    pid = int(parent_id)
    kids = children_of(pid)
    if not kids:
        return do_settle(pid, kind, paid=paid, network=False)
    members = [pid] + kids
    infos = {mid: build_rows(mid, with_network=False) for mid in members}
    parent_price = price_for(pid)
    dues = {
        mid: agency_due_to_operator(infos[mid], parent_price, is_parent=(mid == pid))
        for mid in members
    }
    net_period = sum(p for p, _ in dues.values())
    net_debt = sum(d for _, d in dues.values())
    net_total = net_period + net_debt
    net_delta = sum(int(infos[m]["delta"]) for m in members)

    if kind == "baseline":
        last = None
        for mid in members:
            last = do_settle(mid, "baseline", network=False)
        out = build_rows(pid)
        out["message"] = (
            f"سقف شبکه بدون دریافت ثبت شد ({len(members)} ادمین: مدیر ارشد + {len(kids)} مدیر)."
        )
        out["ok"] = True
        return out

    if net_total <= 0 and (paid is None or int(paid) == 0):
        raise ValueError("مبلغی برای تسویه شبکه نیست (نه دوره و نه بدهی).")
    if paid is None:
        paid_amt = net_total
    else:
        try:
            paid_amt = int(paid)
        except (TypeError, ValueError) as e:
            raise ValueError("مبلغ دریافتی نامعتبر است.") from e
    if paid_amt < 0:
        raise ValueError("مبلغ دریافتی نمی‌تواند منفی باشد.")
    if paid_amt > net_total:
        raise ValueError(
            f"مبلغ دریافتی ({fmt_toman(paid_amt)}) بیشتر از جمع شبکه ({fmt_toman(net_total)}) است."
        )
    debt_after = net_total - paid_amt
    digits = as_int(sms_settings().get("sms_suffix_digits"), 3)
    mod = 10 ** max(1, min(6, digits))
    if paid_amt == unique_pay_amount(net_total, pid, digits) and 0 < debt_after < mod:
        debt_after = 0

    conn = db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        for mid in members:
            info = infos[mid]
            items = [r for r in info["users"] if r["delta"] > 0]
            is_parent = mid == pid
            note = (
                f"تسویه شبکه · دوره {fmt_toman(net_period)} + بدهی {fmt_toman(net_debt)} "
                f"= {fmt_toman(net_total)} · دریافتی {fmt_toman(paid_amt)}"
                + (f" · مانده روی والد {fmt_toman(debt_after)}" if debt_after and is_parent else "")
            )
            due_period, _due_debt = dues[mid]
            if not is_parent:
                note = (
                    f"تسویه شبکه زیر مدیر ارشد #{pid} · حجم دوره به قیمت عمده "
                    f"{fmt_toman(parent_price)}/گیگ = {fmt_toman(due_period)}"
                    f" (خرده‌فروشی مدیر {fmt_toman(int(info['toman']))})"
                )
            conn.execute(
                "INSERT INTO settlement(admin_id, ts, kind, delta_bytes, toman, users, note) "
                "VALUES (?,?,?,?,?,?,?)",
                (
                    mid,
                    time.time(),
                    "charge",
                    int(info["delta"]),
                    paid_amt if is_parent else 0,
                    len(items),
                    note,
                ),
            )
            sid = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
            for r in info["users"]:
                if r["delta"] <= 0:
                    continue
                conn.execute(
                    "INSERT INTO settlement_item(settlement_id, user_id, username, prev_billed, new_limit, delta) "
                    "VALUES (?,?,?,?,?,?)",
                    (sid, r["id"], r["username"], r["billed"], r["limit"], r["delta"]),
                )
                conn.execute(
                    "INSERT INTO ledger(admin_id, user_id, billed_bytes) VALUES (?,?,?) "
                    "ON CONFLICT(admin_id, user_id) DO UPDATE SET billed_bytes=excluded.billed_bytes",
                    (mid, r["id"], r["limit"]),
                )
            # Remaining network debt only on parent; children cleared.
            new_debt = debt_after if is_parent else 0
            conn.execute(
                "INSERT INTO seller(admin_id, price, debt_toman) VALUES(?,?,?) "
                "ON CONFLICT(admin_id) DO UPDATE SET debt_toman=excluded.debt_toman",
                (mid, info["price"], new_debt),
            )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

    out = build_rows(pid)
    if debt_after > 0:
        msg = (
            f"تسویه شبکه ثبت شد: دریافتی {fmt_toman(paid_amt)} از {fmt_toman(net_total)}. "
            f"مانده بدهی روی مدیر ارشد: {fmt_toman(debt_after)}"
        )
    else:
        msg = f"تسویه کامل شبکه ثبت شد: {fmt_toman(paid_amt)} ({len(kids)} مدیر + خودش)"
    out["ok"] = True
    out["message"] = msg
    out["network_settled"] = {
        "members": members,
        "paid": paid_amt,
        "total": net_total,
        "delta": net_delta,
    }
    return out


@serialized
def do_settle(admin_id: int, kind: str, paid: int | None = None, *, network: bool | None = None) -> dict:
    if kind not in ("charge", "baseline"):
        raise ValueError("نوع تسویه نامعتبر است.")
    # پیش‌فرض: اگر زیرمجموعه دارد، تسویه شبکه (طرف‌حساب = ادمین اصلی)
    if network is None:
        network = bool(children_of(admin_id))
    if network and children_of(admin_id):
        return do_settle_network(admin_id, kind, paid=paid)
    if parent_of(admin_id) is not None and network is False:
        # تسویه تکی زیرمجموعه فقط وقتی صریح network=false و اپراتور بخواهد
        pass
    info = build_rows(admin_id, with_network=False)
    debt_before = int(info["debt"])
    period = int(info["toman"])
    total_due = int(info["total"])
    items = [r for r in info["users"] if r["delta"] > 0] if kind == "charge" else list(info["users"])
    delta = info["delta"] if kind == "charge" else 0

    if kind == "baseline":
        paid_amt = 0
        debt_after = debt_before
        note = "سقف فعلی بدون دریافت ثبت شد؛ بدهی قبلی دست نخورده ماند."
        users_n = info["count"]
    else:
        if total_due <= 0 and (paid is None or int(paid) == 0):
            raise ValueError("مبلغی برای تسویه نیست (نه دوره و نه بدهی).")
        if paid is None:
            paid_amt = total_due
        else:
            try:
                paid_amt = int(paid)
            except (TypeError, ValueError) as e:
                raise ValueError("مبلغ دریافتی نامعتبر است.") from e
        if paid_amt < 0:
            raise ValueError("مبلغ دریافتی نمی‌تواند منفی باشد.")
        if paid_amt > total_due:
            raise ValueError(
                f"مبلغ دریافتی ({fmt_toman(paid_amt)}) بیشتر از جمع بدهی ({fmt_toman(total_due)}) است."
            )
        debt_after = total_due - paid_amt
        # مبلغ یکتا معمولاً چند صد تومان کمتر از مجموع است؛ همان مانده را صفر می‌کنیم تا پنل «تسویه» نشان دهد.
        digits = as_int(sms_settings().get("sms_suffix_digits"), 3)
        mod = 10 ** max(1, min(6, digits))
        if paid_amt == unique_pay_amount(total_due, admin_id, digits) and 0 < debt_after < mod:
            debt_after = 0
        if debt_after > 0:
            note = (
                f"دوره {fmt_toman(period)} + بدهی قبلی {fmt_toman(debt_before)} "
                f"= {fmt_toman(total_due)} · دریافتی {fmt_toman(paid_amt)} · "
                f"بدهی باقی‌مانده {fmt_toman(debt_after)}"
            )
        elif debt_before > 0 or paid_amt < total_due:
            note = (
                f"دوره {fmt_toman(period)} + بدهی قبلی {fmt_toman(debt_before)} "
                f"= {fmt_toman(total_due)} · تمام پرداخت شد ({fmt_toman(paid_amt)})"
            )
        else:
            note = f"تسویه کامل دوره: {fmt_toman(period)}"
        users_n = len(items) if info["delta"] > 0 else 0

    conn = db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO settlement(admin_id, ts, kind, delta_bytes, toman, users, note) "
            "VALUES (?,?,?,?,?,?,?)",
            (
                admin_id,
                time.time(),
                kind,
                delta,
                paid_amt if kind == "charge" else 0,
                users_n,
                note,
            ),
        )
        sid = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
        for r in info["users"]:
            uid = r["id"]
            limit = r["limit"]
            prev = r["billed"]
            dlt = r["delta"]
            if kind == "charge" and dlt <= 0:
                continue
            conn.execute(
                "INSERT INTO settlement_item(settlement_id, user_id, username, prev_billed, new_limit, delta) "
                "VALUES (?,?,?,?,?,?)",
                (sid, uid, r["username"], prev, limit, dlt if kind == "charge" else 0),
            )
            conn.execute(
                "INSERT INTO ledger(admin_id, user_id, billed_bytes) VALUES (?,?,?) "
                "ON CONFLICT(admin_id, user_id) DO UPDATE SET billed_bytes=excluded.billed_bytes",
                (admin_id, uid, limit),
            )
        if kind == "charge":
            conn.execute(
                "INSERT INTO seller(admin_id, price, debt_toman) VALUES(?,?,?) "
                "ON CONFLICT(admin_id) DO UPDATE SET debt_toman=excluded.debt_toman",
                (admin_id, info["price"], debt_after),
            )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
    if kind == "baseline":
        msg = f"سقف فعلی بدون دریافت ثبت شد ({info['count']} کاربر). از این به بعد فقط افزایش سقف حساب می‌شود."
    elif debt_after > 0:
        msg = (
            f"تسویه ثبت شد: دریافتی {fmt_toman(paid_amt)} از {fmt_toman(total_due)}. "
            f"بدهی باقی‌مانده: {fmt_toman(debt_after)}"
        )
    else:
        msg = f"تسویه کامل ثبت شد: {fmt_toman(paid_amt)}"
    invalidate_admin_list_cache()
    return {"ok": True, "message": msg, **build_rows(admin_id)}


MANUAL_METHODS = {"cash": "نقدی", "card": "کارت‌به‌کارت"}


def record_manual_sale(
    admin_id: int,
    username: str,
    amount: int,
    method: str,
    note: str = "",
    *,
    conn: sqlite3.Connection | None = None,
) -> dict:
    """Record a cash/card sale as a charge row (0 GB). Never touches ledger/user_track/debt."""
    try:
        aid = int(admin_id)
    except (TypeError, ValueError):
        raise ValueError("ادمین نامعتبر است.") from None
    if aid < 1:
        raise ValueError("ادمین نامعتبر است.")
    try:
        amt = int(amount)
    except (TypeError, ValueError):
        raise ValueError("مبلغ نامعتبر است.") from None
    if amt <= 0 or amt > 10_000_000_000:
        raise ValueError("مبلغ باید بیشتر از صفر باشد.")
    m = (method or "").strip().lower()
    if m not in MANUAL_METHODS:
        raise ValueError("روش پرداخت نامعتبر است.")
    user = " ".join(str(username or "").split())[:64]
    if not user:
        raise ValueError("نام کاربری را بنویسید.")
    extra = " ".join(str(note or "").split())[:200]
    text = f"فروش دستی · {MANUAL_METHODS[m]} · کاربر {user}"
    if extra:
        text += f" · {extra}"
    own = conn is None
    c = conn or db()
    try:
        c.execute(
            "INSERT INTO settlement(admin_id, ts, kind, delta_bytes, toman, users, note, method) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (aid, time.time(), "charge", 0, amt, 1, text, m),
        )
        sid = int(c.execute("SELECT last_insert_rowid()").fetchone()[0])
    finally:
        if own:
            c.close()
    return {"ok": True, "id": sid, "message": f"فروش دستی ثبت شد: {fmt_toman(amt)} ({MANUAL_METHODS[m]}) برای {user}"}


def history_payload(admin_id: int) -> dict:
    conn = db()
    try:
        rows = conn.execute(
            "SELECT id, ts, kind, delta_bytes, toman, users, note, method FROM settlement "
            "WHERE admin_id=? ORDER BY ts DESC LIMIT 40",
            (admin_id,),
        ).fetchall()
        items = []
        changes = ledger.adjustments(conn)
        for row in rows:
            r = ledger.adjusted(row, changes)
            items.append(
                {
                    "id": r["id"],
                    "ts": r["ts"],
                    "kind": r["kind"],
                    "delta_h": fmt_gib(int(r["delta_bytes"])),
                    "toman": int(r["toman"]),
                    "toman_h": fmt_toman(int(r["toman"])),
                    "users": int(r["users"]),
                    "note": r["note"] or "",
                    "method": r["method"] or "",
                }
            )
        return {"admin_id": admin_id, "items": items}
    finally:
        conn.close()


def customer_access(sess):
    aid = sess.get("admin_id")
    if sess.get("role") != "ro" or type(aid) is not int or aid <= 1:
        return False
    mode = _cfg.get("CUSTOMER_PANEL")
    if mode == "all":
        rows = panel_query("""SELECT r.permissions, a.permission_overrides
            FROM admins a JOIN admin_roles r ON r.id=a.role_id
            WHERE a.id=? AND a.status='active'""", [aid])
        if not rows:
            return False
        return customers.permission(rows[0], "read")
    if mode != "1" or aid != 12:
        return False
    born = _cfg.get("CUSTOMER_PILOT_CREATED")
    return bool(born and panel_query(
        "SELECT id FROM admins WHERE id=? AND created_at=? AND status='active'", [12, born]))


def render_tool_page(sess, path):
    """Use the authenticated menu on the standalone tools without loading dashboard JS."""
    owner = sess["role"] == "op"
    if owner:
        items = [("./","مدیران"), ("limits","تسویه و اعتبار مدیران"), ("audit","دفتر موازی و مغایرت‌ها")]
    else:
        items = [("./","داشبورد"), ("./?view=finance","حسابداری")]
        if children_of(sess["admin_id"]):
            items.append(("./?view=team","زیرمجموعه‌ها"))
        items.append(("customers" if customer_access(sess) else "./?view=users","لیست کاربران"))
    items.append(("monthly","فروش ماهانه"))
    if not owner:
        items.append(("shop?view=plans","پلن‌های فروش"))
    items.extend([("manager","مدیریت دستگاه و اعلان‌ها"), ("bots","ربات فروش"),
                  ("shop","فروش به مشتری" if owner else "تنظیمات")])
    if owner:
        items.append(("costs","هزینه و سود"))
    items.append(("waives","حذف بدون هزینه"))
    if owner:
        items.extend([("settings","تنظیمات"), ("docs","مستندات")])
    links = []
    for href, label in items:
        active = ' aria-current="page"' if path == "/"+href else ""
        links.append(f'<a href="{href}"{active}>{label}</a>')
    menu = """<style>
    #toolMenu{position:fixed;inset:0 0 0 auto;width:234px;overflow:auto;background:#0d182a;
      padding:20px 12px;border-left:1px solid #253754;z-index:101;color:#edf4ff;font:14px/1.7 Tahoma,sans-serif}
    #toolMenu a,#toolMenu button,#toolOpen{display:flex;align-items:center;min-height:44px;
      padding:8px 12px;font:inherit;color:#dce8f8;border-radius:11px;text-decoration:none}
    #toolMenu a:hover,#toolMenu a[aria-current]{background:#153b43;color:#68ead4}
    #toolMenu strong{display:flex;align-items:center;justify-content:space-between;color:#62e8d1;padding:8px 12px 16px}
    #toolOpen,#toolMenu button{border:1px solid #314763;background:#14253b;cursor:pointer}
    #toolMenu form{border-top:1px solid #293e59;padding-top:12px;margin:12px 0}
    #toolMenu form button{width:100%;justify-content:center}
    #toolOpen,#toolMenu #toolClose,#toolShade{display:none}
    @media(min-width:1101px){html{padding-right:234px}}
    @media(max-width:1100px){
      #toolMenu{display:none;max-width:85vw}
      #toolOpen,#toolMenu #toolClose{display:flex;gap:9px;margin:0 0 10px}
      #toolMenu[data-open]{display:block}
      #toolMenu[data-open]+#toolShade{display:block;position:fixed;inset:0;background:#030916aa;z-index:100}
    }
    @media print{html{padding:0}#toolOpen,#toolMenu,#toolShade{display:none!important}}
    </style>
    <button id="toolOpen" aria-controls="toolMenu" aria-expanded="false">☰ منوی اصلی</button>
    <aside id="toolMenu" aria-label="منوی اصلی"><strong>تسویه فروش<button id="toolClose" aria-label="بستن منو">×</button></strong>
    """ + "".join(links) + """
    <form method="post" action="logout"><button type="submit">خروج</button></form></aside>
    <div id="toolShade"></div>
    <script>
    (()=>{
      const bar=document.getElementById('toolMenu'),toggle=document.getElementById('toolOpen'),
            close=document.getElementById('toolClose')
      function set(open){
        bar.toggleAttribute('data-open',open)
        toggle.setAttribute('aria-expanded',String(open))
        ;(open?close:toggle).focus({preventScroll:true})
      }
      toggle.onclick=()=>set(true)
      close.onclick=document.getElementById('toolShade').onclick=()=>set(false)
      document.addEventListener('keydown',e=>{if(e.key==='Escape'&&bar.hasAttribute('data-open'))set(false)})
    })()
    </script>"""
    html = Path(__file__).with_name(path[1:]+".html").read_text("utf8")
    return html.replace("</style>", "</style>"+menu, 1).encode("utf8")


def render_app_html(sess: dict) -> bytes:
    """Serve shell with role class before first paint — no admin-menu flash for resellers."""
    role = sess.get("role") or "ro"
    cls = "op" if role == "op" else "ro"
    html = owner_mobile.page(APP_HTML, _sign("install-manifest-v2")) if owner_mobile.owner(sess) else owner_mobile.reseller_page(APP_HTML)
    html = html.replace("</head>", PERFORMANCE_UI + "</head>",1)
    if customer_access(sess):
        html = html.replace('<!--customer-shortcut-->',
            '<a href="customers" style="display:flex;align-items:center;justify-content:center;'
            'gap:10px;min-height:48px;margin:14px 0;background:#ffb357;color:#201709;'
            'font-weight:800;text-decoration:none;border-radius:14px">مدیریت کاربران و دستگاه‌ها ←</a>')
        html = html.replace('id="nav-users" href="./?view=users"', 'id="nav-users" href="customers"')
    return html.replace("<body>", f'<body class="{cls}">', 1).encode("utf-8")


LOGIN_HTML = """<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>تسویه فروش</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 32 32%27%3E%3Crect width=%2732%27 height=%2732%27 rx=%276%27 fill=%27%23155e75%27/%3E%3Cpath d=%27M7 10h18v12H7zM7 14h18%27 fill=%27none%27 stroke=%27white%27 stroke-width=%272%27/%3E%3C/svg%3E">
<style>
@font-face{
  font-family:'IRANYekanX';
  src:url('static/IRANYekanX-Medium.woff2') format('woff2');
  font-weight:500;font-style:normal;font-display:optional;
}
:root { --bg:#0b1220; --card:#152036; --line:#243656; --txt:#e8eef9; --mut:#8aa0c2; }
* { box-sizing:border-box; }
body { margin:0; min-height:100vh; font-family:'IRANYekanX',Tahoma,sans-serif; background:radial-gradient(1200px 500px at 80% -10%, #3b2a14 0%, var(--bg) 55%); color:var(--txt); display:flex; align-items:center; justify-content:center; }
form { width:min(420px,92vw); background:var(--card); border:1px solid var(--line); border-radius:18px; padding:28px 24px 22px; box-shadow:0 20px 50px #0007; }
h1 { margin:0 0 6px; font-size:22px; font-weight:500; }
p { margin:0 0 18px; color:var(--mut); font-size:13px; line-height:1.7; }
label { display:block; font-size:12px; color:var(--mut); margin:12px 0 6px; }
input,button { font-family:inherit; }
input { width:100%; padding:11px 12px; border-radius:10px; border:1px solid var(--line); background:#0d1728; color:var(--txt); font-size:15px; }
button { width:100%; margin-top:18px; padding:12px; border:0; border-radius:11px; background:linear-gradient(180deg,#fbbf24,#d97706); color:#1c1005; font-weight:700; cursor:pointer; }
.err { background:#3f1d2a; color:#fecdd3; padding:8px 10px; border-radius:8px; margin-bottom:12px; font-size:13px; }
</style>
</head>
<body>
<form method="post" action="login">
<h1>تسویه فروش</h1>
<p>سامانه تسویه حساب روتیت</p>
ERR
<label>نام کاربری</label>
<input name="user" autocomplete="username" required>
<label>رمز</label>
<input name="pass" type="password" autocomplete="current-password" required>
<button type="submit">ورود</button>
</form>
</body>
</html>
"""

PERFORMANCE_UI = Path(__file__).with_name("performance.html").read_text("utf8")
APP_HTML = """<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>تسویه فروش</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 32 32%27%3E%3Crect width=%2732%27 height=%2732%27 rx=%276%27 fill=%27%23155e75%27/%3E%3Cpath d=%27M7 10h18v12H7zM7 14h18%27 fill=%27none%27 stroke=%27white%27 stroke-width=%272%27/%3E%3C/svg%3E">
<style>
@font-face{
  font-family:'IRANYekanX';
  src:url('static/IRANYekanX-Medium.woff2') format('woff2');
  font-weight:500;font-style:normal;font-display:optional;
}
:root {
  --bg:#0b1220; --card:#121c2f; --line:#2a3a55; --txt:#e8eef9; --mut:#94a3b8;
  --ok:#34d399; --side:#0e1728; --accent:#c4a574; --accent-dim:#3a3226;
  --pay:#0f2a22; --pay-line:#2d6a56; --pay-txt:#b7ebc7;
}
* { box-sizing:border-box; }
html { -webkit-text-size-adjust:100%; overflow-x:hidden; max-width:100%; }
body { margin:0; font-family:'IRANYekanX',Tahoma,sans-serif; background:var(--bg); color:var(--txt); padding-bottom:env(safe-area-inset-bottom); overflow-x:hidden; max-width:100vw; }
select, textarea { font-family:inherit; }
.shell { display:grid; grid-template-columns:240px 1fr; min-height:100vh; min-width:0; max-width:100%; }
.work { min-width:0; max-width:100%; overflow-x:hidden; }
aside.menu { background:var(--side); border-left:1px solid var(--line); padding:18px 12px; position:relative; height:auto; }
.app-bar {
  display:none; align-items:center; gap:10px; flex-direction:row; flex-wrap:nowrap;
}
.menu-backdrop { display:none; }
.shop-row {
  display:grid; gap:10px 12px; align-items:end;
  grid-template-columns:repeat(auto-fit, minmax(140px, 1fr));
}
.shop-row label.hint { min-width:0; max-width:100%; display:flex; flex-direction:column; gap:6px; margin:0; }
.shop-row label.hint input,
.shop-row label.hint textarea {
  width:100% !important; max-width:100%; min-width:0; box-sizing:border-box; display:block; margin:0 !important;
}
.shop-list-pages { display:flex; align-items:center; flex-wrap:wrap; gap:8px; margin-top:10px; }
.shop-list-pages button, [data-hide] { width:auto; margin:0; }
.shop-row .shop-row-btn { align-self:end; }
.shop-row-card { grid-template-columns:minmax(0, 1.1fr) minmax(0, 1fr); }
td.num { white-space:nowrap; }
.plan-desc { white-space:pre-line; font-size:12px; opacity:.8; margin-top:3px; font-weight:400; }
.fair-badge { display:inline-block; background:#16a34a; color:#fff; font-size:11px; font-weight:700; padding:2px 8px; border-radius:999px; margin-inline-start:6px; vertical-align:middle; white-space:nowrap; }
.promo-badge { display:inline-block; background:linear-gradient(135deg,#f59e0b,#ea580c); color:#1c1917; font-size:11px; font-weight:800; padding:2px 8px; border-radius:999px; margin-inline-start:6px; vertical-align:middle; white-space:nowrap; }
tr.plan-promo-row td { background:linear-gradient(90deg,rgba(245,158,11,.12),transparent); }
.plan.promo { border-color:#f59e0b !important; background:linear-gradient(135deg,rgba(245,158,11,.22),var(--inp)) !important; box-shadow:0 0 0 1px rgba(245,158,11,.35); }
.shop-row-plan {
  grid-template-columns:repeat(2, minmax(0, 1fr));
  align-items:stretch;
}
.shop-row-plan .shop-plan-title,
.shop-row-plan .shop-plan-desc,
.shop-row-plan .shop-plan-opts,
.shop-row-plan .shop-row-btn { grid-column:1 / -1; }
.shop-row-plan textarea,
.shop-row-plan input[type="text"],
.shop-row-plan input[type="number"] {
  background:#0d1728 !important; color:var(--txt) !important;
  border:1px solid var(--line) !important; border-radius:9px; padding:9px 10px;
  font-family:inherit; font-size:15px;
}
.shop-row-plan .shop-plan-opts {
  display:flex; flex-wrap:wrap; gap:12px 18px; align-items:center;
  padding:4px 0;
}
.shop-row-plan .shop-plan-opts label.hint:not([hidden]) {
  display:inline-flex; flex-direction:row; align-items:center; gap:8px;
}
.shop-row-plan .shop-plan-opts label[hidden] { display:none; }
.shop-row-plan .shop-plan-opts input[type="checkbox"] {
  width:18px !important; height:18px; flex:0 0 18px; padding:0; accent-color:var(--acc);
}
@media (max-width:600px) {
  .shop-row-plan .shop-plan-opts { flex-direction:column; align-items:stretch; gap:8px; }
}
.brand { font-weight:800; padding:8px 12px 16px; font-size:16px; line-height:1.35; min-width:0; }
.brand #brand-name, .brand .brand-name {
  display:block; font-weight:800; color:var(--txt);
  overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:100%;
}
.brand #brand-sub, .brand .brand-sub { display:block; color:var(--mut); font-weight:400; font-size:11px; margin-top:4px; }
.mi { display:block; padding:10px 12px; border-radius:10px; color:var(--txt); text-decoration:none; margin-bottom:6px; }
.mi:hover { background:#18263d; }
.mi.active { background:#b45309; color:#fff7ed; }
.icon-btn {
  display:inline-flex; align-items:center; justify-content:center;
  width:40px; height:40px; padding:0; border-radius:10px;
  background:transparent; color:var(--mut); border:1px solid var(--line); cursor:pointer; flex:0 0 auto;
}
.icon-btn:hover { background:#18263d; color:var(--txt); }
.icon-btn svg { width:18px; height:18px; display:block; }
.logout-form { display:inline-flex; margin:0; }
.menu-logout { margin-top:14px; padding-top:12px; border-top:1px solid var(--line); }
.menu-logout .logout-form { width:100%; }
.menu-logout .icon-btn { width:100%; height:42px; gap:8px; font-size:13px; font-weight:700; color:#cbd5e1; }
.menu-logout .icon-btn span { display:inline; }
.st { display:inline-flex; align-items:center; gap:7px; white-space:nowrap; }
.st i {
  width:9px; height:9px; border-radius:50%; flex:0 0 auto;
  background:#64748b; box-shadow:0 0 0 3px rgba(100,116,139,.22);
}
.st .st-t { font-size:12px; color:var(--mut); }
.st-on i { background:#34d399; box-shadow:0 0 0 3px rgba(52,211,153,.22); }
.st-on .st-t { color:#a7f3d0; }
.st-off i { background:#f87171; box-shadow:0 0 0 3px rgba(248,113,113,.22); }
.st-off .st-t { color:#fecaca; }
.st-exp i { background:#fbbf24; box-shadow:0 0 0 3px rgba(251,191,36,.22); }
.st-exp .st-t { color:#fde68a; }
.st-lim i { background:#60a5fa; box-shadow:0 0 0 3px rgba(96,165,250,.22); }
.st-lim .st-t { color:#bfdbfe; }
.st-hold i { background:#a78bfa; box-shadow:0 0 0 3px rgba(167,139,250,.22); }
.st-hold .st-t { color:#ddd6fe; }
.st-del i { background:#94a3b8; box-shadow:0 0 0 3px rgba(148,163,184,.22); }
.st-unk i { background:#64748b; }
header { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; padding:16px 22px; border-bottom:1px solid var(--line); background:var(--bg); flex-wrap:wrap; position:static; }
.actions { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
/* موبایل display:flex روی label را از [hidden] قوی‌تر می‌کند — بدون این، فیلد قیمت حساب خودِ ارشد دیده می‌شود */
[hidden] { display: none !important; }
h1 { margin:0; font-size:18px; }
.sub { color:var(--mut); font-size:12px; margin-top:3px; }
.flash { margin:12px 16px 0; padding:10px 14px; border-radius:12px; font-size:13px; display:none; }
.flash.on { display:block; }
.flash.ok { background:#064e3b; color:#a7f3d0; }
.flash.err { background:#3f1d2a; color:#fecdd3; }
.flash.warn { background:#3f2a12; color:#fdba74; }
.pad { padding:16px; display:grid; gap:16px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:16px; padding:16px 18px; }
h2 { margin:0 0 10px; font-size:15px; }
.hint { color:var(--mut); font-size:12px; line-height:1.7; }
input { padding:9px 10px; border-radius:9px; border:1px solid var(--line); background:#0d1728; color:var(--txt); font-family:inherit; font-size:16px; }
button { border:0; border-radius:9px; padding:9px 12px; cursor:pointer; font-weight:700; font-family:inherit; font-size:14px; }
.btn { background:#b45309; color:#fff7ed; }
.ghost { background:transparent; color:var(--mut); border:1px solid var(--line); }
.danger { background:#7f1d1d; color:#fecaca; }
.kpi { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; min-width:0; }
.kpi div { background:#0d1728; border:1px solid var(--line); border-radius:12px; padding:12px; min-width:0; overflow:hidden; }
.kpi b { display:block; font-size:18px; margin-top:4px; overflow-wrap:anywhere; word-break:break-word; }
.kpi .hi { border-color:#5b4a32; background:var(--accent-dim); }
.item { display:flex; justify-content:space-between; gap:12px; align-items:flex-start; padding:12px 0; border-bottom:1px solid #1c2a44; text-decoration:none; color:inherit; min-width:0; }
.item:last-child { border:0; }
.item .item-side { text-align:left; flex:0 0 auto; max-width:42%; }
.item .item-side b { font-size:13px; font-weight:600; color:var(--mut); }
.item .item-side .mut { font-size:11px; margin-top:2px; }
.item .mut { font-size:10px; line-height:1.5; letter-spacing:-0.01em; }
.agency-block { border:1px solid var(--line); border-radius:14px; padding:10px 12px; margin-bottom:12px; background:#0d1728; min-width:0; }
.agency-block > .item { border-bottom:0; padding-bottom:8px; }
.agency-kids { margin:4px 8px 0 0; padding:8px 10px; border-right:3px solid var(--accent); background:#121c2f; border-radius:10px; }
.agency-kids .item { padding:10px 0; }
.agency-meta { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-top:8px; }
.agency-meta select { max-width:220px; font-size:13px; }
.pill.agency { background:var(--accent-dim); color:var(--accent); }
.pill.child { background:#1e293b; color:#cbd5e1; }
.net-card { border-color:#3a4558; background:#101827; }
.rank-card {
  display:none;
  position:relative;
  overflow:hidden;
  background:linear-gradient(145deg, #151c2a 0%, #121c2f 60%, #0e1728 100%);
  border:1px solid #3a4558;
  border-radius:16px;
  padding:16px 18px;
  margin-bottom:4px;
}
.rank-card.on { display:block; }
.rank-card::before {
  content:"";
  position:absolute; inset:0 auto 0 0; width:3px;
  background:linear-gradient(180deg, var(--accent), #5b4a32);
}
.rank-eyebrow {
  font-size:11px; letter-spacing:.04em; color:var(--accent);
  margin:0 0 10px; font-weight:700;
}
.rank-tree { display:flex; flex-direction:column; gap:0; }
.rank-node {
  display:flex; align-items:center; gap:12px;
  padding:10px 12px; border-radius:12px;
  background:#0d1728cc; border:1px solid var(--line); min-width:0;
}
.rank-node.senior {
  border-color:#5b4a32;
  background:linear-gradient(90deg, var(--accent-dim), #0d1728cc);
}
.rank-node.you { border-style:dashed; }
.rank-avatar {
  width:42px; height:42px; border-radius:12px; flex:0 0 auto;
  display:grid; place-items:center;
  font-weight:800; font-size:15px; color:#f5efe6;
  background:linear-gradient(145deg, #8a7350, #5b4a32);
  border:1px solid #c4a57466;
}
.rank-node.you .rank-avatar {
  background:linear-gradient(145deg, #334155, #1e293b);
  border-color:#64748b88; color:#e2e8f0;
}
.rank-meta { min-width:0; flex:1; }
.rank-meta b { display:block; font-size:15px; word-break:break-word; }
.rank-meta span { display:block; color:var(--mut); font-size:11px; margin-top:3px; }
.rank-badge {
  font-size:11px; padding:4px 10px; border-radius:999px; white-space:nowrap;
  background:var(--accent-dim); color:var(--accent); border:1px solid #5b4a32;
}
.rank-node.you .rank-badge { background:#1e293b; color:#cbd5e1; border-color:#334155; }
.rank-link {
  width:2px; height:14px; margin:2px 32px 2px auto;
  background:linear-gradient(180deg, var(--accent), #475569);
  border-radius:2px; opacity:.85;
}
.rank-foot {
  margin:12px 0 0; color:var(--mut); font-size:12px; line-height:1.7;
}
.rank-foot b { color:var(--accent); font-weight:700; }
.brand .rank-mini {
  display:none; margin-top:8px; padding:8px 10px; border-radius:10px;
  background:var(--accent-dim); border:1px solid #5b4a32; font-size:11px; line-height:1.55;
  color:var(--accent); font-weight:400;
}
body.ro.child .brand .rank-mini,
body.ro.parent .brand .rank-mini { display:block; }
.brand .rank-mini b { color:#f5efe6; font-weight:700; }
.pill { font-size:11px; padding:2px 8px; border-radius:999px; white-space:nowrap; }
.new { background:#1e3a8a; color:#bfdbfe; }
.recharge { background:#7c2d12; color:#fed7aa; }
.unchanged { background:#1e293b; color:#94a3b8; }
.mut { color:var(--mut); }
.empty { color:var(--mut); padding:24px 8px; text-align:center; }
table { width:100%; border-collapse:collapse; font-size:13px; }
th, td { border-bottom:1px solid #1c2a44; padding:8px 6px; text-align:right; }
th { color:var(--mut); font-weight:700; }
.num { font-variant-numeric:tabular-nums; white-space:nowrap; }
.table-wrap { overflow-x:auto; -webkit-overflow-scrolling:touch; margin:0; max-width:100%; }
.table-wrap table { min-width:0; width:100%; }
@media (max-width:720px) {
  .table-wrap { overflow-x:auto; -webkit-overflow-scrolling:touch; }
  .table-wrap table { font-size:12px; }
  /* جدول کاربران: اسکرول افقی به‌جای فشردن ستون‌ها */
  .table-wrap.users-mobile table { min-width:640px; }
  .table-wrap.users-mobile th,
  .table-wrap.users-mobile td { white-space:nowrap; padding:8px 10px; }
  .table-wrap.users-mobile .num { white-space:nowrap; overflow-wrap:normal; }
  .table-wrap.hist-mobile table { min-width:480px; }
  .table-wrap.hist-mobile th:nth-child(3),
  .table-wrap.hist-mobile td:nth-child(3),
  .table-wrap.hist-mobile th:nth-child(5),
  .table-wrap.hist-mobile td:nth-child(5) { display:none; }
}
.docs { padding:20px 28px 48px; max-width:900px; line-height:1.85; }
.docs h2 { font-size:17px; margin:28px 0 10px; padding-top:8px; border-top:1px solid var(--line); }
.docs p, .docs li { color:#dbe4f3; font-size:14px; }
.docs ul { padding-right:20px; }
.callout { background:var(--accent-dim); border:1px solid #5b4a32; border-radius:14px; padding:14px 16px; }
/* امن: منوی اپراتور پیش‌فرض مخفی — فقط body.op (از سرور) نشان می‌دهد؛ بدون فلش برای reseller */
.op-only { display: none !important; }
body.op a.mi.op-only { display: block !important; }
body.op button.op-only,
body.op a.btn.op-only,
body.op a.ghost.op-only { display: inline-block !important; }
body.op label.op-only { display: inline-flex !important; align-items: center; gap: 8px; }
body.op section.op-only,
body.op article.op-only,
body.op div.op-only,
body.op .card.op-only { display: block !important; }
body.op .agency-meta.op-only { display: flex !important; }
body.op .actions .op-only { display: inline-block !important; }
body.ro .op-only { display: none !important; }
body:not(.ro) .ro-only { display: none !important; }
.pay-box { display:none; background:var(--pay); border:1px solid var(--pay-line); border-radius:12px; padding:12px 14px; margin-bottom:8px; }
body.ro .pay-box.on { display:block; }
.pay-box .label { color:var(--pay-txt); font-size:11px; font-weight:700; }
.pay-box .pay-amts { display:flex; flex-wrap:wrap; align-items:baseline; gap:6px 14px; margin-top:4px; min-width:0; }
.pay-box .amt { font-size:18px; font-weight:800; margin:0; letter-spacing:-0.02em; color:#ecfdf5; overflow-wrap:anywhere; }
.pay-box .amt-rial { display:inline !important; font-size:14px; font-weight:600; margin:0; color:#a7f3d0; line-height:1.3; opacity:.9; overflow-wrap:anywhere; }
.pay-box .hint { margin-top:6px; color:#86efac; font-size:11px; line-height:1.5; }
#pay-box { text-align:center; padding:18px 12px; margin-bottom:16px }
#pay-box .pay-amts { justify-content:center }
#pay-box .amt-rial { font-size:clamp(22px,5vw,29px); color:#ecfff8; font-weight:800 }
#pay-box .hint { font-size:13px; line-height:2 }
#pay-hint strong { color:#ff8282; font-size:1.28em; font-weight:900 }
#pay-card { margin:12px auto 0; border-top:1px solid #347260; padding-top:12px; font-size:clamp(13px,3.8vw,16px) }
#pay-card-number { white-space:nowrap; font-weight:700 }
body.overview #page-admin>.pad>:not(#overview),
body.overview #page-admin>header .actions,
body.ro #nav-waives,
body.user-list #page-admin>.pad>:not(#user-panel),
body.own-finance #user-panel,
body.plans #page-shop>.pad>section:not(.plan-panel),
body.ro:not(.plans) #page-shop .plan-panel,
#overview[hidden],#finance-links[hidden],#nav-team[hidden],#nav-detail[hidden],#network-box[hidden],#kpi[hidden]{display:none!important}
#overview{width:100%;min-width:0;max-width:1060px;margin-inline:auto}
.overview-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,210px),1fr));gap:14px}
.overview-grid article,.rules{padding:20px;border:1px solid #293d59;border-radius:18px;background:#111e31;line-height:1.9}
.overview-grid article:first-child{background:linear-gradient(125deg,#113936,#112333);border-color:#23635d}
.overview-grid span,.rules p{color:#b4c6df;font-size:14px}
.overview-grid b{display:block;font-size:clamp(20px,3vw,26px);margin-top:8px;overflow-wrap:anywhere}
.rules{margin:18px 0}
.rules h2{margin:0;font-size:17px}
.rules section{border-top:1px solid #293d59;padding-top:16px;margin-top:16px}
.rules p{margin:6px 0;line-height:2}
.rules progress{display:block;width:100%;height:9px;accent-color:#36d4bd;margin:14px 0}
.rules .warning{color:#ffbd88}
.account-link,#finance-links a{display:inline-block;padding:11px 16px;border-radius:12px;background:#16334a;color:#a6f6ec;text-decoration:none}
#finance-links{margin-bottom:16px}
#finance-links a,.waive-btn{display:block;width:100%;box-sizing:border-box;text-align:center}
@media(max-width:500px){.overview-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.overview-grid article:first-child{grid-column:1/-1}.overview-grid article,.rules{padding:14px}.overview-grid b{font-size:18px}.overview-grid article:first-child b{font-size:24px}}
#pay-card-copy { color:inherit; font-weight:700; cursor:pointer; }
.ok-box { display:none; background:#0f2a22; border:1px solid var(--pay-line); color:#a7f3d0; border-radius:14px; padding:14px 16px; margin-bottom:8px; line-height:1.8; font-size:14px; }
.ok-box.on { display:block; }
.ok-box b { color:#ecfdf5; }
.kpi .ok { border-color:var(--pay-line); background:#0f2a22; }
.ghost { color:#cbd5e1; border-color:#334155; }
.btn { background:#8a7350; color:#f5efe6; }
.mi.active { background:#5b4a32; color:#f5efe6; }
@media (max-width:1100px) {
  .shell { grid-template-columns:1fr; width:100%; }
  .app-bar {
    display:flex !important; flex-direction:row !important; flex-wrap:nowrap !important;
    align-items:center; justify-content:space-between; gap:10px;
    position:sticky; top:0; z-index:40;
    padding:10px 12px;
    padding-top:max(10px, env(safe-area-inset-top, 0px));
    background:var(--side); border-bottom:1px solid var(--line);
  }
  .app-bar .brand {
    padding:0; flex:1 1 auto; min-width:0; max-width:none; font-size:14px; margin:0;
    text-align:right;
  }
  .app-bar .brand-sub { display:block !important; font-size:10px; margin-top:2px; }
  .app-bar .rank-mini { display:none !important; }
  .app-bar .icon-btn { flex:0 0 auto; }
  .menu-backdrop {
    display:none; position:fixed; inset:0; z-index:50;
    background:rgba(2,6,23,.55); backdrop-filter:blur(2px);
  }
  .menu-backdrop.on { display:block; }
  aside.menu {
    position:fixed; top:0; right:0; bottom:0; z-index:60;
    width:min(300px, 86vw); max-width:100%;
    display:flex; flex-direction:column; align-items:stretch; gap:4px;
    padding:18px 14px; padding-top:max(18px, env(safe-area-inset-top, 0px));
    border:0; border-left:1px solid var(--line);
    overflow-x:hidden; overflow-y:auto; -webkit-overflow-scrolling:touch;
    transform:translateX(105%); transition:transform .22s ease;
    box-shadow:-12px 0 40px rgba(0,0,0,.35);
  }
  aside.menu.open { transform:translateX(0); }
  aside.menu .brand { display:none; }
  aside.menu .mi {
    margin:0; padding:12px 14px; font-size:14px; white-space:nowrap;
    width:100%; background:#152036; border:1px solid var(--line);
  }
  .menu-logout { margin-top:auto; }
  body.menu-open { overflow:hidden; }
  /* خروج در app-bar هست؛ از هدر صفحات تکرار نشود */
  .work header .logout-form { display:none !important; }
  .kpi { grid-template-columns:1fr 1fr; }
  body.ro aside.menu #nav-waives { display:none; }
}
@media (max-width:720px) {
  .work header {
    flex-direction:column; align-items:stretch; padding:10px 12px; gap:8px; max-width:100%;
  }
  .work header > div:first-child { min-width:0; max-width:100%; }
  .shop-row, .shop-row-card { grid-template-columns:1fr 1fr; }
  .shop-row-plan { grid-template-columns:1fr; }
  .shop-row-card label.hint { grid-column:1 / -1; }
  .shop-row-plan .shop-plan-opts { flex-direction:column; align-items:flex-start; }
  .card { overflow-x:clip; }
  h1 { font-size:15px; line-height:1.4; word-break:break-word; overflow-wrap:anywhere; }
  .sub { font-size:11px; line-height:1.55; display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical; overflow:hidden; }
  .actions {
    width:100%; max-width:100%; gap:8px; display:grid;
    grid-template-columns:1fr 1fr; align-items:stretch;
  }
  .actions .ghost, .actions .btn, .actions a.ghost, .actions form {
    flex:none; width:100%; min-width:0; margin:0;
  }
  .actions form.logout-form { width:auto; justify-self:start; }
  .actions .icon-btn.logout-btn { width:40px; height:40px; min-height:40px; padding:0; }
  .actions form { display:contents; }
  .actions form.logout-form { display:inline-flex; }
  .actions form button { width:100%; }
  .actions button, .actions a.ghost {
    width:100%; text-align:center; min-height:40px; padding:8px 10px; font-size:13px;
  }
  .actions label.hint {
    grid-column:1 / -1; display:flex; align-items:center; justify-content:space-between;
    gap:8px; margin:0; min-width:0;
  }
  .actions label.hint input { flex:1; width:auto !important; min-width:0; max-width:none; }
  body.ro .actions { grid-template-columns:1fr 1fr; }
  body.overview #page-admin>.pad { padding-inline:6px; grid-template-columns:minmax(0,1fr); }
  .pad { padding:10px; gap:10px; max-width:100%; min-width:0; }
  .card { padding:12px; border-radius:12px; max-width:100%; min-width:0; overflow:visible; }
  .card .table-wrap { margin-inline:-4px; padding-bottom:4px; }
  .kpi, #network-kpi, #kpi {
    grid-template-columns:1fr !important; gap:8px; width:100%;
  }
  body.ro .kpi div:nth-child(4) { display:none; }
  .kpi div { padding:10px 12px; }
  .kpi b { font-size:15px; }
  .kpi .mut { font-size:11px; }
  .item { flex-direction:column; gap:4px; padding:10px 0; }
  .item > div { min-width:0; max-width:100%; }
  .item .item-side {
    max-width:100%; width:100%; text-align:right;
    display:flex; justify-content:flex-start; align-items:baseline; gap:8px;
  }
  .item .item-side b { font-size:12px; }
  .item .mut { font-size:9.5px; line-height:1.45; }
  .item b { overflow-wrap:anywhere; }
  .flash { margin:8px 10px 0; font-size:12px; }
  .docs { padding:14px 16px 40px; }
  .table-wrap { max-width:100%; }
  th, td { padding:8px 8px; }
  .agency-block { padding:8px; margin-bottom:8px; border-radius:12px; }
  .agency-kids { margin:2px 0 0; padding:6px 8px; }
  .agency-meta { width:100%; }
  .agency-meta select { max-width:none; flex:1 1 140px; min-width:0; }
  .net-card { padding:12px; }
  .net-card h2 { font-size:14px; margin-bottom:8px; color:var(--accent); }
  .pay-box { padding:12px; border-radius:12px; max-width:100%; }
  .pay-box .amt { font-size:17px; }
  .pay-box .amt-rial { font-size:13px; }
  .pay-box .hint { font-size:11px; margin-top:6px; }
  .pill { font-size:10px; padding:2px 6px; }
  .rank-card { padding:12px; border-radius:14px; max-width:100%; }
  .rank-node { padding:9px 10px; gap:10px; }
  .rank-avatar { width:36px; height:36px; font-size:13px; border-radius:10px; }
  .rank-meta b { font-size:14px; }
  .rank-link { margin-right:27px; }
  .rank-badge { font-size:10px; padding:3px 8px; }
  .st .st-t { font-size:11px; }
}
@media (max-width:420px) {
  .actions { grid-template-columns:1fr; }
}
@media (max-width: 720px) {
  .shell:has(#page-waives:not([hidden])) {grid-template-columns:minmax(0,1fr);grid-template-rows:auto 1fr;align-content:start}
  #page-waives > header { min-height: 0; padding-block: 12px; }
  #waives-box table, #waives-box tbody { display: block; width: 100%; }
  #waives-box thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
  #waives-box tr { display: grid; border: 1px solid #293a52; border-radius: 12px; margin-block: 8px; padding: 6px 10px; }
  #waives-box td { display: block; min-width: 0; padding: 7px 0; white-space: normal; overflow-wrap: anywhere; text-align: start; }
  #waives-box td::before { content: attr(data-label); display: block; color: #a0b2c9; font-size: 12px; margin-block-end: 2px; }
  #waives-box td:last-child { border-bottom: 0; }
}
@media(max-width:850px){
.plan-panel,#shop-plans{min-width:0;max-width:100%}
#shop-plans table,#shop-plans tbody{display:block;width:100%;min-width:0}
#shop-plans thead{display:none}
#shop-plans tr{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;padding:12px;margin:10px 0;border:1px solid #29415b;border-radius:14px;background:#0d192a}
#shop-plans tr td{display:block;min-width:0;text-align:start;padding:0;white-space:normal!important;overflow-wrap:anywhere;border:0;font-size:13px;background:transparent}
#shop-plans td:first-child,#shop-plans td:last-child{grid-column:1/-1}
#shop-plans td:first-child{font-weight:bold;font-size:15px}
#shop-plans td::before{display:block;font-size:11px;color:#99b2ce;margin-bottom:3px}
#shop-plans td:nth-child(2)::before{content:'حجم (گیگ)'}
#shop-plans td:nth-child(3)::before{content:'روز / ساعت'}
#shop-plans td:nth-child(4)::before{content:'تعداد دستگاه'}
#shop-plans td:nth-child(5)::before{content:'قیمت (تومان)'}
#shop-plans td:nth-child(6)::before{content:'وضعیت'}
#shop-plans td:nth-child(7)::before{content:'حجم منصفانه'}
#shop-plans td:nth-child(8)::before{content:'فروش ویژه'}
#shop-plans td:last-child{display:flex;gap:6px}
#shop-plans button{flex:1;min-width:0;padding:6px 2px;font-size:13px;min-height:42px}
#shop-plans .shop-edit{color:#56e2cc;background:#123737}
#shop-plans input:not([type=checkbox]),#shop-plans textarea{min-width:0!important;width:100%!important;box-sizing:border-box;padding:7px;margin:2px 0;font-size:16px}
#shop-plans input.pe-days,#shop-plans input.pe-hours{width:46%!important}
}
</style>
</head>
<body>
<div class="shell">
<header class="app-bar" id="app-bar">
  <button type="button" class="icon-btn" id="menu-toggle" aria-label="منو" title="منو">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>
  </button>
  <div class="brand">
    <span class="brand-name" id="brand-name">تسویه فروش</span>
    <span class="brand-sub" id="brand-sub">تسویه فروش</span>
    <div class="rank-mini" id="brand-rank"></div>
  </div>
  <form class="logout-form" method="post" action="logout">
    <button class="icon-btn logout-btn" type="submit" title="خروج" aria-label="خروج">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 6H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4"/><path d="M14 16l4-4-4-4"/><path d="M18 12H9"/></svg>
    </button>
  </form>
</header>
<aside class="menu" id="side-menu">
  <div class="brand side-brand">
    <span class="brand-name" id="side-brand-name">تسویه فروش</span>
    <span class="brand-sub" id="side-brand-sub">تسویه فروش</span>
    <div class="rank-mini" id="side-brand-rank"></div>
  </div>
  <a class="mi" id="nav-home" href=".">ادمین‌ها</a>
  <a class="mi" id="nav-detail" hidden>حسابداری</a>
  <a class="mi" id="nav-team" href="./?view=team" hidden>زیرمجموعه‌ها</a>
  <a class="mi op-only" href="limits">تسویه و اعتبار مدیران</a>
  <a class="mi op-only" href="audit">دفتر موازی و مغایرت‌ها</a>
  <a class="mi ro-only" id="nav-users" href="./?view=users">لیست کاربران</a>
  <a class="mi" id="nav-monthly" href="monthly">فروش ماهانه</a>
  <a class="mi ro-only" id="nav-plans" href="shop?view=plans">پلن‌های فروش</a>
  <a class="mi" href="manager">مدیریت دستگاه و اعلان‌ها</a>
  <a class="mi" href="bots">ربات فروش</a>
  <a class="mi" id="nav-shop" href="shop">فروش به مشتری</a>
  <a class="mi op-only" id="nav-costs" href="costs">هزینه و سود</a>
  <a class="mi" id="nav-waives" href="waives">حذف بدون هزینه</a>
  <a class="mi op-only" id="nav-settings" href="settings">تنظیمات</a>
  <a class="mi op-only" id="nav-docs" href="docs">مستندات</a>
  <div class="menu-logout">
    <form class="logout-form" method="post" action="logout">
      <button class="icon-btn logout-btn" type="submit" title="خروج" aria-label="خروج">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 6H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4"/><path d="M14 16l4-4-4-4"/><path d="M18 12H9"/></svg>
        <span>خروج</span>
      </button>
    </form>
  </div>
</aside>
<div class="menu-backdrop" id="menu-backdrop" hidden></div>
<div class="work">
<div id="flash" class="flash"></div>

<div id="page-home">
<header>
  <div>
    <h1 id="home-title">ادمین‌های پنل</h1>
    <div class="sub" id="home-sub">هر ادمین PasarGuard یک فروشنده است. مبلغ = افزایش سقف از آخرین تسویه × قیمت هر گیگ. مدیران با مدیر ارشد تسویه می‌کنند؛ شما فقط با مدیر ارشد.</div>
  </div>
  <div class="actions">
    <form class="logout-form" method="post" action="logout">
      <button class="icon-btn logout-btn" type="submit" title="خروج" aria-label="خروج">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 6H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4"/><path d="M14 16l4-4-4-4"/><path d="M18 12H9"/></svg>
      </button>
    </form>
  </div>
</header>
<div class="pad"><section class="card" id="admins"><div class="empty" id="admins-loading">در حال بارگذاری ادمین‌ها…</div></section></div>
</div>

<div id="page-admin" hidden>
<header>
  <div>
    <h1 id="admin-title">فروشنده</h1>
    <div class="sub" id="admin-sub"></div>
  </div>
  <div class="actions">
    <label class="hint price-edit" id="price-wrap" hidden>تومان / گیگ <input id="price" type="number" min="1" step="1" style="width:110px"></label>
    <button class="ghost price-edit" id="save-price" type="button" hidden>ذخیره قیمت</button>
    <button class="ghost" id="report-copy" type="button">کپی گزارش فروش</button>
    <button class="ghost" id="report-dl" type="button">دانلود گزارش</button>
    <button class="ghost op-only" id="baseline" type="button">بدون دریافت ثبت کن</button>
    <label class="hint op-only">دریافتی (تومان) <input id="paid" type="number" min="0" step="1000" style="width:130px" title="اگر کمتر از مجموع بدهی بزنید، مانده بدهی می‌ماند"></label>
    <button class="btn op-only" id="charge" type="button">ثبت تسویه</button>
    <a class="ghost op-only" href="." style="text-decoration:none;display:inline-block;padding:9px 12px">بازگشت</a>
    <a class="ghost ro-only" id="back-network" href="./?view=team" style="text-decoration:none;display:none;padding:9px 12px">بازگشت</a>
    <form class="logout-form" method="post" action="logout">
      <button class="icon-btn logout-btn" type="submit" title="خروج" aria-label="خروج">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 6H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4"/><path d="M14 16l4-4-4-4"/><path d="M18 12H9"/></svg>
      </button>
    </form>
  </div>
</header>
<div class="pad">
  <section id="overview" hidden>
    <div class="overview-grid" id="metrics"></div>
    <!--customer-shortcut-->
    <section class="rules">
      <h2>شرایط فروش و تسویه</h2>
      <div id="rule-content"></div>
    </section>
    <a class="account-link" href="./?view=finance">مشاهدهٔ حساب و اطلاعات واریز ←</a>
  </section>
  <div id="finance-links" hidden><a href="waives">حذف بدون هزینه</a></div>
  <section class="rank-card" id="rank-card" aria-label="سلسله‌مراتب نمایندگی">
    <div class="rank-eyebrow">سلسله‌مراتب نمایندگی</div>
    <div class="rank-tree" id="rank-tree"></div>
    <p class="rank-foot" id="rank-foot"></p>
  </section>
  <div class="pay-box" id="pay-box">
    <div class="label">مبلغ دقیق کارت‌به‌کارت</div>
    <div class="pay-amts">

      <div class="amt-rial" id="pay-rial">—</div>
    </div>
    <div class="hint" id="pay-hint">لطفا <strong>دقیقا</strong> مبلغ درج شده را واریز بفرمایید تا خودکار ثبت شود</div>
  <div id="pay-card" hidden>
    شماره کارت
    <bdi dir="ltr" id="pay-card-number"></bdi>
    <span aria-hidden="true">|</span>
    <a href="#" id="pay-card-copy" aria-label="کپی شماره کارت">کپی</a>
  </div>
  </div>
  <div class="ok-box" id="ok-box"></div>
  <div class="kpi" id="kpi"></div>
  <section class="card net-card" id="network-box" hidden>
    <h2>ریز حساب</h2>
    <div id="own-summary" class="kpi"></div>
    <div class="kpi" id="network-kpi" style="margin-top:10px"></div>
    <div id="network-members" style="margin-top:12px"></div>
  </section>
  <section class="card" id="user-panel">
    <div id="banner"></div>
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:8px">
      <h2 style="margin:0">کاربران این دوره</h2>
      <label class="hint" style="display:flex;align-items:center;gap:6px;cursor:pointer">
        <input type="checkbox" id="only-delta" checked> فقط جدید و شارژ مجدد
      </label>
    </div>
    <div id="utable"></div>
  </section>
  <section class="card op-only" id="manual-sale-card">
    <h2>ثبت فروش دستی</h2>
    <p class="hint">برای فروش نقدی/کارت‌به‌کارت، تمدید نامحدود یا هر فروشی که گیگ اضافه ندارد. فقط در «فروش ماهانه» و «هزینه و سود» حساب می‌شود؛ به سقف و بدهی کاری ندارد.</p>
    <div class="row" style="display:flex;flex-wrap:wrap;gap:8px;align-items:flex-end">
      <label class="hint">نام کاربری<input id="ms-user" list="ms-users" autocomplete="off" style="width:170px"></label>
      <datalist id="ms-users"></datalist>
      <label class="hint">مبلغ (تومان)<input id="ms-amount" type="number" min="1" step="1000" style="width:140px"></label>
      <label class="hint">روش پرداخت<select id="ms-method"><option value="cash">نقدی</option><option value="card">کارت‌به‌کارت</option></select></label>
      <label class="hint">توضیح (اختیاری)<input id="ms-note" maxlength="200" style="width:200px"></label>
      <button class="btn" id="ms-save" type="button">ثبت فروش</button>
    </div>
  </section>
  <section class="card"><h2>تاریخچه تسویه</h2><div id="hist"></div></section>
</div>
</div>

<div id="page-monthly" hidden>
<header>
  <div>
    <h1>فروش ماهانه</h1>
    <div class="sub">مجموع تسویه‌های ثبت‌شده هر ماه. تاریخ به شمسی نشان داده می‌شود.</div>
  </div>
  <div class="actions">
    <form class="logout-form" method="post" action="logout">
      <button class="icon-btn logout-btn" type="submit" title="خروج" aria-label="خروج">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 6H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4"/><path d="M14 16l4-4-4-4"/><path d="M18 12H9"/></svg>
      </button>
    </form>
  </div>
</header>
<div class="pad"><section class="card" id="monthly-box"></section></div>
</div>

<div id="page-costs" hidden>
<header>
  <div>
    <h1>هزینه و سود ماهانه</h1>
    <div class="sub">فقط مدیر. هر ذخیره یک ردیف جدید می‌سازد (جایگزین قبلی نمی‌شود). سود = فروش ماه − جمع هزینه‌های همان ماه.</div>
  </div>
  <div class="actions">
    <form class="logout-form" method="post" action="logout">
      <button class="icon-btn logout-btn" type="submit" title="خروج" aria-label="خروج">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 6H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4"/><path d="M14 16l4-4-4-4"/><path d="M18 12H9"/></svg>
      </button>
    </form>
  </div>
</header>
<div class="pad">
  <section class="card">
    <h2>افزودن هزینه</h2>
    <p class="hint">اگر مبلغ را اشتباه زدید، همان ردیف را در لیست پایین ویرایش یا حذف کنید.</p>
    <div class="shop-row">
      <label class="hint">ماه شمسی (مثل 1405-07)<input id="cost-ym" placeholder="1405-07"></label>
      <label class="hint">مبلغ تومان<input id="cost-amt" type="number" min="1" step="1000"></label>
      <label class="hint" style="grid-column:1 / -1">یادداشت<input id="cost-note" placeholder="سرور، دامنه، …"></label>
      <button class="btn shop-row-btn" id="cost-save" type="button">افزودن</button>
    </div>
  </section>
  <section class="card"><h2>خلاصه سود/زیان</h2><div id="profit-box"></div></section>
  <section class="card"><h2>ردیف‌های هزینه</h2><div id="costs-box"></div></section>
</div>
</div>

<div id="page-waives" hidden>
<header>
  <div>
    <h1>حذف بدون هزینه</h1>
    <div class="sub">مصرف واقعی یوزر (حتی بعد از حذف از پنل) اینجا دیده می‌شود. مهلت درخواست ۴۸ ساعت.</div>
  </div>
  <div class="actions">
    <form class="logout-form" method="post" action="logout">
      <button class="icon-btn logout-btn" type="submit" title="خروج" aria-label="خروج">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 6H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4"/><path d="M14 16l4-4-4-4"/><path d="M18 12H9"/></svg>
      </button>
    </form>
  </div>
</header>
<div class="pad"><section class="card" id="waives-box"></section></div>
</div>

<div id="page-shop" hidden>
<header>
  <div>
    <h1>فروش به مشتری</h1>
    <div class="sub">لینک فروش اختصاصی، شماره کارت و پلن‌ها</div>
  </div>
  <div class="actions">
    <form class="logout-form" method="post" action="logout">
      <button class="icon-btn logout-btn" type="submit" title="خروج" aria-label="خروج">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 6H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4"/><path d="M14 16l4-4-4-4"/><path d="M18 12H9"/></svg>
      </button>
    </form>
  </div>
</header>
<div class="pad">
  <section class="card">
    <h2>لینک اختصاصی خرید اکانت جدید</h2>
    <p class="hint">این لینک را برای مشتری بفرستید. برای فروش، شماره کارت و حداقل یک پلن فعال لازم است.</p>
    <p class="hint" id="shop-ready"></p>
    <button type="button" class="btn" id="copy-shop">کپی لینک فروش</button>
    <code dir="ltr" id="shop-pay-url" style="display:block;margin-top:6px;word-break:break-all;background:#0d1728;padding:10px;border-radius:8px;font-size:12px"></code>
  </section>
  <section class="card op-only">
    <h2>انتخاب ادمین</h2>
    <label class="hint">admin_id
      <input id="shop-admin-id" type="number" min="1" style="width:120px;display:block;margin-top:6px">
    </label>
    <button class="ghost" id="shop-load-admin" type="button" style="margin-top:8px">بارگذاری</button>
  </section>
  <section class="card">
    <h2>نحوه تأیید پرداخت مشتری</h2>
    <p class="hint">پول به کارت خودتان می‌آید. یکی را انتخاب کنید:</p>
    <div style="display:grid;gap:10px;margin-top:10px">
      <label class="hint" style="display:flex;gap:8px;align-items:flex-start;cursor:pointer">
        <input type="radio" name="shop-mode" id="shop-mode-manual" value="manual" style="margin-top:4px">
        <span><b>تأیید دستی</b><div class="mut">بعد از واریز مشتری، خودتان در همین صفحه سفارش را تأیید می‌کنید. نیازی به اپ پیامک نیست.</div></span>
      </label>
      <label class="hint" style="display:flex;gap:8px;align-items:flex-start;cursor:pointer">
        <input type="radio" name="shop-mode" id="shop-mode-auto" value="auto" style="margin-top:4px">
        <span><b>تأیید خودکار (پیامک بانک)</b><div class="mut">روی گوشی صاحب کارت، SMS Forwarder نصب کنید تا پیامک واریز به سرور برسد و شارژ خودکار شود.</div></span>
      </label>
    </div>
    <div id="shop-mode-manual-box" hidden style="margin-top:14px;padding:12px;border:1px solid var(--line);border-radius:10px">
      <div class="hint">سفارش‌های در انتظار تأیید</div>
      <div id="shop-pending" style="margin-top:8px"></div>
    </div>
    <div id="shop-mode-auto-box" hidden style="margin-top:14px;padding:12px;border:1px solid var(--line);border-radius:10px">
      <div class="hint">راهنمای SMS Forwarder</div>
      <ol class="hint" style="margin:8px 0 0;padding-right:18px;line-height:1.8">
        <li>اپ Forwarder را روی گوشی‌ای بگذارید که پیامک بانک همان کارت می‌آید.</li>
        <li>فرستنده بانک را فیلتر کنید (مثلاً <code id="shop-sms-sender">B.QMEHRIRAN</code>).</li>
        <li>آدرس وب‌هوک زیر را با متد POST بفرستید — توکن مخصوص همین ادمین است و فقط سفارش‌های شما را شارژ می‌کند.</li>
      </ol>
      <div class="hint" style="margin-top:8px">آدرس وب‌هوک شما (اختصاصی)</div>
      <code id="shop-sms-url" style="display:block;margin-top:6px;word-break:break-all;background:#0d1728;padding:10px;border-radius:8px;font-size:12px"></code>
      <p class="hint" id="shop-sms-warn" style="margin-top:8px"></p>
    </div>
  </section>
  <section class="card">
    <h2>خریدهای اخیر مشتری</h2>
    <p class="hint">نام کاربری و موبایل ثبت‌شده هنگام خرید / ثبت‌نام — برای پیگیری در ادمین.</p>
    <div id="shop-recent" style="margin-top:8px"></div>
  </section>
  <section class="card">
    <h2>شماره‌های ثبت‌نام</h2>
    <div id="shop-signup-contacts"></div>
  </section>
  <section class="card">
    <h2>کارت بانکی دریافت وجه</h2>
    <div class="shop-row shop-row-card">
      <label class="hint">شماره کارت<input id="shop-card" inputmode="numeric" placeholder="6037…"></label>
      <label class="hint">نام صاحب کارت<input id="shop-card-name" autocomplete="name"></label>
    </div>
    <div style="margin-top:12px">
      <label class="hint">رقم یکتای مبلغ (پسوند)
        <input id="shop-suffix-digits" type="number" min="1" max="6" step="1" value="3" style="width:100px;display:block;margin-top:6px">
      </label>
      <p class="hint" style="margin-top:6px">مثلاً با ۳ رقم، قیمت ۲۵۰۰۰ تومان می‌شود ۲۵۰۰۱…۲۵۹۹۹ (نه ۳۰۰۰۰). پیشنهاد: ۳</p>
    </div>
  </section>
  <section class="card">
    <h2>شخصی‌سازی صفحه فروش</h2>
    <p class="hint">این‌ها روی صفحهٔ عمومی /pay/ برای مشتریان همان ادمین دیده می‌شود.</p>
    <div style="display:grid;gap:10px;margin-top:10px">
      <label class="hint">نام کسب‌وکار<input id="shop-biz" style="width:100%;display:block;margin-top:6px"></label>
      <label class="hint">شعار من<textarea id="shop-slogan" rows="3" style="width:100%;display:block;margin-top:6px;background:#0d1728;color:var(--txt);border:1px solid var(--line);border-radius:8px;padding:10px"></textarea></label>
      <label class="hint">آدرس کانال تلگرام<input id="shop-tg-ch" style="width:100%;display:block;margin-top:6px" placeholder="@mychannel یا لینک"></label>
      <label class="hint">شماره پشتیبانی<input id="shop-phone" style="width:100%;display:block;margin-top:6px" placeholder="09…"></label>
      <label class="hint">شناسه تلگرام پشتیبانی<input id="shop-tg-sup" style="width:100%;display:block;margin-top:6px" placeholder="@support"></label>
      <button class="btn" id="shop-card-save" type="button">ذخیره کارت و برند</button>
    </div>
  </section>
  <section class="card plan-panel">
    <h2>افزودن پلن</h2>
    <div class="shop-row shop-row-plan">
      <label class="hint shop-plan-title">عنوان<input id="shop-title" placeholder="۵۰ گیگ ماهانه"></label>
      <label class="hint">گیگ<input id="shop-gib" type="number" min="0.1" step="0.1"></label>
      <label class="hint">روز<input id="shop-days" type="number" min="0" step="1" value="0"></label>
      <label class="hint">ساعت<input id="shop-hours" type="number" min="0" step="1" value="0"></label>
      <label class="hint">تعداد کاربر<input id="shop-users" type="number" min="1" max="1000" step="1" value="1"></label>
      <label class="hint">⭐ استار تلگرام (۰ = غیرفعال)<input id="shop-stars" min="0" max="10000" type="number" placeholder="0"></label>
      <label class="hint">قیمت تومان<input id="shop-price" type="number" min="1000" step="1000"></label>
      <label class="hint shop-plan-desc">توضیحات (اختیاری)<textarea id="shop-desc" rows="2" placeholder="مثلاً: مناسب استفاده روزمره"></textarea></label>
      <div class="shop-plan-opts">
        <label class="hint" id="shop-unlim-wrap" hidden><input type="checkbox" id="shop-unlim"><span>نامحدود (فقط ادمین ۱)</span></label>
        <label class="hint"><input type="checkbox" id="shop-promo"><span>فروش ویژه / موقت (رنگ متمایز در /pay/)</span></label>
      </div>
      <button class="btn shop-row-btn" id="shop-plan-add" type="button">افزودن پلن</button>
    </div>
    <p class="hint" style="margin-top:8px">مدت اکانت بعد از شارژ: روز و/یا ساعت (حداقل ۱ ساعت). مثال ۱۰ ساعته: روز=۰، ساعت=۱۰.</p>
  </section>
  <section class="card plan-panel"><h2>پلن‌های فعال</h2><div id="shop-plans"></div></section>
</div>
</div>

<div id="page-settings" hidden>
<header>
  <div>
    <h1>تنظیمات</h1>
    <div class="sub">برند صفحهٔ /pay/ و دریافت خودکار پیامک بانک</div>
  </div>
  <div class="actions">
    <form class="logout-form" method="post" action="logout">
      <button class="icon-btn logout-btn" type="submit" title="خروج" aria-label="خروج">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 6H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4"/><path d="M14 16l4-4-4-4"/><path d="M18 12H9"/></svg>
      </button>
    </form>
  </div>
</header>
<div class="pad">
  <section class="card">
    <h2>برند صفحهٔ خرید (/pay/)</h2>
    <p class="hint">این متن‌ها برای همهٔ مشتریان یکسان است (ادمین ۱ / مدیر). بعد از ورود مشتری، نوار بالای دکور حذف می‌شود و متن خوش‌آمد نشان داده می‌شود.</p>
    <div style="display:grid;gap:12px;margin-top:12px;max-width:640px">
      <label class="hint">نوار بالای صفحه (قبل از ورود)
        <input id="brand-top" style="width:100%;margin-top:6px" placeholder="فروشگاه روتیت - …">
      </label>
      <label class="hint">شعار فرم ورود
        <textarea id="brand-slogan" rows="2" style="width:100%;margin-top:6px;background:#0d1728;color:var(--txt);border:1px solid var(--line);border-radius:8px;padding:10px"></textarea>
      </label>
      <label class="hint">عنوان خوش‌آمد (بعد از ورود)
        <input id="brand-welcome-title" style="width:100%;margin-top:6px">
      </label>
      <label class="hint">متن خوش‌آمد (بعد از ورود)
        <textarea id="brand-welcome-body" rows="3" style="width:100%;margin-top:6px;background:#0d1728;color:var(--txt);border:1px solid var(--line);border-radius:8px;padding:10px"></textarea>
      </label>
      <label class="hint">نام کسب‌وکار
        <input id="brand-biz" style="width:100%;margin-top:6px" placeholder="روتیت">
      </label>
      <label class="hint">تلفن پشتیبانی (عمومی)
        <input id="brand-phone" style="width:100%;margin-top:6px" placeholder="09…">
      </label>
      <label class="hint">تلگرام پشتیبانی (عمومی)
        <input id="brand-tg" style="width:100%;margin-top:6px" placeholder="@support">
      </label>
      <div>
        <button class="btn" id="brand-save" type="button">ذخیره برند /pay/</button>
      </div>
    </div>
  </section>
  <section class="card">
    <h2>دریافت خودکار پیامک بانک</h2>
    <p class="hint">روی گوشی یک SMS Forwarder بگذارید که پیامک‌های همین فرستنده را با توکن زیر به وب‌هوک بفرستد. سه رقم آخر مبلغ واریز = id ادمین پنل.</p>
    <div style="display:grid;gap:12px;margin-top:12px;max-width:640px">
      <label class="hint">فعال باشد <input type="checkbox" id="sms-enabled"></label>
      <label class="hint">فرستنده‌های مجاز (با ویرگول)
        <input id="sms-senders" style="width:100%;margin-top:6px" placeholder="B.QMEHRIRAN">
      </label>
      <label class="hint">شماره حساب / سپرده (اختیاری؛ خالی = هر حساب)
        <input id="sms-account" style="width:100%;margin-top:6px" placeholder="240101007246042001">
      </label>
      <label class="hint">تعداد رقم کد ادمین در انتهای مبلغ
        <input id="sms-digits" type="number" min="1" max="6" style="width:90px;margin-top:6px">
      </label>
      <label class="hint">خبر تلگرام بعد از ثبت/رد <input type="checkbox" id="sms-tg"></label>
      <div>
        <div class="hint">آدرس وب‌هوک</div>
        <code id="sms-url" style="display:block;margin-top:6px;word-break:break-all;background:#0d1728;padding:10px;border-radius:8px;font-size:12px"></code>
      </div>
      <div>
        <div class="hint">توکن مخفی</div>
        <code id="sms-token" style="display:block;margin-top:6px;word-break:break-all;background:#0d1728;padding:10px;border-radius:8px;font-size:12px"></code>
        <button class="ghost" id="sms-regen" type="button" style="margin-top:8px">ساخت توکن جدید</button>
      </div>
      <div>
        <button class="btn" id="sms-save" type="button">ذخیره تنظیمات</button>
      </div>
    </div>
  </section>
  <section class="card">
    <h2>آخرین پیامک‌ها</h2>
    <div id="sms-log"></div>
    <div id="sms-pager" class="agency-meta" style="margin-top:12px;display:none;gap:10px;align-items:center;flex-wrap:wrap">
      <button class="ghost" type="button" id="sms-prev" style="padding:6px 10px;font-size:12px">قبلی</button>
      <span class="mut" id="sms-page-label" style="font-size:12px"></span>
      <button class="ghost" type="button" id="sms-next" style="padding:6px 10px;font-size:12px">بعدی</button>
    </div>
  </section>
</div>
</div>

<article class="docs" id="page-docs" hidden>
<header>
  <div>
    <h1>مستندات</h1>
    <div class="sub">تسویه روی id کاربر پنل؛ شماره ته نام لازم نیست</div>
  </div>
  <div class="actions">
    <form class="logout-form" method="post" action="logout">
      <button class="icon-btn logout-btn" type="submit" title="خروج" aria-label="خروج">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 6H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4"/><path d="M14 16l4-4-4-4"/><path d="M18 12H9"/></svg>
      </button>
    </form>
  </div>
</header>
<div class="callout">
<p>صورتحساب از <b>سقف حجم (data_limit)</b> است، نه مصرف. اگر همان zahra1 را ماه دهم دوباره شارژ کنید، id عوض نمی‌شود؛ فقط سقف بالا می‌رود و همان افزایش در «اضافه این دوره» می‌آید. لیست ماه‌های قبل را نگه ندارید.</p>
</div>
<h2>اولین بار</h2>
<p>اگر تا امروز دستی تسویه کرده‌اید، یک‌بار «بدون دریافت ثبت کن» بزنید تا سقف فعلی صفرِ دفترچه شود. وگرنه کل سقف فعلی در اولین «ثبت تسویه» حساب می‌شود.</p>
<h2>بعد از آن</h2>
<ul>
<li>یوزر جدید زیر همان ادمین پنل → کل سقفش در دوره بعد</li>
<li>شارژ مجدد همان id → فقط گیگ اضافه‌شده</li>
<li>کم کردن سقف → این دوره صفر؛ بعداً فقط از سقف قبلاً حساب‌شده به بالا</li>
<li>دکمه <b>کپی گزارش فروش</b> / دانلود: فقط یوزرهای جدید و شارژ مجدد را برای فرستادن به فروشنده می‌سازد</li>
<li>اگر کمتر از جمع پرداخت کرد: در <b>دریافتی</b> همان رقم را بزنید و ثبت تسویه کنید؛ مانده به‌عنوان بدهی می‌ماند و ماه بعد با دورهٔ جدید جمع می‌شود</li>
<li>اگر یوزر از پنل حذف شود ولی سقفش تسویه نشده باشد، در جدول با وضعیت <b>deleted</b> می‌ماند تا پولش گرفته شود</li>
<li><b>درخواست حذف بدون هزینه</b> → مدیر در منوی «حذف بدون هزینه» تأیید/رد می‌کند؛ فقط بعد از تأیید بدهی آن id بخشیده می‌شود</li>
</ul>
<p>یوزرها باید در PasarGuard زیر همان ادمین فروشنده ساخته شوند (<code>admin_id</code>). قیمت پیش‌فرض ۲۵۰۰ تومان هر گیگ (همان گیگ پنل، ۱۰۲۴³ بایت) است.</p>
</article>
</div>
</div>
<script>
const $ = (id) => document.getElementById(id);
function planDuration(p){
  if (!p) return '';
  if (p.duration_h) return p.duration_h;
  const bits = [];
  if (Number(p.days)) bits.push(p.days + ' روز');
  if (Number(p.hours)) bits.push(p.hours + ' ساعت');
  return bits.length ? bits.join(' / ') : '—';
}
const params = new URLSearchParams(location.search);
let adminId = params.get('id');
const segs = location.pathname.replace(/\\/+$/,'').split('/').filter(Boolean);
const leaf = segs[segs.length-1] || '';
const isDocs = leaf === 'docs';
const isSettings = leaf === 'settings';
const isMonthly = leaf === 'monthly';
const isCosts = leaf === 'costs';
const isWaives = leaf === 'waives';
const isShop = leaf === 'shop';
let page = isDocs ? 'docs' : (isSettings ? 'settings' : (isMonthly ? 'monthly' : (isCosts ? 'costs' : (isWaives ? 'waives' : (isShop ? 'shop' : (adminId ? 'admin' : 'home'))))));
let readOnly = false;
let shopAdminId = 0;
let meAdminId = 0;
let isParentUser = false;
function showPage(){
  ['home','admin','docs','settings','monthly','costs','waives','shop'].forEach(p => { const el = $('page-'+p); if (el) el.hidden = p !== page; });
  $('nav-home').classList.toggle('active', page === 'home' || page === 'admin');
  if ($('nav-docs')) $('nav-docs').classList.toggle('active', page === 'docs');
  if ($('nav-settings')) $('nav-settings').classList.toggle('active', page === 'settings');
  if ($('nav-monthly')) $('nav-monthly').classList.toggle('active', page === 'monthly');
  if ($('nav-costs')) $('nav-costs').classList.toggle('active', page === 'costs');
  if ($('nav-waives')) $('nav-waives').classList.toggle('active', page === 'waives');
  if ($('nav-shop')) $('nav-shop').classList.toggle('active', page === 'shop');
}
function esc(s){ return String(s||'').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function flash(msg, kind){ const el=$('flash'); el.className='flash on '+(kind||'ok'); el.textContent=msg||''; }
const API_BASE = (() => {
  let p = location.pathname.replace(/\\/+$/, '');
  const leaves = ['docs','settings','monthly','costs','waives','shop'];
  const parts = p.split('/').filter(Boolean);
  if (parts.length && leaves.includes(parts[parts.length-1])) parts.pop();
  return '/' + parts.join('/') + (parts.length ? '/' : '');
})();
async function api(path, body){
  const url = path.startsWith('http') || path.startsWith('/') ? path : (API_BASE + path.replace(/^\\/?/, ''));
  const opt = body !== undefined ? {method:'POST', headers:{'content-type':'application/json'}, body:JSON.stringify(body)} : {};
  let r;
  try {
    r = await fetch(url, opt);
  } catch (e) {
    throw new Error('قطع ارتباط با سرور (احتمالاً تایم‌اوت). دوباره تلاش کنید.');
  }
  if (r.status === 401) { location.reload(); return null; }
  const data = await r.json().catch(() => ({error:'جواب نامعتبر'}));
  if (!r.ok) throw new Error(data.error || ('خطا '+r.status));
  return data;
}
const kindFa = {new:'یوزر جدید', recharge:'شارژ مجدد', unchanged:'بدون تغییر', deleted:'حذف‌شده (بدهکار)'};
const statusFa = {
  active:'فعال', disabled:'غیرفعال', expired:'منقضی', limited:'محدود',
  previous:'دوره قبل', on_hold:'معلق', hold:'معلق', deleted:'حذف‌شده', inactive:'غیرفعال'
};
const statusCls = {
  active:'on', disabled:'off', inactive:'off', expired:'exp', limited:'lim',
  on_hold:'hold', hold:'hold', deleted:'del'
};
function statusDot(status){
  const raw = String(status || '').trim();
  const key = raw.toLowerCase().replace(/\\s+/g, '_');
  const cls = statusCls[key] || 'unk';
  const label = statusFa[key] || (raw || '—');
  return `<span class="st st-${cls}" title="${esc(label)}"><i aria-hidden="true"></i><span class="st-t">${esc(label)}</span></span>`;
}
function setMenuOpen(open){
  const menu = $('side-menu');
  const bd = $('menu-backdrop');
  if (menu) menu.classList.toggle('open', !!open);
  if (bd) {
    bd.hidden = !open;
    bd.classList.toggle('on', !!open);
  }
  document.body.classList.toggle('menu-open', !!open);
  const btn = $('menu-toggle');
  if (btn) btn.setAttribute('aria-expanded', open ? 'true' : 'false');
}
function wireMobileMenu(){
  const toggle = $('menu-toggle');
  const bd = $('menu-backdrop');
  if (toggle) toggle.onclick = () => {
    const open = $('side-menu') && $('side-menu').classList.contains('open');
    setMenuOpen(!open);
  };
  if (bd) bd.onclick = () => setMenuOpen(false);
  document.querySelectorAll('aside.menu .mi').forEach(a => {
    a.addEventListener('click', () => setMenuOpen(false));
  });
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') setMenuOpen(false);
  });
}
let lastAdmin = null;
let lastHist = null;
function billable(u){ return u && Number(u.delta) > 0 && (u.kind === 'new' || u.kind === 'recharge' || u.kind === 'deleted'); }
function adminLabel(d){
  return (d.admin_username || '') + ' (#' + d.admin_id + ')';
}
function buildReport(d){
  const rows = (d.users || []).filter(billable).sort((a,b) => b.delta - a.delta);
  const when = new Date().toLocaleString('fa-IR');
  const lines = [];
  lines.push('گزارش فروش / بدهکاری');
  lines.push('فروشنده: ' + adminLabel(d));
  lines.push('زمان گزارش: ' + when);
  lines.push('قیمت: ' + d.price + ' / گیگ');
  lines.push('');
  if (!rows.length) {
    lines.push('در این دوره یوزر جدید یا شارژ مجددی نیست.');
  } else {
    lines.push('— یوزرهای جدید و شارژ مجدد —');
    let i = 1;
    for (const u of rows) {
      lines.push(
        i + ') ' + (u.username || ('id='+u.id)) +
        ' | ' + (kindFa[u.kind] || u.kind) +
        ' | اضافه: ' + u.delta_h +
        ' | مبلغ: ' + u.toman_h +
        ' | سقف: ' + u.limit_h
      );
      i += 1;
    }
    lines.push('');
    lines.push('جمع حجم این دوره: ' + d.delta_h);
    lines.push('مبلغ این دوره: ' + d.toman_h);
    lines.push('تعداد: ' + rows.length + ' (جدید ' + d.new + ' · شارژ مجدد ' + d.recharge + ')');
  }
  lines.push('');
  lines.push('بدهی قبلی: ' + d.debt_h);
  lines.push('مجموع بدهی: ' + d.total_h + ' (دوره + بدهی قبلی)');
  if (d.pay && d.pay > 0) {
    lines.push('مبلغ دقیق کارت‌به‌کارت:');

    lines.push('  ' + (d.pay_rial_h || ''));
    lines.push('لطفا دقیقا مبلغ درج شده را واریز بفرمایید تا خودکار ثبت شود');
  }
  return lines.join('\\n');
}
async function copyReport(){
  if (!lastAdmin) return;
  const text = buildReport(lastAdmin);
  try {
    await navigator.clipboard.writeText(text);
    flash(readOnly ? 'گزارش فقطِ جدید/شارژ مجدد کپی شد.' : 'گزارش فقطِ جدید/شارژ مجدد کپی شد. برای ادمین بفرستید.', 'ok');
  } catch (e) {
    const ta = document.createElement('textarea');
    ta.value = text; document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); flash('گزارش کپی شد.', 'ok'); }
    catch (e2) { flash('کپی نشد؛ از دانلود گزارش استفاده کنید.', 'err'); }
    ta.remove();
  }
}
function downloadReport(){
  if (!lastAdmin) return;
  const text = buildReport(lastAdmin);
  const blob = new Blob([text], {type:'text/plain;charset=utf-8'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'settle-report-admin-' + lastAdmin.admin_id + '.txt';
  a.click();
  URL.revokeObjectURL(a.href);
  flash('فایل گزارش دانلود شد.', 'ok');
}
function adminRowHtml(a, opts){
  opts = opts || {};
  const isChild = !!a.is_child || !!opts.child;
  const hasKids = (a.children && a.children.length) || a.is_parent;
  const subBits = [
    a.count + ' کاربر',
    'جدید ' + a.new,
    'شارژ مجدد ' + a.recharge,
  ];
  if (a.days != null) subBits.push(a.days + ' روز از تسویه');
  if (hasKids) subBits.push((a.children||[]).length + ' مدیر');
  let pills = '';
  if (hasKids) pills += ' <span class="pill agency">مدیر ارشد</span>';
  if (isChild) pills += ' <span class="pill child">مدیر</span>';
  if(readOnly && isParentUser) subBits.push('بدهی '+Number(a.total||0).toLocaleString('fa-IR')+' تومان');
  return `<a class="item" href="?id=${a.id}">
    <div><b>${esc(a.username)}</b>${pills}<div class="mut">${subBits.map(esc).join(' · ')}</div></div>
    <div class="item-side"><span class="mut">${esc(a.delta_h)} این دوره</span></div>
  </a>`;
}
function parentSelectHtml(a, choices){
  if (readOnly) return '';
  const kids = a.children || [];
  if (kids.length) return '<div class="agency-meta mut" style="font-size:12px">برای انتساب، از ردیف مدیر استفاده کنید.</div>';
  const opts = ['<option value="">— مستقل (بدون والد) —</option>']
    .concat((choices||[]).filter(c => c.id !== a.id).map(c =>
      `<option value="${c.id}" ${a.parent_id===c.id?'selected':''}>${esc(c.username)} (#${c.id})</option>`
    ));
  return `<div class="agency-meta op-only">
    <span class="mut" style="font-size:12px">مدیر ارشد:</span>
    <select class="agency-parent" data-id="${a.id}">${opts.join('')}</select>
    <button class="ghost agency-save" type="button" data-id="${a.id}" style="padding:6px 10px;font-size:12px">ذخیره</button>
  </div>`;
}
async function loadHome(){
  const box = $('admins');
  try {
  const d = await api('api/admins');
  if (!d) return;
  window._parentChoices = d.parent_choices || [];
  if(readOnly && isParentUser) d.admins=d.admins.flatMap(a=>Number(a.id??a.admin_id)===meAdminId?(a.children||[]):[a]);
  if (!d.admins.length){ box.innerHTML = '<div class="empty">ادمینی در پنل نیست.</div>'; return; }
  const parts = [];
  for (const a of d.admins) {
    const kids = a.children || [];
    if (kids.length) {
      parts.push(`<div class="agency-block">
        ${adminRowHtml(a)}
        <div class="agency-kids">${kids.map(c => adminRowHtml(c, {child:true}) + parentSelectHtml(c, d.parent_choices)).join('')}</div>
        ${parentSelectHtml(a, d.parent_choices)}
      </div>`);
    } else {
      parts.push(`<div class="agency-block">${adminRowHtml(a)}${parentSelectHtml(a, d.parent_choices)}</div>`);
    }
  }
  box.innerHTML = parts.join('');
  box.querySelectorAll('.agency-save').forEach(btn => {
    btn.onclick = async (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      const id = Number(btn.getAttribute('data-id'));
      const sel = box.querySelector('select.agency-parent[data-id="'+id+'"]');
      const parent_id = sel && sel.value ? Number(sel.value) : null;
      try {
        const r = await api('api/agency', {admin_id: id, parent_id});
        flash(r.message || 'ذخیره شد.', 'ok');
        loadHome();
      } catch (e) { flash(e.message, 'err'); }
    };
  });
  box.querySelectorAll('select.agency-parent').forEach(sel => {
    sel.onclick = (ev) => { ev.preventDefault(); ev.stopPropagation(); };
    sel.onchange = (ev) => { ev.stopPropagation(); };
  });
  } catch (e) {
    box.innerHTML = '<div class="empty">بارگذاری لیست ناموفق بود.</div>';
    flash(e.message || 'خطای بارگذاری', 'err');
  }
}
function initials(name){
  const s = String(name || '').trim();
  if (!s) return '؟';
  const parts = s.replace(/[_-]+/g, ' ').split(/\\s+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return s.slice(0, 2).toUpperCase();
}
function renderRankCard(d){
  const card = $('rank-card');
  if (!card) return;
  const show = !!(d && d.is_child && d.parent_id);
  card.classList.toggle('on', show);
  if (!show) return;
  const senior = d.parent_username || ('#' + d.parent_id);
  const you = d.admin_username || ('#' + d.admin_id);
  const tree = $('rank-tree');
  if (tree) {
    tree.innerHTML =
      `<div class="rank-node senior">
        <div class="rank-avatar">${esc(initials(senior))}</div>
        <div class="rank-meta"><b>${esc(senior)}</b><span>رتبه سازمانی · مدیر ارشد شبکه</span></div>
        <span class="rank-badge">مدیر ارشد</span>
      </div>
      <div class="rank-link" aria-hidden="true"></div>
      <div class="rank-node you">
        <div class="rank-avatar">${esc(initials(you))}</div>
        <div class="rank-meta"><b>${esc(you)}</b><span>حساب شما · زیر نظر مستقیم مدیر ارشد</span></div>
        <span class="rank-badge">مدیر</span>
      </div>`;
  }
  if ($('rank-foot')) {
    $('rank-foot').innerHTML =
      'تسویه مالی و پشتیبانی از طریق <b>' + esc(senior) + '</b> انجام می‌شود. شما عضو شبکهٔ نمایندگی او هستید.';
  }
}
function renderAdmin(d, hist){
  lastAdmin = d; lastHist = hist;
  const net = d.is_parent ? d.network : null;
  const dueTotal = net ? Number(net.total) : Number(d.total);
  const isParentView = !!(d.is_parent && net);
  const titlePrefix = readOnly
    ? (d.admin_id === meAdminId ? 'حساب من — ' : 'مدیر — ')
    : '';
  $('admin-title').textContent = titlePrefix + adminLabel(d);
  let sub = d.live_count + ' زنده' + (d.deleted_owing ? (' · ' + d.deleted_owing + ' حذف‌شده بدهکار') : '') +
    ' · قیمت ' + d.price + ' / گیگ' +
    (d.pending_waive ? (' · ' + d.pending_waive + ' درخواست بخشش') : '');
  if (isParentView) sub += ' · ' + (d.child_ids||[]).length + ' مدیر';
  if (readOnly) {
    // زیرمجموعه → تلگرام مدیر ارشد؛ بقیه → تلگرام مالک (fallback)
    let tg = '';
    if (d.is_child && d.support_contact) tg = d.support_contact;
    else if (d.is_child && d.parent_support_telegram) {
      tg = String(d.parent_support_telegram).trim();
      if (tg && tg.charAt(0) !== '@' && tg.indexOf('t.me/') < 0) tg = '@' + tg.replace(/^@+/, '');
    }
    if (!tg && !d.is_child) tg = '@AZROOT94';
    if (tg) sub += ' · لطفا جهت هرگونه سوال به تلگرام پیام بدهید ' + tg;
  }
  $('admin-sub').textContent = sub;
  renderRankCard(d);
  if ($('price')) $('price').value = d.price;
  if ($('paid') && document.activeElement !== $('paid')) $('paid').value = dueTotal;
  // فقط مالک (op) یا مدیر ارشد روی حسابِ مدیرِ زیرمجموعه — نه روی حساب خودش
  const canEditPrice = (!readOnly) || (
    isParentUser
    && !!d.is_child
    && Number(d.admin_id) !== meAdminId
    && Number(d.parent_id) === meAdminId
  );
  document.querySelectorAll('.price-edit').forEach(el => {
    el.hidden = !canEditPrice;
    el.style.display = canEditPrice ? '' : 'none';
    if (!canEditPrice && el.tagName === 'INPUT') el.value = '';
  });
  if ($('back-network')) {
    $('back-network').style.display = (readOnly && isParentUser && Number(adminId) !== meAdminId) ? 'inline-block' : 'none';
  }
  const settledClean = dueTotal <= 0;
  const ownClean = Number(d.total) <= 0;
  const lastPay = d.last && d.last.kind !== 'baseline' && d.last.kind !== 'waive' ? d.last : null;
  const recentPay = lastPay && lastPay.days != null && lastPay.days <= 2;
  const payBox = $('pay-box');
  if (payBox) {
    // زیرمجموعه از دید والد: باکس واریز مالک را نشان نده
    const viewingChildAsParent = readOnly && d.is_child && d.admin_id !== meAdminId;
    const showPay = !settledClean && Number(d.pay) > 0 && !viewingChildAsParent;
    payBox.classList.toggle('on', showPay);
    const card = d.settlement_card_number || '';
    $('pay-card').hidden = !(readOnly && showPay && card);
    $('pay-card-number').textContent = card.replace(/(.{4})(?=.)/g, '$1 ');
    $('pay-card-copy').onclick = async (event) => {
      event.preventDefault();
      try {
        await navigator.clipboard.writeText(card);
        flash('شماره کارت کپی شد.', 'ok');
      } catch {
        flash('کپی انجام نشد. شماره کارت را از روی صفحه کپی کنید.', 'err');
      }
    };
    if (readOnly && d.is_child && d.admin_id === meAdminId) {
      if ($('pay-hint')) $('pay-hint').textContent = 'این مبلغ را به مدیر ارشد خودتان بپردازید (نه به مالک پنل).';
    } else if ($('pay-hint')) {
      $('pay-hint').innerHTML = 'لطفا <strong>دقیقا</strong> مبلغ درج شده را واریز بفرمایید تا خودکار ثبت شود';
    }

    let rialTxt = d.pay_rial_h || '';
    if (!rialTxt && Number(d.pay) > 0) {
      rialTxt = (Number(d.pay) * 10).toLocaleString('fa-IR') + ' ریال';
    }

    if ($('pay-rial')) {
      $('pay-rial').textContent = rialTxt || '—';
      $('pay-rial').style.display = 'block';
    }
  }
  const okBox = $('ok-box');
  if (okBox) {
    if (settledClean && recentPay) {
      okBox.className = 'ok-box on';
      okBox.innerHTML = '<b>پرداخت شما ثبت شد.</b><br>مجموع بدهی صفر است. آخرین تسویه: ' + esc(lastPay.toman_h) +
        (lastPay.days === 0 ? ' · امروز' : (' · ' + lastPay.days + ' روز پیش'));
    } else if (settledClean) {
      okBox.className = 'ok-box on';
      okBox.innerHTML = '<b>حساب شما تسویه است.</b> بدهی فعلی صفر تومان است.';
    } else {
      okBox.className = 'ok-box';
      okBox.innerHTML = '';
    }
  }
  $('kpi').hidden=isParentView;
  if (isParentView) {
    $('own-summary').innerHTML='<div><span class="mut">مجموع بدهی خودتان</span><b>'+esc(d.total_h)+'</b></div>';
  } else {
    $('kpi').innerHTML = [
      ['بدهی قبلی', d.debt_h, d.debt > 0 ? 'hi' : ''],
      ['مبلغ این دوره', d.toman_h, ''],
      ['مجموع بدهی', d.total_h, ownClean ? 'ok' : 'hi'],
      ['مبلغ واریز', settledClean ? '—' : (d.pay_rial_h || '—'), (!settledClean && d.pay > 0) ? 'hi' : ''],
    ].map(([k,v,cls]) => `<div class="${cls}"><span class="mut">${k}</span><b>${esc(v)}</b></div>`).join('');
  }

  const nbox = $('network-box');
  if (nbox) {
    if (isParentView) {
      nbox.hidden=false;
      const wp = net.wholesale_price ? (Number(net.wholesale_price).toLocaleString('fa-IR') + '/گیگ') : '';
      $('network-kpi').innerHTML = [
        ['فروش شبکه این دوره (عمده)', net.toman_h, ''],
        ['بدهی شبکه', net.debt_h, net.debt > 0 ? 'hi' : ''],
        ['مجموع شبکه (قابل واریز)', net.total_h, Number(net.total) <= 0 ? 'ok' : 'hi'],
      ].map(([k,v,cls]) => `<div class="${cls}"><span class="mut">${k}</span><b>${esc(v)}</b></div>`).join('');
      const mems = (net.members || []).filter(m => !m.is_self);
      $('network-members').innerHTML = mems.length
        ? '<div class="hint" style="margin-bottom:8px">حجم مدیران با قیمت عمدهٔ ارشد' + (wp ? ' (' + esc(wp) + ')' : '') + ' حساب می‌شود؛ قیمت خرده‌شان فقط دفتر داخلی است.</div>' +
          mems.map(m => `<a class="item" href="?id=${m.id}">
            <div><b>${esc(m.username)}</b> <span class="pill child">مدیر</span>
              <div class="mut">جدید ${m.new} · شارژ ${m.recharge}` +
                (m.retail_toman_h && m.retail_toman !== m.toman
                  ? ' · خرده ' + esc(m.retail_toman_h) : '') + `</div></div>
            <div><b>${esc(m.total_h)}</b><div class="mut">عمده ${esc(m.toman_h)}</div></div>
          </a>`).join('')
        : '<div class="empty">مدیری نیست.</div>';
      if ($('charge')) $('charge').textContent = 'ثبت تسویه شبکه';
      if ($('baseline')) $('baseline').textContent = 'بدون دریافت ثبت کن (شبکه)';
    } else {
      nbox.hidden = true;
      if ($('charge')) $('charge').textContent = 'ثبت تسویه';
      if ($('baseline')) $('baseline').textContent = 'بدون دریافت ثبت کن';
    }
  }

  let banners = [];
  if (!(d.has_ledger || readOnly)) {
    banners.push('<p class="hint">دفترچه این ادمین خالی است. اگر قبلاً دستی حساب کرده‌اید اول «بدون دریافت ثبت کن» بزنید.</p>');
  }
  if (d.debt > 0) {
    banners.push('<p class="hint">بدهی قبلی: <b>' + esc(d.debt_h) + '</b> + این دوره <b>' + esc(d.toman_h) + '</b> = مجموع بدهی <b>' + esc(d.total_h) + '</b>.</p>');
  }
  if (isParentView && !readOnly) {
    banners.push('<p class="hint">با «ثبت تسویه شبکه» فروش خودش + همه مدیران یکجا بسته می‌شود؛ حجم مدیران با <b>قیمت عمدهٔ مدیر ارشد</b> حساب می‌شود تا حاشیهٔ سودش بماند. مانده بدهی فقط روی مدیر ارشد می‌ماند.</p>');
  }
  if (d.deleted_owing > 0) {
    banners.push('<p class="hint">تعدادی یوزر از پنل حذف شده‌اند ولی بدهی سقف‌شان هنوز هست. برای انصراف واقعی از دکمهٔ <b>حذف بدون هزینه</b> استفاده کنید.</p>');
  }
  if (!settledClean && d.pay > 0 && !readOnly) {
    banners.push('<p class="hint">برای ثبت خودکار دقیقاً <b>' + esc(d.pay_rial_h) + '</b> کارت‌به‌کارت کنید.</p>');
  }
  const policy=d.sale_control;
  if(readOnly && document.body.classList.contains('overview')){
    $('admin-title').textContent='داشبورد';
    $('admin-sub').textContent=adminLabel(d);
    const num=value=>Number(value||0).toLocaleString('fa-IR');
    const money=value=>num(value)+' تومان';
    const p=policy||{};
    const metrics=[
      [net?'مجموع بدهی شبکه':'مجموع بدهی',money(dueTotal)],
      ['کاربران من',num(d.live_count)],
      [net?'مدیران زیرمجموعه':'فروش این دوره',net?num((d.child_ids||[]).length):money(d.toman)]
    ];
    $('metrics').innerHTML=metrics.map(([label,value])=>'<article><span>'+label+'</span><b>'+value+'</b></article>').join('');
    const parts=[];
    const rule=(title,desc,warn=false)=>parts.push('<section><b class="'+(warn?'warning':'')+'">'+title+'</b><p>'+desc+'</p></section>');
    if(p.reason) rule('فروش جدید متوقف است',esc(p.reason)+' · '+(p.reason.includes('شبکه')?'برای رفع محدودیت با مدیر ارشد تماس بگیرید.':'پس از رفع همهٔ محدودیت‌ها فروش خودکار آزاد می‌شود.'),true);
    if(p.monthly){
      rule('تسویهٔ ماهانه','ماندهٔ دوره‌های قبل '+money(p.due)+' است.<br>تاریخ تسویهٔ مالی یکم هر ماه است.',p.overdue);
    }else rule('تسویهٔ ماهانه','برای حساب شما مهلت اجباری ماهانه تعیین نشده است.');
    if(p.credit){
      const ratio=Math.min(100,Math.max(0,100*p.amount/p.ceiling));
      rule('سقف اعتبار'+(net?' شبکه':'')+' · '+money(p.ceiling),
        'اعتبار باقی‌مانده '+money(Math.max(0,p.ceiling-p.amount))+
        '<progress aria-label="درصد مصرف اعتبار" max="100" value="'+ratio+'"></progress>'+
        'با رسیدن بدهی به سقف اعتبار، فروش '+(net?'شما و زیرمجموعه‌هایتان':'شما')+' مسدود می‌شود.',ratio>=80);
    }else rule('سقف اعتبار','برای حساب شما سقف بدهی تعیین نشده است.');
    $('rule-content').innerHTML=parts.join('');
    return;
  }
  if(readOnly && Number(adminId)===meAdminId) $('admin-title').textContent=document.body.classList.contains('user-list')?'لیست کاربران':'حسابداری';
  if(!readOnly && policy){
    if(policy.monthly) banners.push('<p>تسویهٔ ماهانه · بدهی دوره‌های قبل '+Number(policy.due).toLocaleString('fa-IR')+' تومان · مهلت '+Number(policy.grace).toLocaleString('fa-IR')+' روز از شروع ماه</p>');
    if(policy.credit) banners.push('<p>سقف اعتبار '+Number(policy.ceiling).toLocaleString('fa-IR')+' تومان</p>');
  }
  if(policy && policy.reason) banners.push('<p>فروش جدید متوقف است · '+esc(policy.reason)+'</p>');
  $('banner').innerHTML = banners.join('');
  const only = $('only-delta') && $('only-delta').checked;
  const shown = document.body.classList.contains('own-finance') ? [] : only ? (d.users || []).filter(billable) : (d.users || []);
  if (!d.users.length){ $('utable').innerHTML = '<div class="empty">کاربری زیر این ادمین نیست.</div>'; }
  else if (!shown.length){ $('utable').innerHTML = '<div class="empty">' + (settledClean && ownClean ? 'در این دوره مورد تسویه‌نشده‌ای نیست.' : 'در این دوره یوزر جدید یا شارژ مجددی نیست.') + '</div>'; }
  else {
    $('utable').innerHTML = `<div class="table-wrap users-mobile"><table><thead><tr>
      <th>کاربر</th><th>وضعیت</th><th>سقف فعلی</th><th>قبلاً حساب‌شده</th><th>اضافه این دوره</th><th>مبلغ</th><th></th><th></th>
    </tr></thead><tbody>${shown.map(u => `<tr>
      <td><b>${esc(u.username)}</b><div class="mut">id=${u.id}</div></td>
      <td>${statusDot(u.status)}</td>
      <td class="num">${esc(u.limit_h)}</td>
      <td class="num">${esc(u.billed_h)}</td>
      <td class="num">${esc(u.delta_h)}</td>
      <td class="num">${esc(u.toman_h)}</td>
      <td><span class="pill ${u.kind}">${kindFa[u.kind]||u.kind}</span>${u.waive_pending?' <span class="pill recharge">در انتظار بخشش</span>':''}</td>
      <td>${u.can_waive ? '<button class="ghost waive-btn" type="button" data-uid="'+u.id+'" data-name="'+esc(u.username)+'" style="white-space:nowrap;font-size:11px;padding:6px 8px">حذف بدون هزینه</button>' : (u.waive_pending?'—':'')}</td>
    </tr>`).join('')}</tbody></table></div>`;
    $('utable').querySelectorAll('.waive-btn').forEach(btn => {
      btn.onclick = () => requestWaive(Number(btn.getAttribute('data-uid')), btn.getAttribute('data-name') || '');
    });
  }
  if (!hist || !hist.items.length) $('hist').innerHTML = '<div class="empty">هنوز تسویه‌ای نیست.</div>';
  else $('hist').innerHTML = `<div class="table-wrap hist-mobile"><table><thead><tr><th>زمان</th><th>نوع</th><th>حجم</th><th>دریافتی</th><th>تعداد</th><th>توضیح</th></tr></thead><tbody>${
    hist.items.map(h => `<tr>
      <td>${new Date(h.ts*1000).toLocaleString('fa-IR')}</td>
      <td>${h.kind==='baseline'?'بدون دریافت':(h.kind==='waive'?'بخشش حذف':(h.method==='cash'?'فروش نقدی':(h.method==='card'?'فروش کارت‌به‌کارت':'تسویه')))}</td>
      <td class="num">${esc(h.delta_h)}</td>
      <td class="num">${esc(h.toman_h)}</td>
      <td>${h.users}</td>
      <td class="mut" style="font-size:12px;max-width:360px">${esc(h.note||'')}</td>
    </tr>`).join('')}</tbody></table></div>`;
}
async function requestWaive(uid, name){
  const reason = prompt('دلیل حذف بدون هزینه برای «' + name + '» (مثلاً انصراف مشتری):', '') || '';
  if (reason === null) return;
  if (!confirm('کسر هزینه بعد از تایید مدیریت انجام میشود')) return;
  try {
    const d = await api('api/waive/request', {admin_id: Number(adminId), user_id: uid, reason});
    flash(d.message || 'ثبت شد.', 'ok');
    loadAdmin();
  } catch (e) { flash(e.message, 'err'); }
}
async function loadAdmin(){
  const [d, h] = await Promise.all([api('api/admin?id='+adminId), document.body.matches('.overview,.user-list') ? null : api('api/history?id='+adminId)]);
  if (!d) return;
  renderAdmin(d, h);
  if(document.body.matches('.overview,.own-finance')) return;
  const dl = $('ms-users');
  if (dl) dl.innerHTML = (d.users||[]).filter(u => !u.deleted).map(u => `<option value="${esc(u.username)}">`).join('');
}
async function saveManualSale(){
  const username = ($('ms-user').value || '').trim();
  const amount = Number($('ms-amount').value);
  const method = $('ms-method').value;
  const note = ($('ms-note').value || '').trim();
  if (!username) { flash('نام کاربری را بنویسید.', 'err'); return; }
  if (!Number.isFinite(amount) || amount <= 0) { flash('مبلغ باید بیشتر از صفر باشد.', 'err'); return; }
  const mFa = method === 'cash' ? 'نقدی' : 'کارت‌به‌کارت';
  if (!confirm('فروش دستی ثبت شود؟ ' + username + ' · ' + amount.toLocaleString('fa-IR') + ' · ' + mFa)) return;
  try {
    const d = await api('api/manual-sale', {admin_id: Number(adminId), username, amount, method, note});
    flash(d.message || 'ثبت شد.', 'ok');
    $('ms-amount').value = ''; $('ms-note').value = ''; $('ms-user').value = '';
    loadAdmin();
  } catch (e) { flash(e.message, 'err'); }
}
if ($('ms-save')) $('ms-save').onclick = saveManualSale;
async function boot(){
  let me = null;
  try { me = await api('api/me'); } catch (e) { flash(e.message, 'err'); return; }
  if (!me) return;
  readOnly = me.role !== 'op';
  meAdminId = Number(me.admin_id || 0);
  isParentUser = !!(me.is_parent);
  document.body.classList.toggle('ro', readOnly);
  document.body.classList.toggle('op', !readOnly);
  document.body.classList.toggle('child', !!(readOnly && me.is_child));
  document.body.classList.toggle('parent', !!(readOnly && me.is_parent));
  const loginName = (me.username || '').trim() || (me.admin_id ? ('#' + me.admin_id) : '');
  const brandTitle = loginName || 'تسویه فروش';
  const brandSub = loginName ? 'تسویه فروش' : 'سقف حجم، نه مصرف';
  ['brand-name', 'side-brand-name'].forEach(id => { if ($(id)) $(id).textContent = brandTitle; });
  ['brand-sub', 'side-brand-sub'].forEach(id => { if ($(id)) $(id).textContent = brandSub; });
  let rankHtml = '';
  if (readOnly && me.is_child && me.parent_username) {
    rankHtml = 'مدیر ارشد شما<br><b>' + esc(me.parent_username) + '</b>';
  } else if (readOnly && me.is_parent) {
    rankHtml = 'نقش شما<br><b>مدیر ارشد</b>';
  }
  ['brand-rank', 'side-brand-rank'].forEach(id => { if ($(id)) $(id).innerHTML = rankHtml; });
  wireMobileMenu();
  if (readOnly) {
    // Remove operator-only nodes from DOM (not just CSS hide) so Inspect also clean is.
    document.querySelectorAll('.op-only').forEach(el => el.remove());
    const team=isParentUser && params.get('view')==='team';
    const own=!isParentUser || !adminId || Number(adminId)===meAdminId;
    if(!['monthly','waives','shop'].includes(page)){
      page=team?'home':'admin';
      if(own) adminId=String(meAdminId);
    }
    const overview=page==='admin' && own && !params.has('id') && !['detail','finance','users'].includes(params.get('view'));
    document.body.classList.toggle('overview',overview);
    $('overview').hidden=!overview;
    const users=page==='admin' && own && params.get('view')==='users';
    const finance=page==='admin' && own && !overview && !users;
    const plans=page==='shop' && params.get('view')==='plans';
    document.body.classList.toggle('user-list',users);
    document.body.classList.toggle('own-finance',finance);
    document.body.classList.toggle('plans',plans);
    $('finance-links').hidden=!finance;
    if(users){
      $('only-delta').checked=false;
      document.querySelector('#user-panel h2').textContent='همهٔ کاربران';
    }
    $('nav-home').textContent='داشبورد';
    $('nav-detail').hidden=false;
    $('nav-detail').href='./?view=finance';
    $('nav-team').hidden=!isParentUser;
    $('nav-shop').textContent='تنظیمات';
    $('home-title').textContent='زیرمجموعه‌ها';
    $('home-sub').textContent='فروش و بدهی هر مدیر را ببینید.';
    const heading=document.querySelector('#page-shop h1');
    if(heading) heading.textContent=plans?'پلن‌های فروش':'تنظیمات فروش به مشتری';
    document.querySelector('#page-shop header .sub').textContent=plans?'بسته‌های قابل خرید در صفحهٔ فروش را مدیریت کنید.':'اطلاعات واریز، تأیید پرداخت و ظاهر صفحهٔ فروش را مدیریت کنید.';
  }
  showPage();
  if(readOnly){
    const active=page==='monthly'?'monthly':document.body.classList.contains('plans')?'plans':
      document.body.classList.contains('user-list')?'users':page==='shop'?'shop':document.body.classList.contains('overview')?'home':
      page==='home'||(page==='admin' && Number(adminId)!==meAdminId)?'team':'detail';
    for(const key of ['shop','home','team','detail','plans','users','monthly']) $('nav-'+key).classList.toggle('active',active===key);
  }
  if (page === 'home') loadHome();
  if ((!readOnly && page==='costs') || document.body.classList.contains('own-finance'))
    setTimeout(performanceCard,250);
  if (page === 'admin') loadAdmin();
  if (page === 'settings') loadSettings();
  if (page === 'monthly') loadMonthly();
  if (page === 'costs') loadCosts();
  if (page === 'waives') loadWaives();
  if (page === 'shop') {
    shopAdminId = readOnly ? Number(me.admin_id) : Number(($('shop-admin-id') && $('shop-admin-id').value) || me.admin_id || adminId || 0);
    if ($('shop-admin-id') && shopAdminId) $('shop-admin-id').value = String(shopAdminId);
    loadShop();
  }
  if (readOnly && page === 'admin') {
    setInterval(() => { if (!document.hidden) loadAdmin(); }, 20000);
  }
}
boot();
async function loadShop(){
  if (!shopAdminId){
    if ($('shop-plans')) $('shop-plans').innerHTML = '<div class="empty">admin_id را مشخص کنید.</div>';
    return;
  }
  const q = readOnly ? '' : ('?id=' + shopAdminId);
  const d = await api('api/shop' + q);
  if (!d) return;
  window._lastShop = d;
  const origin = location.origin;
  const payUrl = new URL(d.pay_url, origin).href;
  $('shop-pay-url').textContent = payUrl;
  const missing = [];
  if (!(d.card_number || '').trim()) missing.push('شماره کارت را ذخیره کنید');
  if (!(d.plans || []).some(p => p.active)) missing.push('یک پلن فعال اضافه کنید');
  $('shop-ready').textContent = missing.length ? missing.join(' و ') + '.' : 'کارت و پلن فعال ثبت شده‌اند.';
  $('copy-shop').onclick = async () => {
    try { await navigator.clipboard.writeText(payUrl); flash('لینک کپی شد.', 'ok'); }
    catch { flash('لینک را از کادر زیر کپی کنید.', 'err'); }
  };
  if ($('shop-card')) $('shop-card').value = d.card_number || '';
  if ($('shop-card-name')) $('shop-card-name').value = d.card_name || '';
  if ($('shop-suffix-digits')) $('shop-suffix-digits').value = String(d.pay_suffix_digits || 3);
  if ($('shop-biz')) $('shop-biz').value = d.business_name || '';
  if ($('shop-slogan')) $('shop-slogan').value = d.slogan || d.default_slogan || '';
  if ($('shop-tg-ch')) $('shop-tg-ch').value = d.telegram_channel || '';
  if ($('shop-phone')) $('shop-phone').value = d.support_phone || '';
  if ($('shop-tg-sup')) $('shop-tg-sup').value = d.support_telegram || '';
  const mode = (d.pay_confirm_mode === 'auto') ? 'auto' : 'manual';
  if ($('shop-mode-manual')) $('shop-mode-manual').checked = mode === 'manual';
  if ($('shop-mode-auto')) $('shop-mode-auto').checked = mode === 'auto';
  renderShopMode(d);
  await Promise.all([loadShopList('signup', 1), loadShopList('recent', 1)]);
  const canUnlim = !!d.can_unlimited;
  if ($('shop-unlim-wrap')) {
    $('shop-unlim-wrap').hidden = !canUnlim;
  }
  if (!canUnlim) {
    if ($('shop-unlim')) $('shop-unlim').checked = false;
    if ($('shop-gib')) { $('shop-gib').disabled = false; $('shop-gib').min = '0.1'; }
  } else if ($('shop-gib')) {
    $('shop-gib').min = '0';
  }
  const box = $('shop-plans');
  if (!d.plans || !d.plans.length) box.innerHTML = '<div class="empty">پلنی نیست.</div>';
  else {
    box.innerHTML = `<table><thead><tr><th>عنوان</th><th>حجم</th><th>مدت</th><th>کاربر</th><th>قیمت</th><th>وضعیت</th><th>حجم منصفانه</th><th>فروش ویژه</th><th></th></tr></thead><tbody>${
      d.plans.map(p => `<tr class="${p.promo?'plan-promo-row':''}">
        <td>${esc(p.title)}${p.fair_use?' <span class="fair-badge">حجم منصفانه</span>':''}${p.promo?' <span class="promo-badge">ویژه</span>':''}${p.description?`<div class="plan-desc">${esc(p.description)}</div>`:''}</td>
        <td class="num">${esc(p.volume_h || p.gib)}</td>
        <td class="num">${esc(planDuration(p))}</td>
        <td class="num">${esc(p.users_h || ((p.user_count||1)+' کاربره'))}</td>
        <td class="num">${esc(p.price_h)}${p.stars?'<br>⭐ '+Number(p.stars):''}</td>
        <td>${p.active?'فعال':'خاموش'}</td>
        <td><label style="display:inline-flex;gap:4px;align-items:center;cursor:pointer"><input type="checkbox" class="shop-fair" data-id="${p.id}" ${p.fair_use?'checked':''}> نمایش</label></td>
        <td><label style="display:inline-flex;gap:4px;align-items:center;cursor:pointer"><input type="checkbox" class="shop-promo" data-id="${p.id}" ${p.promo?'checked':''}> ویژه</label></td>
        <td style="white-space:nowrap">
          <button class="ghost shop-edit" type="button" data-id="${p.id}">ویرایش</button>
          <button class="ghost shop-toggle" type="button" data-id="${p.id}" data-active="${p.active?0:1}">${p.active?'خاموش':'فعال'}</button>
          <button class="danger shop-del" type="button" data-id="${p.id}">حذف</button>
        </td>
      </tr>`).join('')}</tbody></table>`;
    box.querySelectorAll('.shop-del').forEach(btn => {
      btn.onclick = async () => {
        if (!confirm('این پلن حذف شود؟')) return;
        try {
          await api('api/shop', {action:'delete_plan', admin_id: shopAdminId, id: Number(btn.dataset.id)});
          flash('حذف شد.', 'ok'); loadShop();
        } catch (e) { flash(e.message, 'err'); }
      };
    });
    box.querySelectorAll('.shop-edit').forEach(btn => {
      btn.onclick = () => {
        const p = d.plans.find(x => Number(x.id) === Number(btn.dataset.id));
        if (!p) return;
        const tr = btn.closest('tr');
        tr.innerHTML = `
          <td><input class="pe-title" value="${esc(p.title)}" style="min-width:120px"><textarea class="pe-desc" rows="2" placeholder="توضیحات (اختیاری)" style="display:block;width:100%;min-width:160px;margin-top:4px">${esc(p.description||'')}</textarea></td>
          <td><input class="pe-gib" type="number" min="0" step="0.1" value="${Number(p.gib)}" style="width:80px" title="0 = نامحدود"></td>
          <td><input class="pe-days" type="number" min="0" value="${p.days}" style="width:55px" title="روز"> <input class="pe-hours" type="number" min="0" value="${p.hours||0}" style="width:55px" title="ساعت"></td>
          <td><input class="pe-users" type="number" min="1" value="${p.user_count||1}" style="width:60px"></td>
          <td><input class="pe-price" type="number" min="1000" step="1000" value="${p.price_toman}" style="width:110px"><label style="display:block">⭐ <input class="pe-stars" type="number" min="0" max="10000" style="width:80px" value="${p.stars||0}"></label></td>
          <td><label><input type="checkbox" class="pe-active" ${p.active?'checked':''}> فعال</label></td>
          <td><label><input type="checkbox" class="pe-fair" ${p.fair_use?'checked':''}> نمایش</label></td>
          <td><label><input type="checkbox" class="pe-promo" ${p.promo?'checked':''}> ویژه</label></td>
          <td style="white-space:nowrap"><button class="btn pe-save" type="button">ذخیره</button> <button class="ghost pe-cancel" type="button">انصراف</button></td>`;
        tr.querySelector('.pe-cancel').onclick = () => loadShop();
        tr.querySelector('.pe-save').onclick = async () => {
          const q = s => tr.querySelector(s);
          try {
            await api('api/shop', {action:'update_plan', admin_id: shopAdminId, id: Number(p.id),
              title: q('.pe-title').value, gib: Number(q('.pe-gib').value||0), days: Number(q('.pe-days').value||0),
              hours: Number(q('.pe-hours').value||0),
              user_count: Number(q('.pe-users').value||1), stars:Number(q('.pe-stars').value), price_toman: Number(q('.pe-price').value||0),
              active: q('.pe-active').checked, fair_use: q('.pe-fair').checked, promo: q('.pe-promo').checked, description: q('.pe-desc').value});
            flash('پلن ویرایش شد.', 'ok'); loadShop();
          } catch (e) { flash(e.message, 'err'); }
        };
      };
    });
    box.querySelectorAll('.shop-fair').forEach(cb => {
      cb.onchange = async () => {
        try {
          await api('api/shop', {action:'update_plan', admin_id: shopAdminId, id: Number(cb.dataset.id), fair_use: cb.checked});
          flash('به‌روز شد.', 'ok'); loadShop();
        } catch (e) { cb.checked = !cb.checked; flash(e.message, 'err'); }
      };
    });
    box.querySelectorAll('.shop-promo').forEach(cb => {
      cb.onchange = async () => {
        try {
          await api('api/shop', {action:'update_plan', admin_id: shopAdminId, id: Number(cb.dataset.id), promo: cb.checked});
          flash('به‌روز شد.', 'ok'); loadShop();
        } catch (e) { cb.checked = !cb.checked; flash(e.message, 'err'); }
      };
    });
    box.querySelectorAll('.shop-toggle').forEach(btn => {
      btn.onclick = async () => {
        try {
          await api('api/shop', {action:'update_plan', admin_id: shopAdminId, id: Number(btn.dataset.id), active: Number(btn.dataset.active)===1});
          flash('به‌روز شد.', 'ok'); loadShop();
        } catch (e) { flash(e.message, 'err'); }
      };
    });
  }
}
if ($('shop-load-admin')) $('shop-load-admin').onclick = () => {
  shopAdminId = Number($('shop-admin-id').value||0);
  loadShop();
};
function renderShopMode(d){
  const mode = (d && d.pay_confirm_mode === 'auto') ? 'auto' : 'manual';
  if ($('shop-mode-manual-box')) $('shop-mode-manual-box').hidden = mode !== 'manual';
  if ($('shop-mode-auto-box')) $('shop-mode-auto-box').hidden = mode !== 'auto';
  if ($('shop-sms-url')) $('shop-sms-url').textContent = d.sms_webhook_url || '—';
  if ($('shop-sms-sender')) $('shop-sms-sender').textContent = d.sms_senders || 'B.QMEHRIRAN';
  if ($('shop-sms-warn')) {
    $('shop-sms-warn').textContent = d.sms_enabled
      ? 'پیامک سرور فعال است. بعد از نصب Forwarder یک واریز تست بزنید.'
      : 'هشدار: دریافت پیامک در سرور هنوز خاموش است — با مدیر اصلی هماهنگ کنید.';
  }
  const box = $('shop-pending');
  if (box) {
    const items = (d && d.pending_orders) || [];
    if (mode !== 'manual'){ box.innerHTML = ''; }
    else if (!items.length){ box.innerHTML = '<div class="empty">سفارش در انتظاری نیست.</div>'; }
    else {
      box.innerHTML = `<table><thead><tr><th>یوزر</th><th>موبایل</th><th>مبلغ</th><th>پلن</th><th>مهلت</th><th></th></tr></thead><tbody>${
        items.map(o => `<tr>
          <td><b>${esc(o.username)}</b><div class="mut">#${o.id}${o.is_signup?' · ثبت‌نام':''}</div></td>
          <td class="num" dir="ltr">${esc(o.mobile || '—')}</td>
          <td class="num">${esc(o.pay_h)}</td>
          <td class="mut">${(Number(o.gib)||0)<=0?'نامحدود':(o.gib+' گیگ')} / ${esc(planDuration(o))}</td>
          <td class="mut">${Math.max(0,Math.floor(o.expires_in/60))} دقیقه</td>
          <td style="white-space:nowrap">
            <button class="btn shop-approve" type="button" data-id="${o.id}" style="padding:6px 10px;font-size:12px">تأیید و شارژ</button>
            <button class="ghost shop-reject" type="button" data-id="${o.id}" style="padding:6px 10px;font-size:12px;width:auto;margin:0">رد</button>
          </td>
        </tr>`).join('')}</tbody></table>`;
      box.querySelectorAll('.shop-approve').forEach(btn => {
        btn.onclick = async () => {
          if (!confirm('پرداخت تأیید و اکانت شارژ شود؟')) return;
          try {
            const r = await api('api/shop', {action:'approve_order', admin_id: shopAdminId, id: Number(btn.dataset.id)});
            flash(r.message || 'تأیید شد.', 'ok'); loadShop();
          } catch (e) { flash(e.message, 'err'); }
        };
      });
      box.querySelectorAll('.shop-reject').forEach(btn => {
        btn.onclick = async () => {
          if (!confirm('سفارش رد شود؟')) return;
          try {
            const r = await api('api/shop', {action:'reject_order', admin_id: shopAdminId, id: Number(btn.dataset.id)});
            flash(r.message || 'رد شد.', 'ok'); loadShop();
          } catch (e) { flash(e.message, 'err'); }
        };
      });
    }
  }
}
async function loadShopList(kind, page, hideId = 0){
  const signup = kind === 'signup';
  const box = $(signup ? 'shop-signup-contacts' : 'shop-recent');
  const seller = shopAdminId;
  const request = Symbol();
  box.shopListRequest = request;
  const buttons = [...box.querySelectorAll('button:not(:disabled)')];
  buttons.forEach(btn => { btn.disabled = true; });
  const query = new URLSearchParams({kind, page, id: seller});
  const path = 'api/shop/list?' + query.toString();
  try {
    const d = await api(path, hideId ? {hide_id: hideId} : undefined);
    if (!d || seller !== shopAdminId || box.shopListRequest !== request) return;
    if (!d.items.length){
      box.innerHTML = '<div class="empty">موردی برای نمایش نیست.</div>';
      return;
    }
    const headers = signup
      ? '<th>نام کاربری</th><th>نام</th><th>موبایل</th>'
      : '<th>نام کاربری</th><th>موبایل</th><th>پلن</th><th>مبلغ</th><th>زمان</th>';
    box.innerHTML = `<div class="table-wrap"><table><thead><tr>${headers}<th>عملیات</th></tr></thead><tbody>${
      d.items.map(o => `<tr><td><b>${esc(o.username)}</b></td>${
        signup ? `<td>${esc(o.display_name || '—')}</td>` : ''
      }<td class="num" dir="ltr">${esc(o.mobile || '—')}</td>${
        signup ? '' : `<td>${(Number(o.gib)||0)<=0?'نامحدود':(o.gib+' گیگ')} / ${o.days} روز</td>
        <td class="num">${esc(o.pay_h || o.price_h || '—')}</td><td>${esc(o.paid_h || '—')}</td>`
      }<td><button type="button" class="ghost" data-hide="${o.id}">حذف</button></td></tr>`).join('')
    }</tbody></table></div>${d.pages > 1 ? `<div class="shop-list-pages" aria-label="صفحه‌بندی">
      <button type="button" class="ghost" data-page="${d.page - 1}" ${d.page === 1 ? 'disabled' : ''}>قبلی</button>
      <span>صفحهٔ ${d.page} از ${d.pages}</span>
      <button type="button" class="ghost" data-page="${d.page + 1}" ${d.page === d.pages ? 'disabled' : ''}>بعدی</button>
    </div>` : ''}`;
    box.querySelectorAll('[data-page]').forEach(btn => {
      btn.onclick = () => loadShopList(kind, Number(btn.dataset.page));
    });
    box.querySelectorAll('[data-hide]').forEach(btn => {
      btn.onclick = () => {
        if (seller !== shopAdminId) return;
        if (confirm('این مورد از فهرست حذف شود؟')) loadShopList(kind, d.page, Number(btn.dataset.hide));
      };
    });
  } catch (e) {
    if (seller === shopAdminId && box.shopListRequest === request) flash(e.message, 'err');
  } finally {
    buttons.forEach(btn => { btn.disabled = false; });
  }
}
if ($('shop-mode-manual')) $('shop-mode-manual').onchange = () => {
  if ($('shop-mode-manual').checked) renderShopMode({
    ...(window._lastShop||{}),
    pay_confirm_mode:'manual',
    pending_orders: (window._lastShop&&window._lastShop.pending_orders)||[],
    sms_enabled:false
  });
};
if ($('shop-mode-auto')) $('shop-mode-auto').onchange = () => {
  if ($('shop-mode-auto').checked && window._lastShop) {
    renderShopMode({...window._lastShop, pay_confirm_mode:'auto'});
  }
};
if ($('shop-unlim')) $('shop-unlim').onchange = () => {
  if ($('shop-unlim').checked) { $('shop-gib').value = '0'; $('shop-gib').disabled = true; }
  else { $('shop-gib').disabled = false; if (Number($('shop-gib').value||0)===0) $('shop-gib').value=''; }
};
if ($('shop-card-save')) $('shop-card-save').onclick = async () => {
  try {
    const mode = ($('shop-mode-auto') && $('shop-mode-auto').checked) ? 'auto' : 'manual';
    await api('api/shop', {
      action:'card', admin_id: shopAdminId,
      card_number: $('shop-card').value,
      card_name: $('shop-card-name').value,
      business_name: $('shop-biz') ? $('shop-biz').value : '',
      slogan: $('shop-slogan') ? $('shop-slogan').value : '',
      telegram_channel: $('shop-tg-ch') ? $('shop-tg-ch').value : '',
      support_phone: $('shop-phone') ? $('shop-phone').value : '',
      support_telegram: $('shop-tg-sup') ? $('shop-tg-sup').value : '',
      pay_confirm_mode: mode,
      pay_suffix_digits: Number(($('shop-suffix-digits') && $('shop-suffix-digits').value) || 3),
    });
    flash('تنظیمات فروش ذخیره شد.', 'ok');
    loadShop();
  } catch (e) { flash(e.message, 'err'); }
};
if ($('shop-plan-add')) $('shop-plan-add').onclick = async () => {
  try {
    const unlim = $('shop-unlim') && $('shop-unlim').checked;
    await api('api/shop', {
      action:'add_plan', admin_id: shopAdminId,
      title: $('shop-title').value,
      gib: unlim ? 0 : Number($('shop-gib').value||0),
      days: Number($('shop-days').value||0),
      hours: Number(($('shop-hours') && $('shop-hours').value) || 0),
      user_count: Number(($('shop-users') && $('shop-users').value) || 1),
      stars:Number($('shop-stars').value), price_toman: Number($('shop-price').value||0),
      description: ($('shop-desc') && $('shop-desc').value) || '',
      promo: !!( $('shop-promo') && $('shop-promo').checked ),
    });
    flash('پلن اضافه شد.', 'ok');
    $('shop-title').value=''; $('shop-gib').value=''; $('shop-days').value='0';
    if ($('shop-hours')) $('shop-hours').value='0';
    $('shop-price').value=''; $('shop-stars').value='';
    if ($('shop-desc')) $('shop-desc').value='';
    if ($('shop-users')) $('shop-users').value='1';
    if ($('shop-unlim')) { $('shop-unlim').checked=false; $('shop-gib').disabled=false; }
    loadShop();
  } catch (e) { flash(e.message, 'err'); }
};
async function loadMonthly(){
  const d = await api('api/monthly?months=12');
  if (!d) return;
  const box = $('monthly-box');
  if (!d.months || !d.months.length){ box.innerHTML = '<div class="empty">هنوز فروش ماهانه‌ای ثبت نشده.</div>'; return; }
  box.innerHTML = d.months.map(m => {
    const title = esc(m.year_month_fa || m.year_month) + (m.year_month_fa ? ' <span class="mut" style="font-size:12px">(' + esc(m.year_month) + ')</span>' : '');
    const ads = readOnly ? '' : ((m.admins||[]).map(a =>
      `<div class="item" style="padding:8px 0"><div><b>${esc(a.username)}</b><div class="mut">#${a.admin_id} · ${a.charge_count} تسویه</div></div><div><b>${esc(a.sales_h)}</b><div class="mut">${esc(a.sales_bytes_h)}</div></div></div>`
    ).join('') || '<div class="empty">جزئیات ادمین نیست</div>');
    const kpis = readOnly
      ? `<div class="kpi" style="margin-bottom:10px;grid-template-columns:1fr 1fr">
        <div><span class="mut">خرید از پنل (فروش ثبت‌شده)</span><b>${esc(m.sales_h)}</b></div>
        <div><span class="mut">حجم</span><b>${esc(m.sales_bytes_h)}</b></div>
      </div>`
      : `<div class="kpi" style="margin-bottom:10px">
        <div><span class="mut">فروش</span><b>${esc(m.sales_h)}</b></div>
        <div><span class="mut">هزینه</span><b>${esc(m.cost_h)}</b></div>
        <div class="${m.profit_toman>=0?'ok':'hi'}"><span class="mut">سود/زیان</span><b>${esc(m.profit_h)}</b></div>
        <div><span class="mut">بخشش</span><b>${esc(m.waive_h)}</b></div>
      </div>
      <div class="mut" style="margin:-4px 0 10px;font-size:12px">فروش دستی نقدی: <b>${esc(m.cash_h||'0')}</b> · کارت‌به‌کارت دستی: <b>${esc(m.card_h||'0')}</b> · تسویه/سایر: <b>${esc(m.other_h||'0')}</b></div>`;
    return `<div style="margin-bottom:22px;padding-bottom:16px;border-bottom:1px solid var(--line)">
      <h2 style="margin:0 0 8px">${title}</h2>
      ${kpis}
      ${ads}
    </div>`;
  }).join('');
}
async function loadCosts(){
  const [c, m] = await Promise.all([api('api/costs'), api('api/monthly?months=12')]);
  if (!c) return;
  if ($('cost-ym') && !$('cost-ym').value) $('cost-ym').value = c.current_month || '';
  const pb = $('profit-box');
  if (m && m.months && m.months.length) {
    pb.innerHTML = `<table><thead><tr><th>ماه</th><th>فروش</th><th>جمع هزینه</th><th>سود/زیان</th></tr></thead><tbody>${
      m.months.map(x => `<tr><td>${esc(x.year_month_fa || x.year_month)}</td><td class="num">${esc(x.sales_h)}</td><td class="num">${esc(x.cost_h)}</td><td class="num">${esc(x.profit_h)}</td></tr>`).join('')
    }</tbody></table>`;
  } else pb.innerHTML = '<div class="empty">داده‌ای نیست.</div>';
  const box = $('costs-box');
  if (!c.items.length) box.innerHTML = '<div class="empty">هزینه‌ای ثبت نشده.</div>';
  else {
    box.innerHTML = `<table><thead><tr><th>ماه</th><th>مبلغ</th><th>یادداشت</th><th></th></tr></thead><tbody>${
      c.items.map(i => `<tr>
        <td>${esc(i.year_month_fa || i.year_month)}<div class="mut">${esc(i.year_month)}</div></td>
        <td class="num">${esc(i.amount_h)}</td>
        <td class="mut">${esc(i.note||'')}</td>
        <td style="white-space:nowrap">
          <button class="ghost cost-edit" type="button" data-id="${i.id}" data-ym="${esc(i.year_month)}" data-amt="${i.amount_toman}" data-note="${esc(i.note||'')}">ویرایش</button>
          <button class="danger cost-del" type="button" data-id="${i.id}">حذف</button>
        </td>
      </tr>`).join('')
    }</tbody></table>`;
    box.querySelectorAll('.cost-del').forEach(btn => {
      btn.onclick = async () => {
        if (!confirm('این ردیف هزینه حذف شود؟')) return;
        try {
          const d = await api('api/costs', {action: 'delete', id: Number(btn.dataset.id)});
          flash(d.message || 'حذف شد.', 'ok');
          loadCosts();
        } catch (e) { flash(e.message, 'err'); }
      };
    });
    box.querySelectorAll('.cost-edit').forEach(btn => {
      btn.onclick = async () => {
        const curAmt = Number(btn.dataset.amt || 0);
        const curNote = btn.dataset.note || '';
        const curYm = btn.dataset.ym || '';
        const amtS = prompt('مبلغ تومان:', String(curAmt));
        if (amtS === null) return;
        const noteS = prompt('یادداشت:', curNote);
        if (noteS === null) return;
        const ymS = prompt('ماه شمسی (مثل 1405-07):', curYm);
        if (ymS === null) return;
        try {
          const d = await api('api/costs', {
            action: 'update',
            id: Number(btn.dataset.id),
            amount: Number(amtS),
            note: noteS,
            year_month: ymS,
          });
          flash(d.message || 'ویرایش شد.', 'ok');
          loadCosts();
        } catch (e) { flash(e.message, 'err'); }
      };
    });
  }
}
function fmtGibClient(n){
  n = Number(n||0);
  if (!n) return '۰';
  const gib = n / (1024**3);
  if (gib >= 1) return gib.toLocaleString('fa-IR', {maximumFractionDigits: 2}) + ' گیگ';
  const mib = n / (1024**2);
  if (mib >= 1) return mib.toLocaleString('fa-IR', {maximumFractionDigits: 1}) + ' مگ';
  return Math.round(n).toLocaleString('fa-IR') + ' بایت';
}
async function loadWaives(){
  const d = await api('api/waives');
  if (!d) return;
  const box = $('waives-box');
  const items = d.items || [];
  if (!items.length){ box.innerHTML = '<div class="empty">درخواست حذفی وجود ندارد</div>'; return; }
  box.innerHTML = `<table><thead><tr><th>زمان</th><th>ادمین</th><th>کاربر</th><th>مصرف</th><th>سقف / بدهی</th><th>مبلغ</th><th>دلیل</th><th>انقضا</th><th></th></tr></thead><tbody>${
    items.map(w => `<tr>
      <td data-label="زمان">${new Date(w.ts*1000).toLocaleString('fa-IR')}</td>
      <td data-label="ادمین">#${w.admin_id}</td>
      <td data-label="کاربر"><b>${esc(w.username)}</b><div class="mut">id=${w.user_id}</div></td>
      <td data-label="مصرف" class="num"><b>${esc(w.used_h || fmtGibClient(w.used_bytes))}</b></td>
      <td data-label="سقف / بدهی حجم" class="mut" style="font-size:12px">سقف ${esc(w.limit_h || fmtGibClient(w.limit_bytes))}<div>بدهی حجم ${esc(w.delta_h || fmtGibClient(w.delta_bytes))}</div></td>
      <td data-label="مبلغ (تومان)" class="num">${Number(w.toman||0).toLocaleString('fa-IR')}</td>
      <td data-label="دلیل" class="mut" style="font-size:12px">${esc(w.reason||'')}<div>توسط ${esc(w.requested_by||'')}</div></td>
      <td data-label="انقضا">${new Date(w.expires_ts*1000).toLocaleString('fa-IR')}</td>
      <td data-label="وضعیت درخواست">${readOnly ? (w.status||'pending') : `<button class="btn wa-ok" data-id="${w.id}" type="button">تأیید</button> <button class="ghost wa-no" data-id="${w.id}" type="button">رد</button>`}</td>
    </tr>`).join('')}</tbody></table>`;
  if (!readOnly) {
    box.querySelectorAll('.wa-ok').forEach(b => b.onclick = () => decideWaive(Number(b.dataset.id), true));
    box.querySelectorAll('.wa-no').forEach(b => b.onclick = () => decideWaive(Number(b.dataset.id), false));
  }
}
async function decideWaive(id, approve){
  if (!confirm(approve ? 'بخشش تأیید شود؟ بدهی این یوزر صفر می‌شود.' : 'درخواست رد شود؟')) return;
  try {
    const d = await api('api/waive/decide', {id, approve});
    flash(d.message || 'انجام شد.', 'ok');
    loadWaives();
  } catch (e) { flash(e.message, 'err'); }
}
$('cost-save') && ($('cost-save').onclick = async () => {
  try {
    const d = await api('api/costs', {
      action: 'add',
      year_month: $('cost-ym').value,
      amount: Number($('cost-amt').value||0),
      note: $('cost-note').value||'',
    });
    flash(d.message || 'ردیف هزینه اضافه شد.', 'ok');
    $('cost-amt').value = '';
    $('cost-note').value = '';
    loadCosts();
  } catch (e) { flash(e.message, 'err'); }
});
function fillBrandForm(d){
  const b = (d && d.brand) || d || {};
  if ($('brand-top')) $('brand-top').value = d.pay_top_bar || b.top_bar || '';
  if ($('brand-slogan')) $('brand-slogan').value = d.pay_slogan || b.slogan || '';
  if ($('brand-welcome-title')) $('brand-welcome-title').value = d.pay_welcome_title || b.welcome_title || '';
  if ($('brand-welcome-body')) $('brand-welcome-body').value = d.pay_welcome_body || b.welcome_body || '';
  if ($('brand-biz')) $('brand-biz').value = d.pay_business_name || b.business_name || '';
  if ($('brand-phone')) $('brand-phone').value = d.pay_support_phone || b.support_phone || '';
  if ($('brand-tg')) $('brand-tg').value = d.pay_support_telegram || b.support_telegram || '';
}
let smsPage = 1;
const SMS_PAGE_SIZE = 20;
function renderSmsLog(d){
  const box = $('sms-log');
  const pager = $('sms-pager');
  if (!box) return;
  if (!d.recent || !d.recent.length) {
    box.innerHTML = '<div class="empty">هنوز پیامکی نیامده.</div>';
    if (pager) pager.style.display = 'none';
    return;
  }
  box.innerHTML = `<div class="table-wrap"><table><thead><tr><th>زمان</th><th>فرستنده</th><th>مبلغ</th><th>وضعیت</th><th>توضیح</th></tr></thead><tbody>${
    d.recent.map(r => `<tr>
      <td>${new Date(r.ts*1000).toLocaleString('fa-IR')}</td>
      <td>${esc(r.sender)}</td>
      <td class="num">${r.amount!=null ? Number(r.amount).toLocaleString('fa-IR') : '-'}</td>
      <td>${esc(r.status)}</td>
      <td class="mut" style="font-size:12px">${esc(r.detail||'')}${r.admin_id?(' · #'+r.admin_id):''}</td>
    </tr>`).join('')}</tbody></table></div>`;
  const pages = Number(d.sms_pages || 1);
  const page = Number(d.sms_page || 1);
  smsPage = page;
  if (pager) {
    pager.style.display = pages > 1 ? 'flex' : 'none';
    if ($('sms-page-label')) {
      $('sms-page-label').textContent =
        'صفحه ' + page.toLocaleString('fa-IR') + ' از ' + pages.toLocaleString('fa-IR')
        + ' · ' + Number(d.sms_total || 0).toLocaleString('fa-IR') + ' پیامک';
    }
    if ($('sms-prev')) $('sms-prev').disabled = page <= 1;
    if ($('sms-next')) $('sms-next').disabled = page >= pages;
  }
}
async function loadSettings(page){
  if (page != null) smsPage = Number(page) || 1;
  const d = await api('api/settings?sms_page=' + smsPage + '&sms_page_size=' + SMS_PAGE_SIZE);
  if (!d) return;
  fillBrandForm(d);
  $('sms-enabled').checked = !!d.sms_enabled;
  $('sms-senders').value = d.sms_senders || '';
  $('sms-account').value = d.sms_account || '';
  $('sms-digits').value = d.sms_suffix_digits || 3;
  $('sms-tg').checked = !!d.sms_notify_telegram;
  $('sms-url').textContent = d.webhook_url || '';
  $('sms-token').textContent = d.sms_token || '';
  renderSmsLog(d);
}
if ($('sms-prev')) $('sms-prev').onclick = () => { if (smsPage > 1) loadSettings(smsPage - 1); };
if ($('sms-next')) $('sms-next').onclick = () => loadSettings(smsPage + 1);
$('brand-save') && ($('brand-save').onclick = async () => {
  try {
    await api('api/settings', {
      pay_top_bar: $('brand-top').value,
      pay_slogan: $('brand-slogan').value,
      pay_welcome_title: $('brand-welcome-title').value,
      pay_welcome_body: $('brand-welcome-body').value,
      pay_business_name: $('brand-biz').value,
      pay_support_phone: $('brand-phone').value,
      pay_support_telegram: $('brand-tg').value,
    });
    flash('برند /pay/ ذخیره شد.', 'ok');
    loadSettings();
  } catch (e) { flash(e.message, 'err'); }
});
$('sms-save') && ($('sms-save').onclick = async () => {
  try {
    const d = await api('api/settings', {
      sms_enabled: $('sms-enabled').checked,
      sms_senders: $('sms-senders').value,
      sms_account: $('sms-account').value,
      sms_suffix_digits: Number($('sms-digits').value||3),
      sms_notify_telegram: $('sms-tg').checked,
    });
    flash('تنظیمات پیامک ذخیره شد.', 'ok');
    $('sms-url').textContent = d.webhook_url || '';
    $('sms-token').textContent = d.sms_token || '';
    loadSettings();
  } catch (e) { flash(e.message, 'err'); }
});
$('sms-regen') && ($('sms-regen').onclick = async () => {
  if (!confirm('توکن قبلی باطل می‌شود. اپ گوشی را هم باید آپدیت کنید. ادامه؟')) return;
  try {
    const d = await api('api/settings', {regen_token: true});
    flash('توکن جدید ساخته شد.', 'ok');
    $('sms-token').textContent = d.sms_token || '';
    $('sms-url').textContent = d.webhook_url || '';
  } catch (e) { flash(e.message, 'err'); }
});
function bindAdminActions(){
  if ($('only-delta')) $('only-delta').onchange = () => { if (lastAdmin) renderAdmin(lastAdmin, lastHist); };
  if ($('report-copy')) $('report-copy').onclick = () => copyReport();
  if ($('report-dl')) $('report-dl').onclick = () => downloadReport();
  if ($('save-price')) $('save-price').onclick = async () => {
    const targetId = Number(adminId);
    if (readOnly && targetId === meAdminId) {
      flash('نمی‌توانید قیمت حساب خودتان را عوض کنید.', 'err');
      return;
    }
    try {
      const d = await api('api/price', {admin_id: targetId, price: Number($('price').value)});
      flash('قیمت ذخیره شد.', 'ok'); renderAdmin(d, await api('api/history?id='+adminId));
    } catch (e) { flash(e.message, 'err'); }
  };
  if ($('baseline')) $('baseline').onclick = async () => {
    const net = lastAdmin && lastAdmin.network;
    const q = net
      ? 'سقف کل شبکه (مدیر ارشد + مدیران) بدون دریافت ثبت شود؟'
      : 'سقف فعلی بدون دریافت ثبت شود؟ دوره‌های بعد فقط افزایش سقف حساب می‌شود.';
    if (!confirm(q)) return;
    try { const d = await api('api/settle', {admin_id: Number(adminId), kind:'baseline'}); flash(d.message,'ok'); loadAdmin(); }
    catch (e) { flash(e.message,'err'); }
  };
  if ($('charge')) $('charge').onclick = async () => {
    if (!lastAdmin) return;
    const net = lastAdmin.network;
    const total = net ? Number(net.total) || 0 : Number(lastAdmin.total) || 0;
    const totalH = net ? net.total_h : lastAdmin.total_h;
    const paidEl = $('paid');
    const paid = Number(paidEl && paidEl.value !== '' ? paidEl.value : total);
    if (!Number.isFinite(paid) || paid < 0) { flash('مبلغ دریافتی نامعتبر است.', 'err'); return; }
    if (paid > total) { flash('مبلغ دریافتی بیشتر از مجموع بدهی است.', 'err'); return; }
    const remain = total - paid;
    const msg = remain > 0
      ? ((net ? 'بدهی شبکه ' : 'مجموع بدهی ') + totalH + ' · دریافتی ' + paid.toLocaleString('fa-IR') + ' · بدهی باقی ' + remain.toLocaleString('fa-IR') + '.\\nدوره بسته می‌شود و مانده روی مدیر ارشد می‌ماند. ادامه؟')
      : ((net ? 'تسویه کامل شبکه ' : 'تسویه کامل ') + totalH + ' ثبت شود؟');
    if (!confirm(msg)) return;
    try {
      const d = await api('api/settle', {admin_id: Number(adminId), kind:'charge', paid});
      flash(d.message,'ok'); loadAdmin();
    } catch (e) { flash(e.message,'err'); }
  };
}
bindAdminActions();
</script>
</body>
</html>
"""



def load_pay_html() -> str:
    """Decoy shop landing for /pay/ (dark static HTML)."""
    for root in (Path(__file__).resolve().parent, Path("/usr/local/lib/settle-web")):
        fp = root / "pay_portal.html"
        if fp.is_file():
            return fp.read_text(encoding="utf-8")
    return (
        "<!doctype html><meta charset=utf-8><title>shop</title>"
        "<p>pay_portal.html missing</p>"
    )



PAGES = {"/", "/index.html", "/docs", "/settings", "/monthly", "/costs", "/waives", "/shop"}
PAY_PAGES = {"/pay", "/pay/"}


def settings_payload(
    req_host: str = "",
    forwarded_proto: str = "",
    *,
    sms_page: int = 1,
    sms_page_size: int = 20,
) -> dict:
    cfg = sms_settings()
    brand = pay_brand_public()
    # Always show the public nginx URL phones must use (not loopback).
    origin = _public_panel_base(req_host, forwarded_proto)
    base = f"{origin}/settle"
    token = cfg["sms_token"]
    sms = list_sms(page=sms_page, page_size=sms_page_size)
    return {
        "sms_enabled": cfg.get("sms_enabled") == "1",
        "sms_senders": cfg.get("sms_senders") or "",
        "sms_account": cfg.get("sms_account") or "",
        "sms_suffix_digits": as_int(cfg.get("sms_suffix_digits"), 3),
        "sms_notify_telegram": cfg.get("sms_notify_telegram") != "0",
        "sms_token": token,
        "webhook_url": f"{base}/api/sms?token={token}",
        "recent": sms["items"],
        "sms_page": sms["page"],
        "sms_page_size": sms["page_size"],
        "sms_total": sms["total"],
        "sms_pages": sms["pages"],
        "brand": brand,
        "pay_top_bar": brand.get("top_bar") or "",
        "pay_slogan": brand.get("slogan") or "",
        "pay_welcome_title": brand.get("welcome_title") or "",
        "pay_welcome_body": brand.get("welcome_body") or "",
        "pay_business_name": brand.get("business_name") or "",
        "pay_support_phone": brand.get("support_phone") or "",
        "pay_support_telegram": brand.get("support_telegram") or "",
    }


def save_sms_settings(data: dict) -> dict:
    if data.get("regen_token"):
        setting_set("sms_token", secrets.token_urlsafe(24))
    if "sms_enabled" in data:
        setting_set("sms_enabled", "1" if data.get("sms_enabled") else "0")
    if "sms_senders" in data:
        senders = ",".join(
            s.strip() for s in str(data.get("sms_senders") or "").split(",") if s.strip()
        )
        setting_set("sms_senders", senders or "B.QMEHRIRAN")
    if "sms_account" in data:
        setting_set("sms_account", re.sub(r"\D", "", str(data.get("sms_account") or "")))
    if "sms_suffix_digits" in data:
        digits = as_int(data.get("sms_suffix_digits"), 3)
        setting_set("sms_suffix_digits", str(max(1, min(6, digits))))
    if "sms_notify_telegram" in data:
        setting_set("sms_notify_telegram", "1" if data.get("sms_notify_telegram") else "0")
    return sms_settings()


class Handler(BaseHTTPRequestHandler):
    server_version = "settle-web/1"

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        return

    def _cookie(self) -> str:
        raw = self.headers.get("Cookie") or ""
        name = _cfg.get("COOKIE_NAME") or "settleweb"
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    def _session(self) -> dict | None:
        info = session_info(self._cookie())
        if info and info["role"] == "ro" and not admin_active(info["admin_id"]):
            return None
        return info

    def _client_ip(self) -> str:
        return (self.headers.get("X-Real-IP") or self.client_address[0] or "").strip()

    def _secure(self) -> bool:
        return (self.headers.get("X-Forwarded-Proto") or "").lower() == "https"

    def _send(self, code: int, body: bytes, ctype: str, extra: list[tuple[str, str]] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        for k, v in extra or []:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > 200_000:
            return {}
        raw = self.rfile.read(n) if n else b"{}"
        try:
            obj = json.loads(raw.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            return {}
        return obj if isinstance(obj, dict) else {}

    def _read_form(self) -> dict[str, str]:
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        q = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
        return {k: (v[-1] if v else "") for k, v in q.items()}

    def _set_cookie_header(self, token: str, clear: bool = False, max_age: int = OPERATOR_TTL) -> tuple[str, str]:
        name = _cfg.get("COOKIE_NAME") or "settleweb"
        flags = "HttpOnly; SameSite=Strict; Path=/"
        if self._secure():
            flags += "; Secure"
        if clear:
            return "Set-Cookie", f"{name}=; Max-Age=0; {flags}"
        return "Set-Cookie", f"{name}={token}; Max-Age={max_age}; {flags}"

    def _ok(self, obj: dict, code: int = 200) -> None:
        self._send(*json_bytes(obj, code))

    def _fail(self, msg: str, code: int = 400) -> None:
        self._send(*json_bytes({"error": msg}, code))

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        raw_path = parsed.path or "/"
        path = raw_path.rstrip("/") or "/"
        # Fonts/assets for settle UI (no auth). Browser: /settle/static/... → here /static/...
        if raw_path.startswith("/static/"):
            self._pay_static(raw_path[len("/static/") :])
            return
        # Public customer pay portal (no login).
        if path == "/pay" or raw_path.startswith("/pay/"):
            self._pay_get(parsed, path if path == "/pay" else raw_path)
            return
        try:
            sess = self._session()
        except Exception as e:  # noqa: BLE001
            self._fail(str(e), 500)
            return
        if path in ("/manager-103.apk","/manager-102.apk","/mobile.webmanifest","/icon192.png","/icon512.png","/worker.js"):
            owner_mobile.get(self,path,sess,_sign("install-manifest-v2"))
            return
        if path in PAGES:
            if not sess:
                html = LOGIN_HTML.replace("ERR", "")
                if owner_mobile.paired(self,sys.modules[__name__]):
                    html = owner_mobile.login(html)
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
                return
            extra = []
            if owner_mobile.owner(sess):
                extra.append(("Set-Cookie", "settle_mobile="+_sign("owner-mobile-v1")+
                              "; Secure; HttpOnly; SameSite=Strict; Path=/settle/; Max-Age=15552000"))
            self._send(200, render_app_html(sess), "text/html; charset=utf-8", extra)
            return
        if not sess:
            self._send(*json_bytes({"error": "auth"}, 401))
            return
        q = parse_qs(parsed.query)
        is_op = sess["role"] == "op"
        try:
            if path == "/manager":
                self._send(200,render_tool_page(sess,path),"text/html; charset=utf-8")
                return
            if path == "/api/manager":
                import manager
                self._ok(manager.handle(sys.modules[__name__],sess,{}))
                return
            if path == "/bots":
                self._send(200,render_tool_page(sess,path),"text/html; charset=utf-8")
                return
            if path == "/api/bots":
                import stores
                self._ok(stores.handle(sys.modules[__name__],sess,{}))
                return
            if path == "/api/performance":
                self._ok(sales_performance.report(sys.modules[__name__],sess))
                return
            if path in ("/customers", "/api/customers"):
                if not customer_access(sess):
                    self._fail("دسترسی ندارید.", 403)
                elif path == "/customers":
                    self._send(200, render_tool_page(sess,path),
                               "text/html; charset=utf-8")
                else:
                    self._ok(customers.dashboard(sys.modules[__name__], sess["admin_id"]))
                return
            if path in ("/limits", "/api/limits"):
                if not is_op:
                    self._fail("دسترسی ندارید.",403)
                elif path == "/limits":
                    self._send(200,render_tool_page(sess,path),"text/html; charset=utf-8")
                else:
                    with closing(db()) as conn:
                        self._ok(controls.dashboard(conn,PG_PATH,DEFAULT_PRICE,q))
                return
            if path in ("/audit", "/api/audit"):
                if not is_op:
                    self._fail("دسترسی ندارید.", 403)
                elif path == "/audit":
                    self._send(200, render_tool_page(sess,path),
                               "text/html; charset=utf-8")
                elif not PG_PATH.is_file():
                    self._fail("منبع محلی برای تطبیق در دسترس نیست.", 503)
                else:
                    self._ok(shadow_sales.sync(_cfg["DB_PATH"], PG_PATH, DEFAULT_PRICE))
                return
            if path == "/api/shop/list":
                self._shop_list(sess, q)
                return
            if path == "/api/shop":
                aid = sess["admin_id"] if not is_op else as_int((q.get("id") or ["0"])[0])
                if is_op and aid < 1:
                    aid = as_int((q.get("id") or ["0"])[0])
                if not is_op:
                    aid = sess["admin_id"]
                if aid < 1:
                    self._fail("ادمین نامعتبر است.")
                    return
                self._ok(shop_payload(aid))
                return
            if path == "/api/me":
                me = {
                    "role": sess["role"],
                    "admin_id": sess["admin_id"],
                    "parent_username": "",
                    "username": "",
                }
                if not is_op:
                    aid = int(sess["admin_id"])
                    rows = panel_query("SELECT username FROM admins WHERE id=?", [aid])
                    me["username"] = (rows[0].get("username") if rows else "") or ""
                    kids = children_of(aid)
                    me["parent_id"] = parent_of(aid)
                    me["child_ids"] = kids
                    me["is_parent"] = bool(kids)
                    me["is_child"] = me["parent_id"] is not None
                    if me["parent_id"]:
                        prows = panel_query(
                            "SELECT username FROM admins WHERE id=?", [me["parent_id"]]
                        )
                        me["parent_username"] = (
                            (prows[0].get("username") if prows else "")
                            or f"#{me['parent_id']}"
                        )
                else:
                    me["is_parent"] = False
                    me["is_child"] = False
                    me["child_ids"] = []
                    me["parent_id"] = None
                    # مالک (ادمین ۱) یا نمایش نام اپراتور
                    oid = int(sess["admin_id"] or 0) or 1
                    rows = panel_query("SELECT username FROM admins WHERE id=?", [oid])
                    me["username"] = (
                        (rows[0].get("username") if rows else "")
                        or (_cfg.get("AUTH_USER") or "settle")
                    )
                    if int(sess["admin_id"] or 0) < 1:
                        me["admin_id"] = 0
                self._ok(me)
                return
            if path == "/api/admins":
                if is_op:
                    self._ok(list_admins())
                    return
                aid = int(sess["admin_id"])
                kids = children_of(aid)
                if not kids:
                    self._fail("دسترسی ندارید.", 403)
                    return
                self._ok(list_admins(scope_ids=[aid] + kids))
                return
            if path in ("/api/admin", "/api/history"):
                if is_op:
                    aid = int((q.get("id") or ["0"])[0])
                else:
                    req = int((q.get("id") or [str(sess["admin_id"])])[0] or sess["admin_id"])
                    aid = req if can_view_admin(sess, req) else int(sess["admin_id"])
                    if not can_view_admin(sess, aid):
                        self._fail("دسترسی ندارید.", 403)
                        return
                if aid < 1:
                    self._fail("ادمین نامعتبر است.")
                    return
                if not is_op and not can_view_admin(sess, aid):
                    self._fail("دسترسی ندارید.", 403)
                    return
                if path == "/api/admin":
                    result = build_rows(aid)
                    if PG_PATH.is_file():
                        with closing(db()) as conn:
                            pol = controls.evaluate(conn,controls.owners(PG_PATH),DEFAULT_PRICE,time.time()).get(aid)
                        if pol and (pol["monthly"] or pol["credit"] or pol["reason"]):
                            result["sale_control"] = {k:pol[k] for k in (
                                "monthly","credit","grace","ceiling","due","amount","reason","month","day","overdue")}
                    if not is_op and aid == int(sess["admin_id"]) and not result.get("is_child"):
                        card = (sms_settings().get("sms_account") or "").strip()
                        if re.fullmatch(r"\d{16}", card):
                            result["settlement_card_number"] = "".join(str(int(digit)) for digit in card)
                    self._ok(result)
                else:
                    self._ok(history_payload(aid))
                return
            if path == "/api/settings":
                if not is_op:
                    self._fail("دسترسی ندارید.", 403)
                    return
                host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
                proto = self.headers.get("X-Forwarded-Proto") or ""
                sms_page = as_int((q.get("sms_page") or ["1"])[0], 1)
                sms_size = as_int((q.get("sms_page_size") or ["20"])[0], 20)
                self._ok(
                    settings_payload(
                        host, proto, sms_page=sms_page, sms_page_size=sms_size
                    )
                )
                return
            if path == "/api/monthly":
                months = as_int((q.get("months") or ["12"])[0], 12)
                if is_op:
                    aid = as_int((q.get("id") or ["0"])[0]) or None if q.get("id") else None
                else:
                    req = as_int((q.get("id") or [str(sess["admin_id"])])[0], sess["admin_id"])
                    if not can_view_admin(sess, req):
                        self._fail("دسترسی ندارید.", 403)
                        return
                    aid = req
                self._ok(monthly_payload(months=months, admin_id=aid))
                return
            if path == "/api/costs":
                if not is_op:
                    self._fail("دسترسی ندارید.", 403)
                    return
                self._ok(costs_payload())
                return
            if path == "/api/waives":
                conn = db()
                try:
                    if is_op:
                        items = ledger.list_waives(conn, status="pending", limit=80)
                    else:
                        aid = int(sess["admin_id"])
                        kids = children_of(aid)
                        if kids:
                            items = []
                            for wid in [aid] + kids:
                                items.extend(
                                    ledger.list_waives(
                                        conn, admin_id=wid, status="pending", limit=40
                                    )
                                )
                        else:
                            items = ledger.list_waives(
                                conn, admin_id=aid, status="pending", limit=40
                            )
                    conn.commit()
                finally:
                    conn.close()
                for it in items:
                    it["used_h"] = fmt_gib(int(it.get("used_bytes") or 0))
                    it["limit_h"] = fmt_gib(int(it.get("limit_bytes") or 0))
                    it["delta_h"] = fmt_gib(int(it.get("delta_bytes") or 0))
                self._ok({"items": items})
                return
        except Exception as e:  # noqa: BLE001
            self._fail(str(e), 500)
            return
        self._send(404, b"not found", "text/plain")

    def _pay_get(self, parsed, path: str) -> None:
        q = parse_qs(parsed.query)
        if path.startswith("/pay/r/"):
            try:
                resolve_shop(path[len("/pay/r/"):].removesuffix("/") or "invalid")
            except ValueError:
                self._send(404, "لینک فروشگاه نامعتبر یا غیرفعال است.".encode(), "text/plain; charset=utf-8")
                return
            path = "/pay/"
        if path in ("/pay", "/pay/"):
            self._send(200, load_pay_html().encode("utf-8"), "text/html; charset=utf-8")
            return
        if path.startswith("/pay/static/"):
            self._pay_static(path[len("/pay/static/") :])
            return
        try:
            if path == "/pay/api/brand":
                self._ok(pay_brand_public())
                return
            if path == "/pay/api/catalog":
                if "admin_id" in q:
                    raise ValueError("از لینک اختصاصی فروشنده استفاده کنید.")
                self._ok(public_signup_catalog(resolve_shop(q.get("shop", [""])[0])))
                return
            if path == "/pay/api/lookup":
                self._fail("صفحه را تازه کنید.",405)
                return
            if path == "/pay/api/order":
                oid = as_int((q.get("id") or ["0"])[0])
                with closing(db()) as conn:
                    order = pay.get_order(conn, oid) if 0 < oid < 2**63 else None
                pub = pay_order_status(order, self.headers.get("Cookie", ""))
                if pub is None:
                    self._fail("برای پیگیری، از همان مرورگر ثبت سفارش استفاده کنید.",403)
                    return
                self._ok({"order": pub})
                return
        except ValueError as e:
            self._fail(str(e), 400)
            return
        except Exception as e:  # noqa: BLE001
            self._fail("دریافت اطلاعات پرداخت ممکن نشد.", 500)
            return
        self._send(404, b"not found", "text/plain")

    def _pay_static(self, name: str) -> None:
        # Only allow simple filenames under settle-web/static/
        safe = Path(name).name
        if not safe or safe != name or ".." in name:
            self._send(404, b"not found", "text/plain")
            return
        roots = [
            Path(__file__).resolve().parent / "static",
            Path("/usr/local/lib/settle-web/static"),
        ]
        for root in roots:
            fp = root / safe
            if fp.is_file():
                data = fp.read_bytes()
                ctype = "application/octet-stream"
                if safe.endswith(".woff2"):
                    ctype = "font/woff2"
                elif safe.endswith(".woff"):
                    ctype = "font/woff"
                elif safe.endswith(".css"):
                    ctype = "text/css; charset=utf-8"
                elif safe.endswith(".js"):
                    ctype = "text/javascript; charset=utf-8"
                self._send(
                    200,
                    data,
                    ctype,
                    [("Cache-Control", "public, max-age=86400")],
                )
                return
        self._send(404, b"not found", "text/plain")

    def _pay_created(self, result):
        order = result["order"]
        cookie = (f"__Secure-shpay-{order['id']}={order['receipt']}; "
                  f"Path=/pay/api/; Max-Age={PAY_RECEIPT_TTL}; Secure; HttpOnly; SameSite=Strict")
        result["order"] = customer_order(order)
        self._send(*json_bytes(result), [("Set-Cookie",cookie)])

    def _pay_post(self, path: str) -> None:
        data = self._read_json()
        if self.headers.get("Content-Type","").split(";")[0].strip().lower() != "application/json" or self.headers.get("Sec-Fetch-Site") == "cross-site":
            self._fail("درخواست نامعتبر است.",403)
            return
        ip = self.client_address[0]
        if ip in ("127.0.0.1","::1"):
            ip = self.headers.get("X-Forwarded-For","").split(",")[-1].strip() or self._client_ip()
        if not pay_request_allowed(ip, "lookup" if path == "/pay/api/lookup" else "create"):
            self._fail("تعداد درخواست‌ها زیاد است. یک دقیقه دیگر تلاش کنید.",429)
            return
        cookies = self.headers.get("Cookie","")
        try:
            if path == "/pay/api/lookup":
                self._ok(pay_lookup_public(str(data.get("username") or ""),cookies))
                return
            if path == "/pay/api/order":
                self._pay_created(create_pay_order_for_user(
                    str(data.get("username") or ""),as_int(data.get("plan_id")),cookies))
                return
            if path == "/pay/api/signup":
                if "admin_id" in data:
                    raise ValueError("از لینک اختصاصی فروشنده استفاده کنید.")
                self._pay_created(create_pay_signup_order(
                    mobile=str(data.get("mobile") or ""),
                    name=str(data.get("name") or data.get("display_name") or ""),
                    plan_id=as_int(data.get("plan_id")),admin_id=resolve_shop(data.get("shop", ""))))
                return
        except ValueError as e:
            self._fail(str(e),400)
            return
        except Exception:
            self._fail("وضعیت سفارش را از پشتیبانی پیگیری کنید. دوباره پرداخت نکنید.",500)
            return
        self._send(404, b"not found", "text/plain")

    def _shop_list(self, sess: dict, query: dict, *, hide_id: int = 0) -> None:
        admin_id = (
            as_int((query.get("id") or ["0"])[0]) if sess["role"] == "op" else sess["admin_id"]
        )
        if admin_id < 1:
            self._fail("ادمین نامعتبر است.")
            return
        kind = (query.get("kind") or [""])[0]
        page = as_int((query.get("page") or ["1"])[0], 1)
        self._ok(shop_list_payload(admin_id, kind, page, hide_id=hide_id))

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path.rstrip("/") or "/"
        if path == "/login":
            self._login()
            return
        if path == "/logout":
            self._send(302, b"", "text/plain", [self._set_cookie_header("", clear=True), ("Location", ".")])
            return
        if path == "/api/sms":
            self._sms_ingest()
            return
        if path.startswith("/pay"):
            self._pay_post(path)
            return
        try:
            sess = self._session()
        except Exception as e:  # noqa: BLE001
            self._fail(str(e), 500)
            return
        if path.startswith("/mobile/"):
            owner_mobile.post(self,sys.modules[__name__],path,sess)
            return
        if not sess:
            self._send(*json_bytes({"error": "auth"}, 401))
            return
        is_op = sess["role"] == "op"
        data = self._read_json()
        try:
            if path == "/api/manager":
                if self.headers.get("X-Manager-Action")!="1":
                    self._fail("درخواست نامعتبر",403)
                    return
                import manager
                try:self._ok(manager.handle(sys.modules[__name__],sess,data))
                except ValueError as exc:self._fail(str(exc)[:120],400)
                except Exception:self._fail("وضعیت را دوباره بررسی کنید.",500)
                return
            if path == "/api/bots":
                if self.headers.get("X-Store-Action")!="1":
                    self._fail("درخواست نامعتبر",403)
                    return
                import stores
                try:self._ok(stores.handle(sys.modules[__name__],sess,data))
                except stores.Invalid as e:self._fail(str(e),400)
                except Exception:self._fail("عملیات کامل نشد. وضعیت را تازه کنید.",500)
                return
            if path == "/api/customers":
                if not customer_access(sess) or self.headers.get("X-Customer-Action") != "1":
                    self._fail("دسترسی ندارید.", 403)
                elif data.get("action") == "subscription":
                    self._ok(customers.subscription(sys.modules[__name__], sess["admin_id"], data))
                elif data.get("action") in ("devices", "forget"):
                    self._ok(device_access.manage(sys.modules[__name__], sess["admin_id"], data))
                else:
                    self._ok(customers.change(sys.modules[__name__], sess["admin_id"], data))
                return
            if path == "/api/limits":
                if not is_op or self.headers.get("X-Sale-Policy") != "1":
                    self._fail("دسترسی ندارید.",403)
                else:
                    with closing(db()) as conn:
                        self._ok({"admins":controls.refresh(conn,PG_PATH,DEFAULT_PRICE,data)})
                return
            if path == "/api/audit/classify":
                if not is_op or self.headers.get("X-Shadow-Review") != "1":
                    self._fail("دسترسی ندارید.", 403)
                    return
                shadow_sales.classify(_cfg["DB_PATH"], PG_PATH, DEFAULT_PRICE, data, sess["admin_id"])
                self._ok({"ok": True})
                return
            if path == "/api/shop/list":
                hide_id = as_int(data.get("hide_id"))
                if hide_id < 1:
                    self._fail("مورد نامعتبر است.")
                    return
                self._shop_list(sess, parse_qs(urlparse(self.path).query), hide_id=hide_id)
                return
            if path == "/api/shop":
                aid = sess["admin_id"] if not is_op else as_int(data.get("admin_id") or sess["admin_id"])
                if not is_op:
                    aid = sess["admin_id"]
                if is_op and as_int(data.get("admin_id")) >= 1:
                    aid = as_int(data.get("admin_id"))
                if aid < 1:
                    self._fail("ادمین نامعتبر است.")
                    return
                action = str(data.get("action") or "card").lower()
                if action == "approve_order":
                    self._ok(
                        approve_pay_order(
                            as_int(data.get("id") or data.get("order_id")),
                            admin_id=None if is_op else aid,
                        )
                    )
                    return
                if action == "reject_order":
                    self._ok(
                        reject_pay_order(
                            as_int(data.get("id") or data.get("order_id")),
                            admin_id=None if is_op else aid,
                        )
                    )
                    return
                conn = db()
                try:
                    if action == "card":
                        pay.set_seller_shop(
                            conn,
                            aid,
                            card_number=str(data.get("card_number") or ""),
                            card_name=str(data.get("card_name") or ""),
                            business_name=str(data.get("business_name") or ""),
                            telegram_channel=str(data.get("telegram_channel") or ""),
                            support_phone=str(data.get("support_phone") or ""),
                            support_telegram=str(data.get("support_telegram") or ""),
                            slogan=str(data.get("slogan") or ""),
                            pay_confirm_mode=str(data.get("pay_confirm_mode") or "manual"),
                            pay_suffix_digits=(
                                as_int(data.get("pay_suffix_digits"), 3)
                                if data.get("pay_suffix_digits") is not None
                                else None
                            ),
                        )
                        self._ok({"ok": True, "message": "تنظیمات فروش ذخیره شد.", **shop_payload(aid)})
                        return
                    if action == "add_plan":
                        pay.add_plan(
                            conn,
                            stars=data.get("stars",0),
                            admin_id=aid,
                            title=str(data.get("title") or ""),
                            gib=float(data.get("gib") or 0),
                            days=as_int(data.get("days")),
                            hours=as_int(data.get("hours")),
                            price_toman=as_int(data.get("price_toman") or data.get("price")),
                            user_count=as_int(data.get("user_count") or data.get("users") or 1),
                            description=str(data.get("description") or ""),
                            promo=bool(data.get("promo")),
                        )
                        self._ok({"ok": True, "message": "پلن اضافه شد.", **shop_payload(aid)})
                        return
                    if action == "update_plan":
                        pay.update_plan(
                            conn,
                            as_int(data.get("id") or data.get("plan_id")),
                            stars=data.get("stars"),
                            admin_id=None if is_op else aid,
                            title=None if data.get("title") is None else str(data.get("title") or ""),
                            gib=None if data.get("gib") in (None, "") else float(data.get("gib")),
                            days=None if data.get("days") in (None, "") else as_int(data.get("days")),
                            hours=None if data.get("hours") in (None, "") else as_int(data.get("hours")),
                            price_toman=(
                                None
                                if data.get("price_toman") in (None, "") and data.get("price") in (None, "")
                                else as_int(data.get("price_toman") or data.get("price"))
                            ),
                            user_count=(
                                None
                                if data.get("user_count") in (None, "") and data.get("users") in (None, "")
                                else as_int(data.get("user_count") or data.get("users"))
                            ),
                            active=None if data.get("active") is None else bool(data.get("active")),
                            fair_use=None if data.get("fair_use") is None else bool(data.get("fair_use")),
                            promo=None if data.get("promo") is None else bool(data.get("promo")),
                            description=None if data.get("description") is None else str(data.get("description") or ""),
                        )
                        self._ok({"ok": True, "message": "پلن به‌روز شد.", **shop_payload(aid)})
                        return
                    if action == "delete_plan":
                        pay.delete_plan(
                            conn,
                            as_int(data.get("id") or data.get("plan_id")),
                            admin_id=None if is_op else aid,
                        )
                        self._ok({"ok": True, "message": "پلن حذف شد.", **shop_payload(aid)})
                        return
                finally:
                    conn.close()
                self._fail("عملیات فروشگاه نامعتبر است.")
                return
            if path == "/api/waive/request":
                aid = sess["admin_id"] if not is_op else as_int(data.get("admin_id"))
                if is_op and aid < 1:
                    aid = as_int(data.get("admin_id"))
                if not is_op:
                    req = as_int(data.get("admin_id") or sess["admin_id"])
                    if not can_view_admin(sess, req):
                        self._fail("دسترسی ندارید.", 403)
                        return
                    aid = req
                uid = as_int(data.get("user_id"))
                if aid < 1 or uid < 1:
                    self._fail("ادمین یا کاربر نامعتبر است.")
                    return
                who = "مدیر" if is_op else f"ادمین#{sess['admin_id']}"
                if is_op:
                    try:
                        rows = panel_query("SELECT username FROM admins WHERE id=?", [aid])
                        if rows:
                            who = f"مدیر/{rows[0].get('username') or aid}"
                    except Exception:
                        pass
                else:
                    try:
                        rows = panel_query(
                            "SELECT username FROM admins WHERE id=?", [sess["admin_id"]]
                        )
                        who = (rows[0].get("username") if rows else "") or who
                    except Exception:
                        pass
                self._ok(
                    request_waive(aid, uid, str(data.get("reason") or ""), who)
                )
                return
            if path == "/api/waive/decide":
                if not is_op:
                    self._fail("فقط مدیر می‌تواند تأیید/رد کند.", 403)
                    return
                rid = as_int(data.get("id"))
                if rid < 1:
                    self._fail("شناسه درخواست نامعتبر است.")
                    return
                approve = bool(data.get("approve"))
                self._ok(decide_waive_request(rid, approve))
                return
            if path == "/api/costs":
                if not is_op:
                    self._fail("دسترسی ندارید.", 403)
                    return
                action = str(data.get("action") or "add").lower()
                if action == "delete":
                    self._ok(remove_cost(as_int(data.get("id"))))
                    return
                if action == "update":
                    self._ok(
                        edit_cost(
                            as_int(data.get("id")),
                            amount=as_int(data.get("amount")) if data.get("amount") not in (None, "") else None,
                            note=None if data.get("note") is None else str(data.get("note") or ""),
                            year_month=(
                                None
                                if data.get("year_month") in (None, "")
                                else str(data.get("year_month") or "")
                            ),
                        )
                    )
                    return
                self._ok(
                    save_cost(
                        str(data.get("year_month") or ""),
                        as_int(data.get("amount")),
                        str(data.get("note") or ""),
                    )
                )
                return
            if path == "/api/agency":
                if not is_op:
                    self._fail("فقط مدیر می‌تواند زیرمجموعه تعیین کند.", 403)
                    return
                aid = as_int(data.get("admin_id"))
                raw_parent = data.get("parent_id", None)
                if raw_parent in ("", None):
                    parent = None
                else:
                    parent = as_int(raw_parent)
                    if parent < 1:
                        parent = None
                self._ok(set_agency(aid, parent))
                return
            if path == "/api/price":
                aid = int(data.get("admin_id") or 0)
                price = int(data.get("price") or 0)
                if aid < 1 or price < 1 or price > 10_000_000:
                    self._fail("قیمت نامعتبر است.")
                    return
                if is_op:
                    pass
                else:
                    mine = int(sess["admin_id"])
                    # مدیر ارشد هرگز قیمت حساب خودش را عوض نمی‌کند
                    if aid == mine:
                        self._fail(
                            "نمی‌توانید قیمت حساب خودتان را عوض کنید؛ فقط قیمت مدیران زیرمجموعه.",
                            403,
                        )
                        return
                    if parent_of(aid) != mine:
                        self._fail(
                            "فقط می‌توانید قیمت مدیران زیر نظر خودتان را عوض کنید.",
                            403,
                        )
                        return
                set_price(aid, price)
                self._ok(build_rows(aid))
                return
            if not is_op:
                self._fail("ثبت تسویه فقط با حساب مدیر ممکن است.", 403)
                return
            if path == "/api/manual-sale":
                aid = as_int(data.get("admin_id"))
                result = record_manual_sale(
                    aid,
                    str(data.get("username") or ""),
                    as_int(data.get("amount")),
                    str(data.get("method") or ""),
                    str(data.get("note") or ""),
                )
                self._ok({**result, **build_rows(aid)})
                return
            if path == "/api/settle":
                aid = int(data.get("admin_id") or 0)
                kind = str(data.get("kind") or "")
                if aid < 1:
                    self._fail("ادمین نامعتبر است.")
                    return
                paid = data.get("paid", None)
                if paid is not None and paid != "":
                    try:
                        paid = int(paid)
                    except (TypeError, ValueError):
                        self._fail("مبلغ دریافتی نامعتبر است.")
                        return
                else:
                    paid = None
                # network: true/false/omit — omit = auto (والد با زیرمجموعه ⇒ شبکه)
                net_flag = data.get("network", None)
                if net_flag is None:
                    network = None
                else:
                    network = bool(net_flag)
                self._ok(do_settle(aid, kind, paid=paid, network=network))
                return
            if path == "/api/debt":
                aid = int(data.get("admin_id") or 0)
                try:
                    debt = int(data.get("debt"))
                except (TypeError, ValueError):
                    self._fail("مبلغ بدهی نامعتبر است.")
                    return
                if aid < 1 or debt < 0 or debt > 50_000_000_000:
                    self._fail("بدهی نامعتبر است.")
                    return
                set_debt(aid, debt)
                self._ok(build_rows(aid))
                return
            if path == "/api/settings":
                host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
                proto = self.headers.get("X-Forwarded-Proto") or ""
                save_sms_settings(data)
                brand_keys = (
                    "pay_top_bar",
                    "pay_slogan",
                    "pay_welcome_title",
                    "pay_welcome_body",
                    "pay_business_name",
                    "pay_support_phone",
                    "pay_support_telegram",
                    "top_bar",
                    "slogan",
                    "welcome_title",
                    "welcome_body",
                    "business_name",
                    "support_phone",
                    "support_telegram",
                    "brand",
                )
                if any(k in data for k in brand_keys):
                    payload = dict(data)
                    if isinstance(data.get("brand"), dict):
                        payload.update(data["brand"])
                    save_pay_brand_settings(payload)
                self._ok(settings_payload(host, proto))
                return
        except ValueError as e:
            self._fail(str(e), 400)
            return
        except Exception as e:  # noqa: BLE001
            self._fail(str(e), 500)
            return
        self._send(404, b"not found", "text/plain")

    def _sms_extract_token(self, data: dict) -> str:
        q = parse_qs(urlparse(self.path).query)
        return str(
            (data.get("token") or data.get("secret") or data.get("key") or "")
            or (q.get("token") or q.get("secret") or [""])[0]
            or (self.headers.get("X-Sms-Token") or "")
            or (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
        )

    def _sms_resolve_token(self, got: str) -> tuple[bool, int | None]:
        """Return (ok, seller_admin_id|None). None admin = global op token."""
        got = (got or "").strip()
        if not got:
            return False, None
        expect = ensure_sms_token()
        if expect and hmac.compare_digest(got, expect):
            return True, None
        conn = db()
        try:
            aid = pay.find_admin_by_sms_token(conn, got)
        finally:
            conn.close()
        if aid is not None and aid >= 1:
            return True, int(aid)
        return False, None

    def _sms_ingest(self) -> None:
        ctype = (self.headers.get("Content-Type") or "").lower()
        if "json" in ctype:
            data = self._read_json()
        else:
            data = self._read_form()
        ok, seller_aid = self._sms_resolve_token(self._sms_extract_token(data))
        if not ok:
            self._fail("توکن نامعتبر است.", 401)
            return
        sender = (
            data.get("from")
            or data.get("sender")
            or data.get("address")
            or data.get("number")
            or ""
        )
        body = data.get("text") or data.get("body") or data.get("message") or data.get("sms") or ""
        if isinstance(body, list):
            body = body[-1] if body else ""
        if not str(body).strip():
            self._fail("متن پیامک خالی است.")
            return
        try:
            result = process_sms_webhook(
                str(sender), str(body), seller_admin_id=seller_aid
            )
        except Exception as e:  # noqa: BLE001
            self._fail(str(e), 500)
            return
        code = int(result.pop("code", 200) or 200)
        if not result.get("ok") and code == 200:
            code = 400
        self._ok(result, code)

    def _login_fail(self, msg: str = "ورود نامعتبر است. دوباره تلاش کنید.", code: int = 401) -> None:
        html = LOGIN_HTML.replace("ERR", f'<div class="err">{msg}</div>')
        self._send(code, html.encode("utf-8"), "text/html; charset=utf-8")

    def _login(self) -> None:
        ctype = (self.headers.get("Content-Type") or "").lower()
        data = self._read_json() if "json" in ctype else self._read_form()
        user = (data.get("user") or "").strip()
        password = data.get("pass") or data.get("password") or ""
        if not login_allowed(self._client_ip()):
            self._login_fail("تلاش زیاد بود؛ یک دقیقه صبر کنید.", 429)
            return
        if not user or not password or len(user) > 64 or len(password) > 256:
            self._login_fail()
            return
        if hmac.compare_digest(user, _cfg.get("AUTH_USER") or "settle"):
            if not verify_password(password):
                self._login_fail()
                return
            token, ttl = make_session("op"), OPERATOR_TTL
        else:
            try:
                row = panel_admin_by_name(user)
                if (
                    not row
                    or (row.get("status") or "") != "active"
                    or not panel_login(str(row.get("username") or ""), password)
                ):
                    self._login_fail()
                    return
            except RuntimeError as e:
                self._login_fail(str(e), 503)
                return
            aid = as_int(row.get("id"))
            _admin_status[aid] = (time.time(), True)
            # ادمین ۱ = مالک پنل → دسترسی کامل اپراتور (تنظیمات پیامک، هزینه، …)
            if aid == 1:
                token, ttl = make_session("op", 1), OPERATOR_TTL
            else:
                token, ttl = make_session("ro", aid), RESELLER_TTL
        self._send(
            302,
            b"",
            "text/plain",
            [self._set_cookie_header(token, max_age=ttl), ("Location", ".")],
        )


def _warmup_admin_list() -> None:
    """Prefetch panel users + home list so first browser hit is not a 40s timeout."""
    time.sleep(1.5)
    try:
        if not PG_PATH.is_file():
            _fetch_admins_api()
            _fetch_users_api()
        list_admins()
    except Exception:
        pass


def main() -> None:
    global _cfg
    _cfg = load_cfg()
    if not _cfg.get("AUTH_HASH") or not _cfg.get("SESSION_SECRET"):
        raise SystemExit("missing AUTH_HASH or SESSION_SECRET in config")
    db().close()
    start_scanner()
    if PG_PATH.is_file():
        shadow_sales.start(_cfg["DB_PATH"], PG_PATH, DEFAULT_PRICE)
        controls.start(db,PG_PATH,DEFAULT_PRICE)
    threading.Thread(target=_warmup_admin_list, name="settle-warmup", daemon=True).start()
    listen = _cfg.get("LISTEN") or "127.0.0.1:8789"
    host, _, port_s = listen.rpartition(":")
    httpd = ThreadingHTTPServer((host or "127.0.0.1", int(port_s)), Handler)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
