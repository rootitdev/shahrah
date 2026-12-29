#!/usr/bin/env python3
"""Selected-client adult SNI watch. Stdlib only. Reads Xray access.log, never MITM."""
from __future__ import annotations

import subprocess
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from contextlib import closing
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore

CFG_PATH = Path(os.environ.get("SNI_WATCH_CFG", "/etc/sni-watch/config.env"))
IRAN_TZ = ZoneInfo("Asia/Tehran") if ZoneInfo else None
ACCESS_RE = re.compile(
    r"^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)?"
    r".*?accepted (?P<net>tcp|udp):(?P<dest>\[[^\]]+\]|[^:\s]+):(?P<port>\d+)"
    r".*?(?:email: (?P<email>\S+))?\s*$"
)
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._@+-]{1,128}$")
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.I,
)
PBKDF_ITERS = 200_000
LOGIN_WINDOW = 60.0
LOGIN_MAX = 12

_lock = threading.RLock()
_cfg: dict[str, str] = {}
_adult: set[str] = set()
_watch: dict[str, dict] = {}
_watch_rows: list[dict] = []
_initialized = set()
_resume_from = 0
_login_hits: dict[str, list[float]] = {}
_started = time.time()
_collector_paused = threading.Event()
_collector_stats: dict[str, object] = {
    "lines_ok": 0,
    "adult_seen": 0,
    "matched": 0,
    "last_line_ts": "",
    "last_match_ts": "",
    "last_match_label": "",
    "last_match_domain": "",
    "tail_errors": 0,
    "log_mtime": 0,
    "log_size": 0,
}
# email(pk) -> {log_ts, domain, seen}
_last_seen: dict[str, dict] = {}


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
        "LISTEN": "127.0.0.1:8787",
        # Legacy vpn-infra: tail sni-access first (stdin wrap), then plain access.
        "ACCESS_LOG": "/var/log/xray/sni-access.log",
        "ACCESS_LOGS": (
            "/var/log/xray/sni-access.log,/var/lib/pg-node/logs/access.log"
        ),
        "DB_PATH": "/var/lib/sni-watch/watch.db",
        "DOMAINS_FILE": "/usr/local/lib/sni-watch/adult-domains.txt",
        "EXTRA_DOMAINS": "/etc/sni-watch/extra-domains.txt",
        "AUTH_USER": "watch",
        "COALESCE_SEC": "45",
        "COOKIE_NAME": "sniwatch",
        "USERMAP": "/etc/sni-watch/usermap.json",
        "PANEL_STATUS": "/etc/sni-watch/panel-status.json",
        "RETENTION_DAYS": "2",
        # Public URL prefix when reverse-proxied (panel.example.com/watch/).
        "PUBLIC_BASE": "/watch/",
        "COOKIE_PATH": "/watch",
    }
    d.update(_parse_env(CFG_PATH))
    return d


def _load_domains() -> set[str]:
    names: set[str] = set()
    for path in (
        Path(_cfg.get("DOMAINS_FILE") or ""),
        Path(_cfg.get("EXTRA_DOMAINS") or ""),
    ):
        if not path.exists():
            continue
        for ln in path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip().lower().rstrip(".")
            if not s or s.startswith("#"):
                continue
            names.add(s)
    return names


def db() -> sqlite3.Connection:
    path = Path(_cfg["DB_PATH"])
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    if path in _initialized:
        return conn
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=8000")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS watchlist (
            email TEXT PRIMARY KEY,
            label TEXT NOT NULL DEFAULT '',
            enabled INTEGER NOT NULL DEFAULT 1,
            created REAL NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS hits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            log_ts TEXT NOT NULL,
            email TEXT NOT NULL,
            domain TEXT NOT NULL,
            src TEXT NOT NULL DEFAULT '',
            count INTEGER NOT NULL DEFAULT 1
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS hits_ts ON hits(ts DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS hits_email_ts ON hits(email, ts DESC)")
    cols = {row[1] for row in conn.execute("PRAGMA table_info(watchlist)").fetchall()}
    if "aliases" not in cols:
        conn.execute(
            "ALTER TABLE watchlist ADD COLUMN aliases TEXT NOT NULL DEFAULT ''"
        )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL DEFAULT '')"
    )
    _normalize_watchlist_emails(conn)
    _initialized.add(path)
    return conn


def _normalize_watchlist_emails(conn: sqlite3.Connection) -> None:
    """Lowercase PKs and prefer numeric Xray id when duplicates exist.

    UI always sends lower(email); SQLite WHERE email=? is case-sensitive, so mixed-case
    rows made toggle/delete return not_found.
    """
    row = conn.execute("SELECT v FROM meta WHERE k='watch_email_norm_v2'").fetchone()
    if row and str(row["v"] or "") == "1":
        return
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT email, label, enabled, created, aliases FROM watchlist"
        ).fetchall()
    ]
    if not rows:
        conn.execute(
            "INSERT INTO meta(k,v) VALUES('watch_email_norm_v2','1') "
            "ON CONFLICT(k) DO UPDATE SET v='1'"
        )
        return

    groups: dict[str, list[dict]] = {}
    for r in rows:
        raw = str(r["email"] or "")
        low = raw.lower()
        canon, _lab = _canonical_watch_key(low, str(r.get("label") or ""))
        key = canon if str(canon).isdigit() else low
        groups.setdefault(key, []).append(r)

    for key, items in groups.items():
        preferred = None
        for it in items:
            if str(it["email"]).isdigit():
                preferred = it
                break
        if preferred is None:
            preferred = items[0]
        keep_email = key if str(key).isdigit() else str(preferred["email"]).lower()
        label = next(
            (str(it["label"]) for it in items if str(it.get("label") or "").strip()),
            keep_email,
        )
        enabled = 1 if any(int(it.get("enabled") or 0) for it in items) else 0
        created = min(float(it.get("created") or time.time()) for it in items)
        alias_bits: set[str] = set()
        for it in items:
            for a in str(it.get("aliases") or "").split(","):
                a = a.strip().lower()
                if a and a != keep_email:
                    alias_bits.add(a)
            old = str(it["email"]).lower()
            if old and old != keep_email:
                alias_bits.add(old)
        aliases = ",".join(sorted(alias_bits))
        for it in items:
            old = str(it["email"])
            if old != keep_email:
                conn.execute(
                    "UPDATE hits SET email=? WHERE lower(email)=lower(?)",
                    (keep_email, old),
                )
                conn.execute("DELETE FROM watchlist WHERE email=?", (old,))
        conn.execute(
            "INSERT INTO watchlist(email,label,enabled,created,aliases) VALUES(?,?,?,?,?) "
            "ON CONFLICT(email) DO UPDATE SET label=excluded.label, enabled=excluded.enabled, "
            "aliases=excluded.aliases",
            (keep_email, label[:80], enabled, created, aliases),
        )

    conn.execute(
        "INSERT INTO meta(k,v) VALUES('watch_email_norm_v2','1') "
        "ON CONFLICT(k) DO UPDATE SET v='1'"
    )


def _resolve_watchlist_pk(conn: sqlite3.Connection, seed: str) -> str | None:
    """Map UI email (often lowercased) to the actual watchlist PRIMARY KEY."""
    seed = (seed or "").strip().lower()
    if not seed:
        return None
    row = conn.execute(
        "SELECT email FROM watchlist WHERE lower(email)=? LIMIT 1", (seed,)
    ).fetchone()
    if row:
        return str(row["email"])
    canon, _ = _canonical_watch_key(seed)
    if canon and canon != seed:
        row = conn.execute(
            "SELECT email FROM watchlist WHERE lower(email)=? LIMIT 1", (canon,)
        ).fetchone()
        if row:
            return str(row["email"])
    for r in conn.execute("SELECT email, label, aliases FROM watchlist").fetchall():
        email = str(r["email"])
        keys = {
            k.lower()
            for k in _alias_set(email, r["aliases"] or "", r["label"] or "")
        }
        keys.add(email.lower())
        if seed in keys or (canon and canon in keys):
            return email
    return None


def retention_sec() -> float:
    try:
        days = float(_cfg.get("RETENTION_DAYS") or 2)
    except ValueError:
        days = 2.0
    return max(0.25, days) * 86400


def meta_get(key: str, default: str = "") -> str:
    conn = db()
    try:
        row = conn.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return str(row["v"]) if row else default
    finally:
        conn.close()


def meta_set(key: str, value: str) -> None:
    conn = db()
    try:
        conn.execute(
            "INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (key, value),
        )
    finally:
        conn.close()


def collector_paused() -> bool:
    return _collector_paused.is_set()


def set_collector_paused(paused: bool) -> None:
    global _resume_from
    with _lock:
        if not paused and collector_paused():
            with closing(db()) as conn:
                for path in log_paths():
                    if path.exists():
                        read_batch(conn, path, discard=True)
            _resume_from = int(time.time()) + 1
            meta_set("resume_from", str(_resume_from))
        meta_set("collector_paused", "1" if paused else "0")
        if paused:
            _collector_paused.set()
        else:
            _collector_paused.clear()


def fmt_when_iran(ts: float) -> str:
    """Human time in Asia/Tehran: امروز/دیروز + ساعت."""
    if IRAN_TZ is not None:
        now = datetime.now(IRAN_TZ)
        dt = datetime.fromtimestamp(float(ts), IRAN_TZ)
    else:
        # Fallback: fixed +03:30 offset
        offset = timedelta(hours=3, minutes=30)
        now = datetime.utcnow() + offset
        dt = datetime.utcfromtimestamp(float(ts)) + offset
    clock = f"{dt.hour:02d}:{dt.minute:02d}"
    delta_days = (now.date() - dt.date()).days
    if delta_days == 0:
        return f"امروز {clock}"
    if delta_days == 1:
        return f"دیروز {clock}"
    if 2 <= delta_days <= 6:
        return f"{delta_days} روز پیش {clock}"
    return f"{dt.year}/{dt.month:02d}/{dt.day:02d} {clock}"


def iran_day_start_ts() -> float:
    if IRAN_TZ is not None:
        now = datetime.now(IRAN_TZ)
        start = datetime(now.year, now.month, now.day, tzinfo=IRAN_TZ)
        return start.timestamp()
    offset = timedelta(hours=3, minutes=30)
    now = datetime.utcnow() + offset
    start = datetime(now.year, now.month, now.day) - offset
    return start.timestamp()


def clear_hits() -> int:
    conn = db()
    try:
        n = conn.execute("SELECT COUNT(*) FROM hits").fetchone()[0]
        conn.execute("DELETE FROM hits")
    finally:
        conn.close()
    with _lock:
        _last_seen.clear()
        _collector_stats.update(last_match_domain="",last_match_label="",last_match_ts="")
    return int(n)


def _usermap() -> dict[str, str]:
    path = Path(_cfg.get("USERMAP") or "/etc/sni-watch/usermap.json")
    try:
        st = path.stat()
        return _cached_map(path, st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        return {}


@lru_cache(maxsize=2)
def _cached_map(path, mtime, size, inode):
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    out: dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            ks, vs = str(k).strip().lower(), str(v).strip().lower()
            if EMAIL_RE.match(ks) and EMAIL_RE.match(vs):
                out[ks] = vs
    return out


def _panel_status() -> dict[str, dict]:
    path = Path(_cfg.get("PANEL_STATUS") or "/etc/sni-watch/panel-status.json")
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict] = {}
    for k, v in raw.items():
        if isinstance(v, dict):
            out[str(k).strip().lower()] = v
    return out


def _status_meta(status: str) -> tuple[str, str]:
    s = (status or "?").strip().lower()
    mapping = {
        "active": ("فعال", "st-active"),
        "limited": ("لیمیت", "st-limited"),
        "disabled": ("خاموش", "st-disabled"),
        "expired": ("منقضی", "st-expired"),
        "on_hold": ("نگهداری", "st-hold"),
        "missing": ("حذف‌شده از پنل", "st-missing"),
        "unknown": ("نامشخص", "st-unknown"),
    }
    return mapping.get(s, (status or "نامشخص", "st-unknown"))


def _canonical_watch_key(seed: str, label: str = "") -> tuple[str, str]:
    """Prefer numeric Xray email as PK; keep human name as label."""
    seed = (seed or "").strip().lower()
    lab = (label or "").strip()
    umap = _usermap()
    candidates = [seed]
    if lab:
        candidates.append(lab.lower())
    for c in candidates:
        if not c:
            continue
        if c.isdigit():
            return c, (lab or seed)
        v = str(umap.get(c) or "").strip().lower()
        if v.isdigit():
            return v, (lab or c)
        for k, val in umap.items():
            ks, vs = str(k).strip().lower(), str(val).strip().lower()
            if vs == c and ks.isdigit():
                return ks, (lab or c)
    return seed, (lab or seed)


def _watch_panel_uid(email: str, label: str, aliases: str) -> str:
    umap = _usermap()
    seeds = [email, label, *(a.strip() for a in (aliases or "").split(","))]
    for s in seeds:
        sl = str(s or "").strip().lower()
        if not sl:
            continue
        if sl.isdigit():
            return sl
        if sl in umap:
            v = str(umap[sl]).strip().lower()
            if v.isdigit():
                return v
            return v
    return ""


def _enrich_client(email: str, label: str, enabled: bool, aliases: str) -> dict:
    uid = _watch_panel_uid(email, label, aliases)
    st_map = _panel_status()
    info = st_map.get(uid) if uid else None
    if info is None and email:
        for v in st_map.values():
            if isinstance(v, dict) and str(v.get("watch_email") or "").lower() == email.lower():
                info = v
                break
    if info is None:
        # No status file yet → unknown; if we have aliases/id but no status entry, treat as missing
        raw_status = "missing" if (uid or st_map) else "unknown"
    else:
        raw_status = str(info.get("status") or "?").lower()
    label_fa, css = _status_meta(raw_status)
    return {
        "email": email,
        "label": label,
        "enabled": enabled,
        "aliases": aliases,
        "panel_id": uid,
        "panel_status": raw_status,
        "status_label": label_fa,
        "status_class": css,
        "attention": raw_status in {"limited", "missing", "expired", "disabled"},
    }


def _alias_set(email: str, aliases: str, label: str) -> list[str]:
    umap = _usermap()
    seen: set[str] = set()
    seeds = [
        email,
        label,
        *(a.strip() for a in (aliases or "").split(",")),
    ]
    for s in list(seeds):
        mapped = umap.get(str(s or "").strip().lower(), "")
        if mapped:
            seeds.append(mapped)
    # Any panel name/id/uuid that resolves to the same Xray email.
    targets = {str(x).strip().lower() for x in seeds if str(x).strip()}
    for k, v in umap.items():
        ks, vs = str(k).strip().lower(), str(v).strip().lower()
        if ks in targets or vs in targets:
            targets.add(ks)
            targets.add(vs)
    keys: list[str] = []
    for s in sorted(targets):
        if not s or not EMAIL_RE.match(s) or s in seen:
            continue
        seen.add(s)
        keys.append(s)
    return keys


def log_paths() -> list[Path]:
    raw = _cfg.get("ACCESS_LOGS") or _cfg.get("ACCESS_LOG") or ""
    out: list[Path] = []
    seen: set[str] = set()
    for part in raw.split(","):
        p = part.strip()
        if not p or p in seen:
            continue
        seen.add(p)
        out.append(Path(p))
    return out or [Path("/var/log/xray/sni-access.log")]


def refresh_watch() -> None:
    with _lock:
        _refresh_watch_locked()


def _refresh_watch_locked() -> None:
    global _watch, _watch_rows
    conn = db()
    rows = conn.execute(
        "SELECT email, label, enabled, aliases, created FROM watchlist"
    ).fetchall()
    resumes = dict(conn.execute("SELECT k,v FROM meta WHERE k LIKE 'resume:%'"))
    conn.close()
    by_key: dict[str, dict] = {}
    unique: list[dict] = []
    for r in rows:
        email = str(r["email"]).lower()
        meta = {
            "email": email,
            "label": r["label"] or r["email"],
            "enabled": bool(r["enabled"]),
            "start": int(r["created"]),
            "resumed": int(resumes.get("resume:"+email, 0)),
        }
        unique.append(meta)
        for key in _alias_set(email, r["aliases"] or "", r["label"] or ""):
            by_key[key] = meta
    _watch = by_key
    _watch_rows = unique
    for key in list(_last_seen):
        if not by_key.get(key, {}).get("enabled"):
            _last_seen.pop(key, None)


def list_clients() -> list[dict]:
    refresh_watch()
    conn = db()
    try:
        rows = conn.execute(
            "SELECT email, label, enabled, aliases FROM watchlist ORDER BY email"
        ).fetchall()
    finally:
        conn.close()
    clients = []
    for row in rows:
        email = str(row["email"]).lower()
        aliases = ",".join(
            k for k in _alias_set(email, row["aliases"] or "", row["label"] or "") if k != email
        )
        client = _enrich_client(
            email,
            row["label"] or row["email"],
            bool(row["enabled"]),
            aliases,
        )
        seen = (_last_seen.get(email) or {}) if row["enabled"] else {}
        client["last_seen_ts"] = str(seen.get("log_ts") or "")
        client["last_seen_domain"] = str(seen.get("domain") or "")
        client["seen_lines"] = int(seen.get("seen") or 0)
        clients.append(client)
    clients.sort(key=lambda c: (0 if c.get("attention") else 1, c.get("label") or ""))
    return clients


def collector_status() -> dict:
    paths = log_paths()
    files = []
    for p in paths:
        try:
            st = p.stat()
            files.append(
                {
                    "path": str(p),
                    "exists": True,
                    "size": int(st.st_size),
                    "mtime": int(st.st_mtime),
                }
            )
        except OSError:
            files.append({"path": str(p), "exists": False, "size": 0, "mtime": 0})
    return {
        "paused": collector_paused(),
        "watched": sum(1 for row in _watch_rows if row.get("enabled")),
        "total_clients": len(_watch_rows),
        "logs": files,
        "adult_domains": len(_adult),
        "lines_ok": int(_collector_stats.get("lines_ok") or 0),
        "adult_seen": int(_collector_stats.get("adult_seen") or 0),
        "matched": int(_collector_stats.get("matched") or 0),
        "last_line_ts": str(_collector_stats.get("last_line_ts") or ""),
        "last_match_ts": str(_collector_stats.get("last_match_ts") or ""),
        "last_match_label": str(_collector_stats.get("last_match_label") or ""),
        "last_match_domain": str(_collector_stats.get("last_match_domain") or ""),
        "healthy": time.time() - _collector_stats.get("heartbeat", 0) < 15,
        "fresh": any(f["exists"] and 0 <= time.time()-f["mtime"] < 120 for f in files),
        "tail_errors": int(_collector_stats.get("tail_errors") or 0),
        "log_mtime": int(_collector_stats.get("log_mtime") or 0),
        "log_size": int(_collector_stats.get("log_size") or 0),
    }


def _host_only(dest: str) -> str:
    """Strip port / brackets from access-log destination → bare hostname."""
    host = (dest or "").strip().strip("[]").lower().rstrip(".")
    if not host:
        return ""
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    # hostname:443 or ipv4:443 — keep IPv6 out
    if host.count(":") == 1 and not host.startswith(":"):
        left, _, right = host.partition(":")
        if right.isdigit():
            host = left
    return host.rstrip(".")


def is_adult(host: str) -> bool:
    host = _host_only(host)
    if not host or IPV4_RE.match(host) or ":" in host:
        return False
    parts = host.split(".")
    for i in range(len(parts) - 1):
        if ".".join(parts[i:]) in _adult:
            return True
    return False


def parse_line(line: str) -> dict | None:
    m = ACCESS_RE.search(line.strip())
    if not m:
        return None
    email = (m.group("email") or "").strip().rstrip(",")
    dest = _host_only(m.group("dest") or "")
    if not email or not dest:
        return None
    if IPV4_RE.match(dest) or dest.startswith("::") or dest.count(":") >= 2:
        return None
    return {
        "log_ts": m.group("ts"),
        "email": email,
        "domain": dest,
    }


def _resolve_watch_meta(email: str, mapping=None) -> dict | None:
    """Match log email (numeric id / uuid / username) → enabled watchlist row."""
    seed = (email or "").strip().lower()
    if not seed:
        return None
    with _lock:
        meta = _watch.get(seed)
        if meta:
            return meta
        mapped = (mapping if mapping is not None else _usermap()).get(seed)
        if mapped:
            meta = _watch.get(mapped)
            if meta:
                return meta
        # usermap may point id→id; also try reverse via aliases already in _watch
        return None


def ingest_line(conn, line, now, mapping=None):
    if collector_paused():
        return
    ev = parse_line(line)
    if not ev:
        return
    _collector_stats["lines_ok"] += 1
    _collector_stats["last_line_ts"] = ev["log_ts"]
    meta = _resolve_watch_meta(ev["email"], mapping)
    if not meta or not meta["enabled"]:
        return
    ts = datetime.strptime(ev["log_ts"], "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    if ts < max(_resume_from, meta.get("start", 0), meta.get("resumed", 0)) or not now - retention_sec() <= ts <= now + 60:
        return
    email, domain = meta["email"], ev["domain"]
    _last_seen[email] = dict(log_ts=ev["log_ts"], domain=domain, ts=ts,
                             seen=_last_seen.get(email, {}).get("seen", 0) + 1,
                             label=meta["label"])
    if not is_adult(domain):
        return
    _collector_stats["adult_seen"] += 1
    window = float(_cfg.get("COALESCE_SEC") or 120)
    # Keep groups within a single Tehran calendar day, even after restart.
    start = datetime.fromtimestamp(ts, IRAN_TZ).replace(hour=0, minute=0, second=0, microsecond=0)
    row = conn.execute(
        "SELECT id FROM hits WHERE email=? AND domain=? AND ts>=? AND ts<=? ORDER BY ts DESC LIMIT 1",
        (email, domain, max(start.timestamp(), ts-window), ts)
    ).fetchone()
    values = (ts, ev["log_ts"], "")
    if row:
        conn.execute("UPDATE hits SET ts=?,log_ts=?,src=?,count=count+1 WHERE id=?", (*values, row[0]))
    else:
        conn.execute("INSERT INTO hits(ts,log_ts,src,email,domain) VALUES (?,?,?,?,?)",
                     (*values, email, domain))
    _collector_stats["matched"] += 1
    _collector_stats.update(last_match_ts=ev["log_ts"], last_match_label=meta["label"],
                            last_match_domain=domain)


def read_batch(conn, path, discard=False):
    """Commit a complete-line offset and its events in the same transaction."""
    key = "tail:" + str(path)
    with path.open("rb") as stream:
        st = os.fstat(stream.fileno())
        saved = conn.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        pos = st.st_size
        if saved and not discard and not collector_paused():
            inode, pos, marker = json.loads(saved[0])
            if inode != st.st_ino or pos > st.st_size:
                pos = 0
            elif pos:
                stream.seek(max(0, pos-64))
                if hashlib.sha256(stream.read(min(pos, 64))).hexdigest() != marker:
                    pos = 0  # copytruncate with rapid regrowth
            if pos == st.st_size and inode == st.st_ino:
                return False
        elif saved and json.loads(saved[0])[:2] == [st.st_ino, pos]:
            return False
        stream.seek(pos)
        data = stream.read(256 * 1024) if not discard and not collector_paused() else b""
        end = data.rfind(b"\n") + 1
        if data and not end and len(data) == 256 * 1024:
            pos += len(data)
            _collector_stats["tail_errors"] += 1
        pos += end
        stream.seek(max(0, pos-64))
        marker = hashlib.sha256(stream.read(min(pos, 64))).hexdigest()
        now = time.time()
        mapping = _usermap() if end else {}
        conn.execute("BEGIN IMMEDIATE")
        with conn:
            for line in data[:end].splitlines():
                try:
                    ingest_line(conn, line.decode("utf8", "replace"), now, mapping)
                except (ValueError, OverflowError):
                    _collector_stats["tail_errors"] += 1
            conn.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)",
                         (key, json.dumps([st.st_ino, pos, marker])))
        _collector_stats.update(log_size=st.st_size, log_mtime=int(st.st_mtime))
        return pos < st.st_size and bool(end)


def prune_hits():
    cutoff = time.time() - retention_sec()
    with closing(db()) as conn:
        conn.execute("DELETE FROM hits WHERE ts < ?", (cutoff,))
    for key, value in list(_last_seen.items()):
        if value.get("ts", 0) < cutoff:
            _last_seen.pop(key, None)


def follow_log():
    last_prune = last_refresh = 0
    with closing(db()) as conn:
        while True:
            busy = False
            try:
                now = time.monotonic()
                with _lock:
                    if now - last_refresh > 5:
                        refresh_watch()
                        last_refresh = now
                    if now - last_prune > 600:
                        prune_hits()
                        last_prune = now
                    for path in log_paths():
                        try:
                            busy |= read_batch(conn, path)
                        except OSError:
                            _collector_stats["tail_errors"] += 1
                    _collector_stats["heartbeat"] = time.time()
            except Exception:
                conn.rollback()
                _collector_stats["tail_errors"] += 1
            time.sleep(0.02 if busy else 0.6)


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


def make_session() -> str:
    exp = str(int(time.time()) + 7 * 24 * 3600)
    user = _cfg.get("AUTH_USER") or "watch"
    msg = f"{exp}:{user}".encode()
    sig = hmac.new(
        (_cfg.get("SESSION_SECRET") or "").encode(), msg, hashlib.sha256
    ).hexdigest()
    return f"{exp}:{sig}"


def valid_session(token: str) -> bool:
    if not token or ":" not in token:
        return False
    exp_s, sig = token.split(":", 1)
    try:
        exp = int(exp_s)
    except ValueError:
        return False
    if exp < int(time.time()):
        return False
    user = _cfg.get("AUTH_USER") or "watch"
    msg = f"{exp}:{user}".encode()
    expect = hmac.new(
        (_cfg.get("SESSION_SECRET") or "").encode(), msg, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(sig, expect)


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


LOGIN_HTML = """<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>دیده‌بان</title>
<style>
:root { --bg:#0b1220; --card:#152036; --line:#243656; --txt:#e8eef9; --mut:#8aa0c2; --acc:#fb7185; --ok:#34d399; }
* { box-sizing:border-box; }
body { margin:0; min-height:100vh; font-family:Tahoma,Vazirmatn,sans-serif; background:radial-gradient(1200px 500px at 80% -10%, #1e3a5f 0%, var(--bg) 55%); color:var(--txt); display:flex; align-items:center; justify-content:center; }
form { width:min(420px,92vw); background:var(--card); border:1px solid var(--line); border-radius:18px; padding:28px 24px 22px; box-shadow:0 20px 50px #0007; }
h1 { margin:0 0 6px; font-size:22px; }
p { margin:0 0 18px; color:var(--mut); font-size:13px; }
label { display:block; font-size:12px; color:var(--mut); margin:12px 0 6px; }
input { width:100%; padding:11px 12px; border-radius:10px; border:1px solid var(--line); background:#0d1728; color:var(--txt); font-size:15px; }
button { width:100%; margin-top:18px; padding:12px; border:0; border-radius:11px; background:linear-gradient(180deg,#fb7185,#e11d48); color:#fff; font-weight:700; cursor:pointer; }
.err { background:#3f1d2a; color:#fecdd3; padding:8px 10px; border-radius:8px; margin-bottom:12px; font-size:13px; }
@font-face{font-family:Yekan;src:url('/settle/static/IRANYekanX-Medium.woff2') format('woff2');font-display:swap}
body,input,button{font-family:Yekan,Tahoma,sans-serif;line-height:1.8}
input{font-size:16px}
button{background:#10766e}
h1{color:#65e8d8}
</style>
</head>
<body>
<form method="post" action="login">
<h1>دیده‌بان</h1>
<p>فقط کلاینت‌هایی که خودتان انتخاب کنید. محتوای صفحات ذخیره نمی‌شود.</p>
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

def render_app_html() -> bytes:
    base = (_cfg.get("PUBLIC_BASE") or "/watch/").strip() or "/watch/"
    if not base.endswith("/"):
        base += "/"
    html = APP_HTML.replace("__PUBLIC_BASE__", base, 1)
    return html.encode("utf-8")


APP_HTML = """<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<base href="__PUBLIC_BASE__">
<title>دیده‌بان</title>
<style>
:root { --bg:#0b1220; --card:#121c2f; --line:#243656; --txt:#e8eef9; --mut:#8aa0c2; --acc:#fb7185; --ok:#34d399; --side:#0e1728; }
* { box-sizing:border-box; }
html { -webkit-text-size-adjust:100%; }
body { margin:0; font-family:Tahoma,Vazirmatn,sans-serif; background:var(--bg); color:var(--txt); overflow-x:hidden; max-width:100vw; padding-bottom:env(safe-area-inset-bottom); }
.shell { display:grid; grid-template-columns:240px 1fr; min-height:100vh; min-width:0; max-width:100%; }
aside.menu { background:var(--side); border-left:1px solid var(--line); padding:18px 12px; position:sticky; top:0; height:100vh; }
.app-bar { display:none; }
.menu-backdrop { display:none; }
.brand { font-weight:800; padding:8px 12px 16px; font-size:16px; min-width:0; }
.brand span { display:block; color:var(--mut); font-weight:400; font-size:11px; margin-top:4px; }
.mi { display:block; padding:10px 12px; border-radius:10px; color:var(--txt); text-decoration:none; margin-bottom:6px; }
.mi:hover { background:#18263d; }
.mi.active { background:#1d4ed8; color:#fff; }
.icon-btn {
  display:inline-flex; align-items:center; justify-content:center;
  width:42px; height:42px; padding:0; border-radius:10px;
  background:transparent; color:var(--mut); border:1px solid var(--line); cursor:pointer; flex:0 0 auto;
}
.icon-btn svg { width:18px; height:18px; display:block; }
.work { min-width:0; max-width:100%; overflow-x:hidden; }
header { display:flex; justify-content:space-between; align-items:center; gap:16px; padding:16px 22px; border-bottom:1px solid var(--line); position:sticky; top:0; background:#0b1220ee; backdrop-filter:blur(8px); z-index:2; flex-wrap:wrap; }
.actions { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
h1 { margin:0; font-size:18px; }
.sub { color:var(--mut); font-size:12px; margin-top:3px; }
.banner { margin:0 16px; margin-top:12px; padding:10px 14px; border-radius:12px; background:#3f2a12; color:#fdba74; font-size:13px; display:none; }
.banner.on { display:block; }
.status-strip {
  margin:0 16px; margin-top:10px; padding:10px 12px; border-radius:12px;
  background:linear-gradient(180deg,#122036,#0d1728); border:1px solid var(--line); color:var(--mut); font-size:12px; line-height:1.7;
}
.status-strip b { color:#e2e8f0; font-weight:700; }
.status-strip .dot { display:inline-block; width:8px; height:8px; border-radius:50%; margin-left:6px; vertical-align:middle; background:#34d399; box-shadow:0 0 0 3px #34d39933; }
.status-strip .dot.off { background:#f87171; box-shadow:0 0 0 3px #f8717133; }
.hint-box { margin:0 0 12px; padding:10px 12px; border-radius:10px; background:#0d1728; border:1px dashed var(--line); color:var(--mut); font-size:12px; line-height:1.7; }
.grid { display:grid; grid-template-columns:minmax(28rem, 0.92fr) minmax(0, 1.15fr); gap:16px; padding:16px; align-items:start; }
.card { background:var(--card); border:1px solid var(--line); border-radius:16px; padding:16px 18px; min-width:0; }
h2 { margin:0 0 10px; font-size:15px; }
label, .hint { display:block; color:var(--mut); font-size:12px; margin:8px 0 4px; line-height:1.6; }
input, select { width:100%; padding:11px 12px; border-radius:9px; border:1px solid var(--line); background:#0d1728; color:var(--txt); font-size:16px; font-family:inherit; }
.row { display:flex; gap:8px; min-width:0; }
.row > * { flex:1; min-width:0; }
button { border:0; border-radius:9px; padding:11px 12px; cursor:pointer; font-weight:700; font-family:inherit; font-size:14px; min-height:42px; }
.btn { background:#1d4ed8; color:#fff; }
.danger { background:#7f1d1d; color:#fecaca; }
.warn { background:#7c2d12; color:#fed7aa; }
.ghost { background:transparent; color:var(--mut); border:1px solid var(--line); }
.item { display:flex; justify-content:space-between; gap:12px; align-items:flex-start; padding:12px 0; border-bottom:1px solid #1c2a44; min-width:0; }
.item:last-child { border:0; }
.item-actions { display:flex; flex:0 0 auto; align-items:center; gap:8px; flex-wrap:wrap; justify-content:flex-end; max-width:48%; }
.icon-btn { min-width:42px; padding:8px 10px; font-size:17px; line-height:1; }
.pill { font-size:11px; padding:3px 9px; border-radius:999px; white-space:nowrap; font-weight:700; }
.on { background:#064e3b; color:var(--ok); }
.off { background:#3f1d2a; color:#fda4af; }
.st-active { background:#064e3b; color:#6ee7b7; }
.st-limited { background:#7c2d12; color:#fdba74; border:1px solid #ea580c; }
.st-disabled { background:#1e293b; color:#94a3b8; }
.st-expired { background:#7f1d1d; color:#fecaca; }
.st-hold { background:#312e81; color:#c7d2fe; }
.st-missing { background:#450a0a; color:#fda4af; border:1px solid #f87171; }
.st-unknown { background:#334155; color:#e2e8f0; }
.item.row-limited { background:linear-gradient(90deg, #7c2d1222, transparent); border-radius:10px; padding-right:8px; }
.item.row-missing { background:linear-gradient(90deg, #7f1d1d33, transparent); border-radius:10px; padding-right:8px; }
.item .name-missing { color:#fda4af; text-decoration:line-through; }
.hit { display:grid; grid-template-columns:1fr auto; gap:12px; padding:12px 0; border-bottom:1px solid #1c2a44; font-size:13px; align-items:start; }
.hit:last-child { border:0; }
.dom { color:var(--acc); font-weight:700; word-break:break-all; }
.mut { color:var(--mut); }
.empty { color:var(--mut); padding:24px 8px; text-align:center; }
.time { text-align:left; color:var(--mut); white-space:nowrap; }
.cnt { display:inline-block; margin-top:4px; font-size:11px; padding:2px 8px; border-radius:999px; background:#1e293b; color:#cbd5e1; }
.hits-head { display:flex; gap:12px; align-items:flex-start; justify-content:space-between; flex-wrap:wrap; }
.hits-head select { max-width:240px; }
.docs { padding:20px 28px 48px; max-width:900px; line-height:1.85; }
.docs h1 { font-size:22px; margin-bottom:8px; }
.docs h2 { font-size:17px; margin:28px 0 10px; padding-top:8px; border-top:1px solid var(--line); }
.docs h3 { font-size:14px; margin:18px 0 6px; color:#cbd5e1; }
.docs p, .docs li { color:#dbe4f3; font-size:14px; }
.docs ul, .docs ol { padding-right:20px; }
.docs code, .docs pre { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; }
.docs code { background:#0d1728; padding:1px 6px; border-radius:6px; }
.docs pre { background:#0d1728; border:1px solid var(--line); border-radius:12px; padding:14px; overflow:auto; direction:ltr; text-align:left; -webkit-overflow-scrolling:touch; }
.docs table { width:100%; border-collapse:collapse; font-size:13px; margin:10px 0 16px; display:block; overflow-x:auto; -webkit-overflow-scrolling:touch; }
.docs th, .docs td { border:1px solid var(--line); padding:8px 10px; text-align:right; vertical-align:top; }
.docs th { background:#152036; color:var(--mut); font-weight:700; }
.docs td path, .docs .path { direction:ltr; text-align:left; unicode-bidi:embed; }
.menu-logout { margin-top:14px; padding-top:12px; border-top:1px solid var(--line); }
.menu-logout .icon-btn { width:100%; height:42px; gap:8px; font-size:13px; font-weight:700; color:#cbd5e1; }
@media (max-width:900px) {
  .shell { grid-template-columns:1fr; width:100%; }
  .app-bar {
    display:flex !important; align-items:center; justify-content:space-between; gap:10px;
    position:sticky; top:0; z-index:40; padding:10px 12px;
    padding-top:max(10px, env(safe-area-inset-top, 0px));
    background:var(--side); border-bottom:1px solid var(--line);
  }
  .app-bar .brand { padding:0; flex:1; min-width:0; font-size:15px; }
  .menu-backdrop {
    display:none; position:fixed; inset:0; z-index:50;
    background:rgba(2,6,23,.55); backdrop-filter:blur(2px);
  }
  .menu-backdrop.on { display:block; }
  aside.menu {
    position:fixed; top:0; right:0; bottom:0; z-index:60;
    width:min(300px, 86vw); height:auto; max-height:100%;
    display:flex; flex-direction:column; gap:4px;
    padding:18px 14px; padding-top:max(18px, env(safe-area-inset-top, 0px));
    border:0; border-left:1px solid var(--line);
    overflow-y:auto; -webkit-overflow-scrolling:touch;
    transform:translateX(105%); transition:transform .22s ease;
    box-shadow:-12px 0 40px rgba(0,0,0,.35);
    pointer-events:none;
  }
  aside.menu.open { transform:translateX(0); pointer-events:auto; }
  aside.menu .brand { display:none; }
  aside.menu .mi { margin:0; padding:14px; font-size:15px; background:#152036; border:1px solid var(--line); }
  .menu-logout { margin-top:auto; }
  body.menu-open { overflow:hidden; }
  .work header { flex-direction:column; align-items:stretch; padding:12px; gap:10px; position:static; }
  .work header .logout-form { display:none !important; }
  .actions { display:grid; grid-template-columns:1fr 1fr; width:100%; gap:8px; }
  .actions button, .actions form { width:100%; margin:0; }
  .actions form { display:contents; }
  .grid { grid-template-columns:1fr; padding:10px; gap:10px; }
  .card { padding:14px; border-radius:14px; }
  h1 { font-size:16px; }
  .banner { margin:10px; }
  .row.add-row { flex-direction:column; }
  .item { flex-direction:column; gap:10px; }
  .item-actions { max-width:100%; width:100%; justify-content:stretch; }
  .item-actions .pill { flex:1 1 auto; text-align:center; }
  .item-actions button { flex:1 1 calc(50% - 4px); min-width:0; }
  .hits-head { flex-direction:column; }
  .hits-head select { max-width:none; width:100%; }
  .hit { grid-template-columns:1fr; gap:6px; }
  .time { text-align:right; }
  .docs { padding:14px 14px 40px; }
  .docs h1 { font-size:18px; }
  .docs pre { font-size:11px; }
}
@font-face{font-family:Yekan;src:url('/settle/static/IRANYekanX-Medium.woff2') format('woff2');font-display:swap}
:root{--bg:#0b1220;--card:#111e31;--line:#263955;--mut:#abbdd5;--side:#101b2c;--acc:#53e0ce}
body,button,select,input{font-family:Yekan,Tahoma,sans-serif;line-height:1.75}
[hidden]{display:none!important}
.brand{color:#65e8d8;font-size:19px}
.mi,.menu .mi{font-size:15px;padding:13px 15px}
aside.menu .mi.active,.btn{background:#10766e;color:white;border-color:#228d81}
button,input,select{min-height:44px;font-size:15px;max-width:100%}
button:disabled{opacity:.5;cursor:default}
:focus-visible{outline:2px solid #62e2d3;outline-offset:3px}
#page-watch header{position:static;padding:20px;gap:12px}
#page-watch h1{font-size:22px}
#page-watch h2{font-size:17px;margin:0 0 12px}
#page-watch .sub,.hint-box,.mut{font-size:13px;line-height:1.9}
#page-watch .grid{display:block;max-width:1200px;margin:auto;padding:18px}
#page-watch .card{padding:20px;border-radius:18px;margin-bottom:16px}
#status-strip{background:linear-gradient(115deg,#112439,#103431);margin:0 0 14px;padding:18px;border:1px solid #26635c;border-radius:18px;font-size:14px;line-height:2;color:#bfd6db}
#status-strip.issue{background:#2a2330;border-color:#764551}
#status-strip b{display:inline-block;font-size:17px}
.tiles,.health{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}
.tiles article{padding:16px;background:var(--card);border:1px solid var(--line);border-radius:16px}
.tiles span,.health span{display:block;color:var(--mut);font-size:13px}
.tiles b{display:block;font-size:24px;color:#eff6ff;margin-top:8px;overflow-wrap:anywhere}
.tiles article:first-child b{color:#61e5d2}
.health{margin:0;gap:16px}
.health b{display:block;margin-top:5px;font-size:16px;overflow-wrap:anywhere}
.section-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.section-head a,.quick{color:#65e8d8;text-decoration:none;font-size:14px}
#watch .item,.hit{padding:16px 4px;overflow-wrap:anywhere;align-items:center}
#watch .item-actions{max-width:100%;gap:8px}
#watch .item b,.dom{font-size:15px}
#watch .pill{padding:5px 10px;font-size:12px}
.search-row{margin:18px 0 12px}
#find{direction:rtl;text-align:right}
#email,.dom{direction:ltr;text-align:left;unicode-bidi:isolate}
#hits,.hit,.hit>div,.hits-head>*{min-width:0}
#page-watch .empty{color:var(--mut);padding:30px 8px;line-height:2;text-align:center}
#page-watch .actions{display:flex;width:auto}
#page-watch .actions button{width:auto}
#page-watch .actions form{display:none}
#watch .item-actions button{min-width:44px}
@media(max-width:900px){
 #page-watch .grid{padding:10px 6px}
 #page-watch header{padding:12px 10px}
 #page-watch .card,#status-strip{padding:14px;margin-bottom:10px}
 #page-watch h1{font-size:19px}
 #page-watch .actions{flex:1 0 100%}
 #page-watch .actions button{flex:1;font-size:14px}
 .tiles,.health{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px;margin-bottom:12px}
 .tiles article{padding:12px}
 .tiles b{font-size:21px}
 .item-actions .pill{min-width:40%}
 .search-row,.add-row,.hits-head{flex-direction:column;align-items:stretch}
 .search-row>*,.add-row>*,.hits-head select{width:100%;font-size:16px}
 .hit .time{display:flex;justify-content:space-between;align-items:center}
 #watch .item{align-items:stretch}
 .hit{align-items:stretch}
}
</style>
</head>
<body>
<div class="shell">
<div class="app-bar">
  <div class="brand">دیده‌بان<span>کلاینت‌های انتخابی</span></div>
  <button type="button" class="icon-btn" id="menu-toggle" aria-label="منو" title="منو">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>
  </button>
</div>
<div class="menu-backdrop" id="menu-backdrop" hidden></div>
<aside class="menu" id="side-menu">
  <div class="brand">دیده‌بان<span>کلاینت‌های انتخابی</span></div>
  <a class="mi" id="nav-watch" href=".">داشبورد</a>
  <a class="mi" id="nav-clients" href="?view=clients">لیست کاربران</a>
  <a class="mi" id="nav-events" href="?view=events">گزارش رخدادها</a>
  <a class="mi" id="nav-docs" href="docs">مستندات</a>
  <div class="menu-logout">
    <form method="post" action="logout">
      <button class="icon-btn" type="submit" aria-label="خروج" title="خروج">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 6H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h4"/><path d="M14 16l4-4-4-4"/><path d="M18 12H9"/></svg>
        <span>خروج</span>
      </button>
    </form>
  </div>
</aside>
<div class="work">
<div id="page-watch">
<details style="margin:12px;padding:12px;background:#132037;border-radius:14px" id="storeWatch"><summary>وضعیت ربات‌های فروش</summary><div id="storeList"></div></details>
<script>
document.getElementById('storeWatch').ontoggle=async function(){
 if(!this.open)return;
 const box=document.getElementById('storeList');
 try{
 const r=await fetch('api/store-health',{cache:'no-store'});
 const data=await r.json();box.replaceChildren();
 for(const x of data.items){const p=document.createElement('p');p.textContent='مدیر '+x.id+' · '+x.status;box.append(p)}
 }catch(e){box.textContent='دریافت وضعیت ناموفق بود'}
}
</script>
<header>
  <div>
    <h1 id="heading">داشبورد</h1>
    <div class="sub" id="subtitle">وضعیت دریافت لاگ و جمع‌آوری رخدادها</div>
  </div>
  <div class="actions">
    <button class="ghost" id="reload" type="button">به‌روزرسانی</button>
    <button class="warn" id="pause" type="button" disabled>توقف جمع‌آوری</button>
  </div>
</header>
<div class="banner" id="banner">ثبت رخدادها متوقف است. انتقال لاگ خام ادامه دارد.</div>
<div class="grid">
  <div id="status-strip" class="status-strip">در حال بررسی وضعیت…</div>
  <div id="overview">
    <div class="tiles" id="tiles"></div>
    <section class="card">
      <div class="section-head"><h2>سلامت جمع‌آوری</h2><a href="?view=clients">مدیریت کاربران ←</a></div>
      <div class="health" id="health"></div>
    </section>
    <section class="card">
      <div class="section-head"><h2>آخرین رخدادها</h2><a href="?view=events">همهٔ گزارش‌ها ←</a></div>
      <div id="recent"></div>
    </section>
  </div>
  <div id="clients" hidden>
  <section class="card">
    <h2>افزودن کاربر</h2>
    <div class="sub">نام کاربری، شناسهٔ عددی یا UUID را وارد کنید. ثبت از زمان فعال‌سازی شروع می‌شود.</div>
    <br>
    <div class="row add-row">
      <input id="email" placeholder="نام کاربری / UUID / id" autocomplete="off">
      <input id="label" placeholder="برچسب نمایشی (اختیاری)" autocomplete="off">
    </div>
    <div class="row" style="margin-top:8px">
      <button class="btn" id="add" type="button">افزودن به دیده‌بان</button>
    </div>
  </section>
  <section class="card">
    <h2>کاربران دیده‌بان</h2>
    <div class="row search-row">
      <input id="find" type="search" placeholder="جستجوی نام یا شناسه" aria-label="جستجوی کاربر">
      <select id="state" aria-label="وضعیت پایش"><option value="">همهٔ کاربران</option><option value="on">پایش روشن</option><option value="off">پایش خاموش</option><option value="attention">نیازمند بررسی</option></select>
    </div>
    <div id="watch"></div>
  </section>
  </div>
  <section id="events" class="card" hidden>
    <div class="hits-head">
      <div>
        <h2>رویدادهای بزرگسال</h2>
        <div class="sub" id="stats"></div>
      </div>
      <select id="filter"><option value="">همه کلاینت‌ها</option></select>
    </div>
    <div id="hits"></div>
    <div style="display:flex;align-items:center;justify-content:center;gap:12px;margin:14px auto">
      <button id="prev" class="ghost">قبلی</button><span id="paging"></span><button id="next" class="ghost">بعدی</button>
    </div>
    <button class="danger" id="clear" type="button" style="width:100%;margin-top:24px">پاک‌سازی همهٔ گزارش‌ها</button>
  </section>
</div>
</div>
<article class="docs" id="page-docs" hidden>
<header>
  <div>
    <h1>مستندات نصب و فایل‌ها</h1>
    <div class="sub">sni-watch — بستهٔ مستقل، قابل نصب روی سرور Xray دیگر</div>
  </div>
  <form method="post" action="logout"><button class="ghost" type="submit">خروج</button></form>
</header>
<h2>این ابزار چیست</h2>
<p>دیده‌بان فقط برای <b>سیستم‌های خودتان</b> است. محتوای HTTPS خوانده نمی‌شود. از لاگ Xray فقط hostname مقصد (SNI) برداشته می‌شود و با فهرست دامنه‌های بزرگسال مقایسه می‌گردد. فقط کلاینت‌هایی که در صفحهٔ گزارش‌ها اضافه کنید ذخیره می‌شوند.</p>
<p>باید روی همان ماشینی نصب شود که کلاینت به آن وصل می‌شود و در لاگ فیلد <code>email:</code> دارد. در استک دوهاب این <b>رلهٔ ایران</b> است، نه Exit (آنجا همه چیز <code>backhaul-xhttp</code> است).</p>

<h2>نصب روی سرور جدید</h2>
<p>پیش‌نیاز: پایتون ۳.۱۰+، systemd، و Xray با <code>access.log</code> که در هر خط <code>email:</code> کاربر را دارد.</p>
<ol>
<li>پوشهٔ بسته را از مخزن کپی کنید: <code>scripts/sni-watch/</code></li>
<li>روی سرور ورود (همان‌جا که کلاینت وصل می‌شود) اجرا کنید:</li>
</ol>
<pre>cd sni-watch
sudo AUTH_USER=watch AUTH_PASS='رمز-دلخواه' ./install.sh</pre>
<p>اگر <code>AUTH_PASS</code> ندهید، رمز ساخته می‌شود و در <code>/etc/sni-watch/admin.pass</code> (mode 600) نوشته می‌شود.</p>
<p>پیش‌فرض به <code>127.0.0.1:8787</code> گوش می‌دهد. برای دسترسی مستقیم از بیرون:</p>
<pre>sudo LISTEN=0.0.0.0:8787 AUTH_USER=watch AUTH_PASS='...' ACCESS_LOG=/var/log/xray/access.log ./install.sh</pre>
<p>بعد پورت را در فایروال همان سرور باز کنید. لاگ پیش‌فرض نصب مستقل: <code>/var/log/xray/access.log</code>.</p>
<p>متغیرهای اختیاری نصب: <code>AUTH_USER</code>، <code>AUTH_PASS</code>، <code>LISTEN</code>، <code>ACCESS_LOG</code>.</p>

<h2>فایل‌های داخل بسته (مخزن)</h2>
<table>
<tr><th>مسیر در shahrah/deploy/panels</th><th>نقش</th></tr>
<tr><td class="path">scripts/sni-watch/app.py</td><td>جمع‌آور لاگ + صفحهٔ وب</td></tr>
<tr><td class="path">scripts/sni-watch/install.sh</td><td>نصب مستقل روی یک سرور</td></tr>
<tr><td class="path">scripts/sni-watch/adult-domains.txt</td><td>فهرست دامنهٔ بزرگسال</td></tr>
<tr><td class="path">scripts/sni-watch/sni-watch.service</td><td>واحد systemd</td></tr>
<tr><td class="path">scripts/sni-watch/resolve_watchlist.py</td><td>نام/UUID پنل → id عددی (روی Exit)</td></tr>
<tr><td class="path">scripts/sni-watch/xray-stdin-wrap.sh</td><td>برگرداندن access لاگ SNI در نود ایران</td></tr>
<tr><td class="path">scripts/sni-watch/ensure_xray_wrap.sh</td><td>نصب مجدد wrap اگر کانتینر عوض شد</td></tr>
<tr><td class="path">configs/sni-watch/sni-watch-tunnel.service</td><td>تونل SSH از Exit به ایران:8787</td></tr>
<tr><td class="path">configs/sni-watch/sni-watch-resolve.timer</td><td>هر دقیقه resolve نام‌ها</td></tr>
<tr><td class="path">configs/sni-watch/sni-xray-wrap.timer</td><td>پایدار ماندن wrap روی ایران</td></tr>
<tr><td class="path">docs/sni-watch.md</td><td>همین راهنما در مخزن</td></tr>
</table>

<h2>محل فایل‌ها بعد از نصب (روی سرور ورود / ایران)</h2>
<table>
<tr><th>مسیر</th><th>نقش</th></tr>
<tr><td class="path">/usr/local/lib/sni-watch/app.py</td><td>برنامه</td></tr>
<tr><td class="path">/usr/local/lib/sni-watch/adult-domains.txt</td><td>فهرست دامنه</td></tr>
<tr><td class="path">/etc/sni-watch/config.env</td><td>تنظیمات (mode 600)</td></tr>
<tr><td class="path">/etc/sni-watch/admin.user</td><td>نام کاربری صفحه</td></tr>
<tr><td class="path">/etc/sni-watch/admin.pass</td><td>رمز صفحه</td></tr>
<tr><td class="path">/etc/sni-watch/extra-domains.txt</td><td>دامنه‌های اضافه</td></tr>
<tr><td class="path">/etc/sni-watch/usermap.json</td><td>نگاشت نام و UUID به id</td></tr>
<tr><td class="path">/var/lib/sni-watch/watch.db</td><td>کلاینت‌ها و گزارش‌ها (SQLite)</td></tr>
<tr><td class="path">/var/log/xray/sni-access.log</td><td>لاگ SNI (این استک)</td></tr>
<tr><td class="path">/var/log/xray/access.log</td><td>لاگ نود / Xray</td></tr>
<tr><td class="path">/etc/systemd/system/sni-watch.service</td><td>سرویس</td></tr>
<tr><td class="path">/usr/local/sbin/ensure_xray_wrap.sh</td><td>نگه داشتن wrap</td></tr>
<tr><td class="path">/var/lib/pg-node/xray-wrap/</td><td>کپی wrap برای بعد از recreate کانتینر</td></tr>
</table>

<h2>این استک دوهاب (ایران + Exit)</h2>
<ul>
<li>سرویس روی ایران: <code>sni-watch.service</code> → <code>127.0.0.1:8787</code></li>
<li>تونل از Exit: <code>sni-watch-tunnel.service</code></li>
<li>صفحه: <code>https://${PANEL_DOMAIN}:2096/watch/</code> (همان TLS پنل؛ لاگین جدا از PasarGuard)</li>
<li>مستندات: <code>https://${PANEL_DOMAIN}:2096/watch/docs</code></li>
<li>روی Exit: <code>sni-watch-resolve.timer</code> نام/UUID دیده‌بان را به id پنل وصل می‌کند</li>
<li>رمز عملیاتی Exit: <code>/root/.vpn-secrets/sni-watch.env</code></li>
</ul>
<p>Node در پنل PasarGuard باید <b>disabled</b> بماند؛ Xray از مسیر iran-sync بالا است. تیک Restart Nodes را نزنید.</p>

<h2>استفاده از صفحه</h2>
<ul>
<li>کلاینت: نام کاربری پنل، id عددی، یا UUID وی‌لس. Xray در لاگ UUID را نمی‌نویسد؛ <code>email:</code> همان id است.</li>
<li>توقف جمع‌آوری: خواندن لاگ قطع می‌شود تا CPU درگیر نباشد؛ صفحه می‌ماند.</li>
<li>پاکسازی: حذف گزارش‌های فعلی. نگهداری خودکار <b>۲ روز</b> است.</li>
<li>خاموش روی هر کلاینت: فقط همان نفر از دیده‌بان خارج می‌شود.</li>
</ul>
<p>دامنهٔ اضافه: <code>/etc/sni-watch/extra-domains.txt</code> سپس <code>systemctl restart sni-watch</code>.</p>

<h2>دستورهای سرویس</h2>
<pre>systemctl status sni-watch
systemctl restart sni-watch
# روی Exit:
systemctl status sni-watch-tunnel sni-watch-resolve.timer</pre>

<h2>محدودیت و عیب‌یابی</h2>
<ul>
<li>اگر در لاگ فقط IP باشد (بدون دامنه) تشخیص سایت ممکن نیست.</li>
<li>DNS به <code>1.1.1.1</code> نام سایت را نشان نمی‌دهد؛ اتصال TLS بعدی اگر sniff شود کافی است.</li>
<li>HTTP3/QUIC گاهی فقط IP می‌ماند.</li>
<li>لاگ SNI را با <code>mv</code> عوض نکنید؛ Xray به inode قبلی می‌نویسد. در صورت نیاز سرویس Xray را از نو بالا بیاورید تا فایل را دوباره باز کند.</li>
</ul>
</article>
</div>
</div>
<script>
const $ = (id) => document.getElementById(id);
const isDocs = /(?:^|\\/)docs$/.test(location.pathname.replace(/\\/+$/,''));
$('page-docs').hidden = !isDocs;
$('page-watch').hidden = isDocs;
$('nav-docs').classList.toggle('active', isDocs);
$('nav-watch').classList.toggle('active', !isDocs);
document.title = isDocs ? 'مستندات دیده‌بان' : 'دیده‌بان';
(function wireMobileMenu(){
  const btn = $('menu-toggle');
  const menu = $('side-menu');
  const backdrop = $('menu-backdrop');
  if (!btn || !menu) return;
  function setOpen(open){
    btn.setAttribute('aria-expanded',String(!!open));
    menu.classList.toggle('open', !!open);
    document.body.classList.toggle('menu-open', !!open);
    if (backdrop) {
      backdrop.hidden = !open;
      backdrop.classList.toggle('on', !!open);
    }
  }
  document.addEventListener('keydown',e=>{if(e.key==='Escape')setOpen(false);});
  btn.onclick = () => setOpen(!menu.classList.contains('open'));
  if (backdrop) backdrop.onclick = () => setOpen(false);
  menu.querySelectorAll('a.mi').forEach(a => { a.addEventListener('click', () => setOpen(false)); });
})();
if (isDocs) {
  // docs only
} else {
const view = new URLSearchParams(location.search).get('view');
const tab = ['clients','events'].includes(view) ? view : 'overview';
const fa = n => Number(n||0).toLocaleString('fa-IR');
for(const k of ['overview','clients','events']){
  $(k).hidden=k!==tab;
  $('nav-'+(k==='overview'?'watch':k)).classList.toggle('active',k===tab);
}
if(tab!=='overview'){
  $('heading').textContent=tab==='clients'?'لیست کاربران':'گزارش رخدادها';
  $('subtitle').textContent=tab==='clients'?'مدیریت کاربران انتخابی و وضعیت پایش':'زمان‌ها به وقت تهران هستند';
  $('pause').hidden=true;
}
let paused=false, clients=[];
$('find').oninput=$('state').onchange=()=>renderWatch(clients);
$('reload').onclick=()=>refresh();

const API_BASE = (() => {
  const b = document.querySelector('base');
  if (b && b.href) {
    try { return new URL(b.href).pathname; } catch (e) {}
  }
  let p = location.pathname.replace(/\\/+$/, '');
  if (p.endsWith('/docs')) p = p.slice(0, -5);
  if (!p.endsWith('/')) p += '/';
  return p;
})();
function esc(s){ return String(s||'').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
async function api(path, body){
  const url = API_BASE + String(path || '').replace(/^\\/?/, '');
  const opt = {
    method: body ? 'POST' : 'GET',
    credentials: 'same-origin',
    headers: body ? {'content-type':'application/json'} : {},
    body: body ? JSON.stringify(body) : undefined,
  };
  let r;
  try {
    r = await fetch(url, opt);
  } catch (e) {
    alert('خطای شبکه: ' + (e && e.message ? e.message : e));
    return null;
  }
  if (r.status === 401) { location.reload(); return null; }
  const data = await r.json().catch(() => ({error:'جواب نامعتبر'}));
  if (!r.ok) {
    const errMap = {not_found:'کلاینت در لیست پیدا نشد', bad_email:'شناسه نامعتبر', auth:'نشست منقضی شد'};
    alert(errMap[data.error] || data.error || ('خطا ' + r.status));
    return null;
  }
  return data;
}
function setPaused(v){
  paused = !!v;
  $('banner').classList.toggle('on', paused);
  $('pause').textContent = paused ? 'ادامه جمع‌آوری' : 'توقف جمع‌آوری';
  $('pause').className = paused ? 'btn' : 'warn';
}
function renderStatus(st){
  const el = $('status-strip');
  if (!el || !st) return;
  const logs = st.logs || [];
  const logOk = logs.some(l => l.exists);
  const logTxt = logOk ? fa(Math.ceil(logs.reduce((n,l)=>n+(l.size||0),0)/1048576))+' مگابایت' : '—';
  const live = !st.paused && logOk && st.healthy && st.fresh;
  const stamp=Math.max(0,...logs.map(l=>l.mtime||0));
  const when=stamp?new Date(stamp*1000).toLocaleString('fa-IR',{timeZone:'Asia/Tehran'}):'—';
  el.classList.toggle('issue',!live);
  const title=st.paused?'ثبت متوقف است':!logOk?'فایل لاگ پیدا نشد':!st.healthy?'جمع‌آوری پاسخ نمی‌دهد':!st.fresh?'بیش از ۲ دقیقه بدون لاگ تازه':'دریافت لاگ فعال است';
  el.innerHTML='<span class="dot '+(live?'':'off')+'"></span><b>'+title+'</b><br>آخرین تغییر فایل به وقت تهران · '+esc(when);
  $('health').innerHTML=[['حجم لاگ',logTxt],['خطوط خوانده‌شده',fa(st.lines_ok)],['دامنه‌های فهرست',fa(st.adult_domains)],['خطاهای خواندن',fa(st.tail_errors)]].map(([label,v])=>'<div><span>'+label+'</span><b>'+esc(v)+'</b></div>').join('');
}
function applyClients(list){
  if(Array.isArray(list)){clients=list; renderWatch(list);}
}
function renderWatch(list){
  const box = $('watch');
  const sel = $('filter');
  const cur = sel.value;
  sel.innerHTML = '<option value="">همه کلاینت‌ها</option>' + list.map(w =>
    `<option value="${esc(w.email)}">${esc(w.label)}</option>`).join('');
  sel.value = cur;
  const q=$('find').value.trim().toLowerCase(), mode=$('state').value;
  list=list.filter(w=>[w.label,w.email].join(' ').toLowerCase().includes(q) &&
    (!mode || (mode==='attention'?w.attention:!!w.enabled===(mode==='on'))));
  if(!list.length && (q||mode)){box.innerHTML='<div class="empty">کاربری پیدا نشد.</div>';return;}
  if (!list.length){ box.innerHTML = '<div class="empty">هنوز کسی در دیده‌بان نیست.<br><span class="mut">یک نام کاربری اضافه کنید تا فقط همان مانیتور شود.</span></div>'; return; }
  const attn = list.filter(w => w.attention).length;
  const head = attn
    ? `<p class="hint" style="color:#fdba74">⚠ ${attn} نفر لیمیت/حذف‌شده/مشکل‌دار — بهتر است از دیده‌بان حذف شوند.</p>`
    : '';
  box.innerHTML = head + list.map(w => {
    const rowCls = ['item', w.panel_status==='limited'?'row-limited':'', (w.panel_status==='missing'||w.panel_status==='expired')?'row-missing':''].filter(Boolean).join(' ');
    const nameCls = (w.panel_status==='missing') ? 'name-missing' : '';
    const toggleTitle = w.enabled ? 'خاموش کردن دیده‌بان' : 'روشن کردن دیده‌بان';
    const toggleIcon = w.enabled ? '⏸' : '▶';
    return `<div class="${rowCls}">
    <div><b class="${nameCls}">${esc(w.label)}</b><div class="mut"><bdi>${esc(w.email)}</bdi></div></div>
    <div class="item-actions">
      <span class="pill ${esc(w.status_class || 'st-unknown')}">${esc(w.status_label || '?')}</span>
      <span class="pill ${w.enabled?'on':'off'}">${w.enabled?'دیده‌بان روشن':'دیده‌بان خاموش'}</span>
      <button class="ghost icon-btn" type="button" title="${toggleTitle}" aria-label="${toggleTitle}" data-act="toggle" data-email="${esc(w.email)}" data-on="${w.enabled?0:1}">${toggleIcon}</button>
      <button class="danger icon-btn" type="button" title="حذف از دیده‌بان" aria-label="حذف" data-act="del" data-email="${esc(w.email)}">🗑</button>
    </div></div>`;
  }).join('');
}
function renderHits(rows, stats){
  const days = stats.retention_days || 2;
  $('stats').textContent = fa(stats.today)+' رخداد امروز · '+fa(stats.total)+' رخداد در '+fa(days)+' روز';
  page=stats.page||1;
  $('prev').disabled=page===1;
  $('next').disabled=page>=stats.pages;
  $('paging').textContent=page+' از '+stats.pages;
  $('stats').textContent+=' · '+fa(stats.groups)+' گروه رخداد';
  const f = $('filter').value;
  const show = f ? rows.filter(h => h.email === f) : rows;
  if (!show.length){
    $('hits').innerHTML = '<div class="empty">رویداد بزرگسال برای این لیست نیست.</div>';
    return;
  }
  $('hits').innerHTML = show.map(h => `<div class="hit">
    <div>
      <div class="dom">${esc(h.domain)}</div>
      <div class="mut">${esc(h.label)}</div>
    </div>
    <div class="time">${esc(new Date(h.ts*1000).toLocaleString('fa-IR',{timeZone:'Asia/Tehran'}))}<div class="cnt">${h.count>1? (h.count+' بار') : '۱ بار'}</div></div>
  </div>`).join('');
}
let page=1, requestId=0;
async function refresh(){
  const id=++requestId;
  const h=await api('api/hits?page='+page+'&client='+encodeURIComponent($('filter').value));
  if(id!==requestId) return;
  if(!h){$('status-strip').textContent='به‌روزرسانی ناموفق بود. اطلاعات نمایش‌داده‌شده ممکن است قدیمی باشد.';return;}
  $('pause').disabled=false;
  setPaused(h.stats.paused);
  $('tiles').innerHTML=[['رخدادهای امروز',h.stats.today],['پایش روشن',h.stats.watched],['کل کاربران',h.clients.length],['رخدادهای '+fa(h.stats.retention_days||2)+' روز اخیر',h.stats.total]].map(([k,v])=>'<article><span>'+k+'</span><b>'+fa(v)+'</b></article>').join('');
  renderStatus(h.status);
  applyClients(h.clients);
  renderHits(tab==='overview'?h.hits.slice(0,5):h.hits, h.stats);
  if(tab==='overview') $('recent').replaceChildren(...$('hits').childNodes);
}
$('prev').onclick=()=>{page=Math.max(1,page-1);refresh();};
$('next').onclick=()=>{page++;refresh();};
$('watch').onclick = async (ev) => {
  const btn = ev.target && ev.target.closest ? ev.target.closest('button[data-act]') : null;
  if (!btn) return;
  ev.preventDefault();
  const email = btn.getAttribute('data-email') || '';
  const act = btn.getAttribute('data-act');
  btn.disabled = true;
  try {
    if (act === 'del') {
      if (!confirm('این کاربر و تمام رخدادهای او از دیده‌بان حذف شوند؟')) return;
      const r = await api('api/watchlist/delete', {email});
      if (r && r.clients) { applyClients(r.clients); renderStatus(r.status); }
      else await refresh();
    } else if (act === 'toggle') {
      const on = btn.getAttribute('data-on') === '1';
      const r = await api('api/watchlist/toggle', {email, enabled: on});
      if (r && r.clients) { applyClients(r.clients); renderStatus(r.status); }
      else await refresh();
    }
  } finally {
    btn.disabled = false;
  }
};
$('add').onclick = async () => {
  const email = $('email').value.trim();
  const label = $('label').value.trim();
  if (!email) return;
  const r = await api('api/watchlist', {email, label});
  if (!r) return;
  $('email').value = ''; $('label').value = '';
  if (r.clients) { applyClients(r.clients); renderStatus(r.status); }
  else await refresh();
};
$('pause').onclick = async () => {
  const next = !paused;
  if(next && !confirm('ثبت رخدادها برای تمام کاربران متوقف شود؟ انتقال لاگ خام ادامه دارد.')) return;
  $('pause').disabled=true;
  const r = await api('api/collector', {paused: next});
  $('pause').disabled=false;
  if (!r) return;
  if (typeof r.paused === 'boolean') setPaused(r.paused);
  renderStatus(r.status);
  if (r.clients) applyClients(r.clients);
};
$('clear').onclick = async () => {
  if (!confirm('همه گزارش‌های فعلی حذف شوند؟')) return;
  await api('api/hits/clear', {});
  refresh();
};
$('filter').onchange = ()=>{page=1;refresh();};
refresh();
setInterval(()=>{if(!document.hidden) refresh();}, 8000);
}
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "sni-watch/1"

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        return

    def _cookie(self) -> str:
        raw = self.headers.get("Cookie") or ""
        name = _cfg.get("COOKIE_NAME") or "sniwatch"
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    def _authed(self) -> bool:
        return valid_session(self._cookie())

    def _secure(self) -> bool:
        xf = (self.headers.get("X-Forwarded-Proto") or "").lower()
        return xf == "https"

    def _send(self, code: int, body: bytes, ctype: str, extra: list[tuple[str, str]] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in extra or []:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1_000_000:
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

    def _set_cookie_header(self, token: str, clear: bool = False) -> tuple[str, str]:
        name = _cfg.get("COOKIE_NAME") or "sniwatch"
        cpath = (_cfg.get("COOKIE_PATH") or "/watch").strip() or "/watch"
        flags = f"HttpOnly; SameSite=Strict; Path={cpath}"
        if self._secure():
            flags += "; Secure"
        if clear:
            return "Set-Cookie", f"{name}=; Max-Age=0; {flags}"
        return "Set-Cookie", f"{name}={token}; Max-Age={7*24*3600}; {flags}"

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path.rstrip("/") or "/"
        if path in ("/", "/index.html", "/docs"):
            if not self._authed():
                body = LOGIN_HTML.replace("ERR", "").encode("utf-8")
                self._send(200, body, "text/html; charset=utf-8")
                return
            self._send(200, render_app_html(), "text/html; charset=utf-8")
            return
        if not self._authed():
            self._send(*json_bytes({"error": "auth"}, 401))
            return
        if path == "/api/store-health":
            active=subprocess.run(['systemctl','is-active','--quiet','seller12.service'],timeout=3).returncode==0
            items=[dict(id=12,status='سرویس فعال' if active else 'متوقف')]
            for file in Path('/etc/shahrah-stores').glob('seller*/store.json'):
                config=json.loads(file.read_text())
                aid=int(file.parent.name[6:])
                beat=Path('/var/lib/shahrah-fleet')/f'{aid}.json'
                status='متوقف'
                if config.get('allowed'):
                    status='منتظر ثبت ربات' if not config.get('bot') else 'آنلاین' if beat.exists() and time.time()-beat.stat().st_mtime<75 else 'بدون پاسخ'
                items.append(dict(id=aid,status=status))
            self._send(*json_bytes({'items':items},200))
            return
        if path == "/api/watchlist":
            self._api_watchlist()
            return
        if path == "/api/hits":
            self._api_hits()
            return
        self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:  # noqa: N802
        self.connection.settimeout(10)
        path = urlparse(self.path).path.rstrip("/") or "/"
        if path == "/login":
            self._login()
            return
        if path == "/logout":
            self._send(
                302,
                b"",
                "text/plain",
                [self._set_cookie_header("", clear=True), ("Location", ".")],
            )
            return
        if not self._authed():
            self._send(*json_bytes({"error": "auth"}, 401))
            return
        # Serialize mutations with the tailer to avoid stale enabled flags.
        with _lock:
            if path == "/api/watchlist":
                self._api_watch_add()
                return
            if path == "/api/watchlist/toggle":
                self._api_watch_toggle()
                return
            if path == "/api/watchlist/delete":
                self._api_watch_delete()
                return
            if path == "/api/collector":
                self._api_collector()
                return
            if path == "/api/hits/clear":
                self._api_hits_clear()
                return
        self._send(404, b"not found", "text/plain")

    def _login(self) -> None:
        ip = self.client_address[0]
        ctype = (self.headers.get("Content-Type") or "").lower()
        if "json" in ctype:
            data = self._read_json()
        else:
            data = self._read_form()
        user = (data.get("user") or "").strip()
        password = data.get("pass") or data.get("password") or ""
        ok_user = hmac.compare_digest(user, _cfg.get("AUTH_USER") or "watch")
        if not login_allowed(ip) or not ok_user or not verify_password(password):
            html = LOGIN_HTML.replace(
                "ERR", '<div class="err">ورود نامعتبر است. دوباره تلاش کنید.</div>'
            )
            self._send(401, html.encode("utf-8"), "text/html; charset=utf-8")
            return
        token = make_session()
        self._send(
            302,
            b"",
            "text/plain",
            [self._set_cookie_header(token), ("Location", ".")],
        )

    def _api_watchlist(self) -> None:
        self._send(*json_bytes({"clients": list_clients(), "status": collector_status()}))

    def _api_watch_add(self) -> None:
        data = self._read_json()
        raw = (data.get("email") or "").strip().lower()
        label_in = (data.get("label") or "").strip()[:80]
        if not EMAIL_RE.match(raw):
            self._send(*json_bytes({"error": "bad_email"}, 400))
            return
        email, label = _canonical_watch_key(raw, label_in)
        if not EMAIL_RE.match(email):
            self._send(*json_bytes({"error": "bad_email"}, 400))
            return
        aliases = ",".join(
            k for k in _alias_set(email, raw if raw != email else "", label) if k != email
        )
        conn = db()
        try:
            # Drop stale row keyed by username if we promoted to numeric id.
            if raw != email:
                conn.execute("DELETE FROM watchlist WHERE email=?", (raw,))
            conn.execute(
                "INSERT INTO watchlist(email,label,enabled,created,aliases) VALUES(?,?,1,?,?) "
                "ON CONFLICT(email) DO UPDATE SET label=excluded.label, aliases=excluded.aliases",
                (email, label, time.time(), aliases),
            )
        finally:
            conn.close()
        self._send(*json_bytes({"ok": True, "clients": list_clients(), "status": collector_status()}))

    def _api_watch_toggle(self) -> None:
        data = self._read_json()
        seed = (data.get("email") or "").strip().lower()
        enabled = 1 if data.get("enabled") else 0
        conn = db()
        try:
            pk = _resolve_watchlist_pk(conn, seed)
            if not pk:
                self._send(*json_bytes({"error": "not_found"}, 404))
                return
            conn.execute(
                "UPDATE watchlist SET enabled=? WHERE email=?", (enabled, pk)
            )
            email = pk.lower()
            if enabled:
                conn.execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)",
                             ("resume:"+email, str(int(time.time())+1)))
        finally:
            conn.close()
        self._send(
            *json_bytes(
                {
                    "ok": True,
                    "email": email,
                    "enabled": bool(enabled),
                    "clients": list_clients(),
                    "status": collector_status(),
                }
            )
        )

    def _api_watch_delete(self) -> None:
        data = self._read_json()
        seed = (data.get("email") or "").strip().lower()
        conn = db()
        try:
            pk = _resolve_watchlist_pk(conn, seed)
            if not pk:
                self._send(*json_bytes({"error": "not_found"}, 404))
                return
            conn.execute("DELETE FROM watchlist WHERE email=?", (pk,))
            conn.execute("DELETE FROM meta WHERE k=?", ("resume:"+pk.lower(),))
            conn.execute(
                "DELETE FROM hits WHERE email=? OR lower(email)=?",
                (pk, pk.lower()),
            )
        finally:
            conn.close()
        self._send(*json_bytes({"ok": True, "clients": list_clients(), "status": collector_status()}))

    def _api_collector(self) -> None:
        data = self._read_json()
        if "paused" in data:
            set_collector_paused(bool(data.get("paused")))
        self._send(
            *json_bytes(
                {
                    "ok": True,
                    "paused": collector_paused(),
                    "status": collector_status(),
                    "clients": list_clients(),
                }
            )
        )

    def _api_hits_clear(self) -> None:
        n = clear_hits()
        self._send(*json_bytes({"ok": True, "deleted": n}))

    def _api_hits(self) -> None:
        params = parse_qs(urlparse(self.path).query)
        email = params.get("client", [""])[0].lower()
        try:
            page = max(1, int(params.get("page", ["1"])[0]))
        except ValueError:
            page = 1
        size = 50
        where = " WHERE ts >= ?" + (" AND email=?" if email else "")
        args = [time.time() - retention_sec()]
        if email:
            args.append(email)
        with closing(db()) as conn:
            conn.execute("BEGIN")
            groups, total, today = conn.execute(
                "SELECT COUNT(*),coalesce(sum(count),0),"
                "coalesce(sum(CASE WHEN ts>=? THEN count ELSE 0 END),0) FROM hits" + where,
                [iran_day_start_ts(), *args],
            ).fetchone()
            pages = max(1, (groups + size - 1) // size)
            page = min(page, pages)
            rows = conn.execute(
                "SELECT ts,log_ts,email,domain,count FROM hits" + where +
                " ORDER BY ts DESC,id DESC LIMIT ? OFFSET ?", [*args, size, (page-1)*size]
            ).fetchall()
        hits = []
        for r in rows:
            email = r["email"]
            meta = _watch.get(email) or next(
                (row for row in _watch_rows if row["email"] == email), {}
            )
            hits.append(
                {
                    "ts": r["ts"],
                    "log_ts": r["log_ts"],
                    "when_h": fmt_when_iran(float(r["ts"])),
                    "email": email,
                    "label": meta.get("label") or email,
                    "domain": r["domain"],
                    "count": r["count"],
                }
            )
        st = collector_status()
        self._send(
            *json_bytes(
                {
                    "hits": hits,
                    "clients": list_clients(),
                    "stats": {
                        "watched": st["watched"],
                        "today": today,
                        "groups": groups, "page": page, "pages": pages,
                        "total": total,
                        "uptime_sec": int(time.time() - _started),
                        "paused": st["paused"],
                        "retention_days": float(_cfg.get("RETENTION_DAYS") or 2),
                    },
                    "status": st,
                }
            )
        )


def main() -> None:
    global _cfg, _adult, _resume_from
    _cfg = load_cfg()
    if not _cfg.get("AUTH_HASH") or not _cfg.get("SESSION_SECRET"):
        raise SystemExit("missing AUTH_HASH or SESSION_SECRET in config")
    _adult = _load_domains()
    Path(_cfg["DB_PATH"]).parent.mkdir(parents=True, exist_ok=True)
    db().close()
    _resume_from = int(meta_get("resume_from", "0"))
    if meta_get("collector_paused") == "1":
        _collector_paused.set()
    prune_hits()
    refresh_watch()
    t = threading.Thread(target=follow_log, name="sni-tail", daemon=True)
    t.start()
    listen = _cfg.get("LISTEN") or "127.0.0.1:8787"
    host, _, port_s = listen.rpartition(":")
    httpd = ThreadingHTTPServer((host or "127.0.0.1", int(port_s)), Handler)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
