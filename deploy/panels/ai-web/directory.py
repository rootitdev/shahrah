"""One read-only snapshot for the panel. Never export account credentials."""

import grp
import hashlib
import json
import os
import sqlite3
import tempfile
import uuid
from pathlib import Path


def snapshot(db):
    rows = []
    for uid, name, status, settings in db.execute(
        "select id,username,status,proxy_settings from users order by username collate nocase"
    ):
        try:
            identity = uuid.UUID(json.loads(settings)["vless"]["id"])
            key = hashlib.sha256(str(identity).encode()).hexdigest()
        except (KeyError, ValueError, TypeError, AttributeError):
            key = None
        rows.append([str(uid), name, status, key])
    return rows


if __name__ == "__main__":
    folder = Path("/run/shahrah-ai-directory")
    with sqlite3.connect("file:/var/lib/pasarguard/db.sqlite3?mode=ro", uri=True, timeout=2) as db:
        data = snapshot(db)
    with tempfile.NamedTemporaryFile(mode="w", dir=folder, delete=False) as f:
        json.dump(data, f)
        os.fchown(f.fileno(), -1, grp.getgrnam("shahrah-ai-web").gr_gid)
        os.fchmod(f.fileno(), 0o640)
    os.replace(f.name, folder / "users.json")
