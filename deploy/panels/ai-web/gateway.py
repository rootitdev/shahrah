"""Netcup forced command. Works under the same lock as shahrah-ai-users."""

import fcntl
import json
import os
import re
import runpy
import sys


def execute(api, command):
    match = re.fullmatch(r"list|((?:add|remove)) ([1-9][0-9]{0,17}) ([0-9a-f]{64})", command)
    if not match:
        raise ValueError("command")
    action, uid, expected = match.groups()
    root = api["ROOT"]
    with (root / "users.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = root / "users.json"
        allowed = json.loads(path.read_bytes())
        if not all(
            api["ID"].fullmatch(k) and re.fullmatch("[0-9a-f]{64}", v) for k, v in allowed.items()
        ):
            raise ValueError("invalid allowlist")
        node = api["Node"]()
        live = node.live_fingerprints()
        if action:
            if action == "add" and live.get(uid) != expected:
                return {"error": "identity"}
            if action == "remove" and allowed.get(uid) != expected:
                return {"error": "stale"}
            new = dict(allowed)
            if action == "add":
                new[uid] = expected
            else:
                del new[uid]
            api["atomic"](path, new)
            try:
                api["reconcile"](node, new, live)
            except Exception:
                api["atomic"](path, allowed)
                api["reconcile"](node, allowed, live)
                raise
            allowed = new
        active = api["managed"](node)
        return {
            "allowed": allowed,
            "live": live,
            "active": [
                i for i, v in allowed.items() if live.get(i) == v and api["tag"](i) in active
            ],
        }


if __name__ == "__main__":
    os.umask(0o077)
    try:
        print(
            json.dumps(
                execute(
                    runpy.run_path("/usr/local/sbin/shahrah-ai-users"),
                    os.environ.get("SSH_ORIGINAL_COMMAND", ""),
                )
            )
        )
    except Exception:
        sys.exit("AI panel request failed")
