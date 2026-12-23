"""Synchronize one configured exit before recording supplemental usage."""
import argparse
import json
import re
import sqlite3
import subprocess
from contextlib import closing
from dataclasses import replace
from functools import partial
from pathlib import Path

from ig_accounting import apply_extra
from instagram_multiplier import load_settings


def send_policy(payload, *, destination, identity, known_hosts):
    """Send only JSON through the exit's dedicated forced-command SSH key."""
    if not re.fullmatch(r"[a-z_][a-z0-9_-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*", destination):
        raise ValueError("Invalid exit destination")
    response = subprocess.run(
        [
            "ssh", "-T", "-F", "/dev/null", "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known_hosts}", "-o", "ConnectTimeout=5",
            "-i", str(identity), destination,
        ],
        input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=20,
    )
    if response.returncode:
        detail = response.stderr.decode(errors="replace").strip().splitlines()
        raise RuntimeError(f"Exit rejected the category policy: {detail[-1][:800] if detail else response.returncode}")
    return json.loads(response.stdout)


def run_cycle(db, settings, node_id, reconcile_exit):
    """Only charge after the exit confirms that its managed policy matches."""
    user_ids = sorted(set(settings.user_ids)) if settings.enabled else []
    policy = {
        "enabled": settings.enabled,
        "user_ids": user_ids,
        "domains": settings.domains,
    }
    observed = reconcile_exit(json.dumps(policy).encode())
    expected = len(user_ids)
    if observed != {"desired": expected, "rules": expected, "outbounds": expected}:
        raise RuntimeError("The exit did not confirm the requested category policy")
    rates_file = Path("/etc/shahrah/ig-rates.json")
    rates = json.loads(rates_file.read_text()) if rates_file.exists() else {}
    return apply_extra(db, settings, node_id=node_id, rates=rates)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--node", type=int, required=True)
    parser.add_argument("--exit", required=True)
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--known-hosts", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply-user", type=int, help="Record actual charges for one named test user ID")
    mode.add_argument("--commit", action="store_true", help="Apply the active panel policy and record charges")
    args = parser.parse_args()
    if args.node < 1:
        parser.error("--node must be positive")
    connection = partial(
        send_policy, destination=args.exit, identity=args.identity, known_hosts=args.known_hosts,
    )
    settings = load_settings()
    uri = args.database.resolve().as_uri()
    if args.commit or args.apply_user is not None:
        if args.apply_user is not None and args.apply_user < 1:
            parser.error("--apply-user must be positive")
        # A pilot enables only its test account even if the global switch is off.
        selected = replace(settings, enabled=True, user_ids=[args.apply_user]) if args.apply_user else settings
        with closing(sqlite3.connect(uri + "?mode=rw", uri=True, timeout=5)) as live:
            validate_pilot(live, args.node, args.exit, args.apply_user)
            applied = run_cycle(live, selected, args.node, connection)
        mode_name = "production" if args.commit else "pilot"
        print(json.dumps({"mode": mode_name, "node_id": args.node, "extra_bytes": sum(applied.values())}))
        return
    with closing(sqlite3.connect(uri + "?mode=ro", uri=True)) as live, closing(sqlite3.connect(":memory:")) as shadow:
        live.backup(shadow)
        applied = run_cycle(shadow, settings, args.node, connection)
        print(json.dumps({"mode": "shadow", "node_id": args.node, "extra_bytes": sum(applied.values())}))


def validate_pilot(db, node_id, destination, uid):
    row = db.execute("SELECT address FROM nodes WHERE id=?", (node_id,)).fetchone()
    if row != (destination.partition("@")[2],):
        raise ValueError("The SSH exit does not match the selected PasarGuard node")
    if uid is not None and db.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone() is None:
        raise ValueError("The selected pilot account does not exist")


if __name__ == "__main__":
    main()
