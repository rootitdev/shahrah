"""Prepare category-only changes for a live direct-exit Xray API."""
import argparse
import copy
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from instagram_multiplier import Settings, inject_into_core, is_cat_tag


def api_endpoint(config: dict) -> str:
    api = config["api"]
    if not {"RoutingService", "HandlerService"} <= set(api.get("services", [])):
        raise ValueError("This Xray instance lacks live routing support")
    if api.get("listen"):
        address, port = api["listen"].rsplit(":", 1)
    else:
        tags = {
            tag for rule in config["routing"]["rules"]
            if rule.get("outboundTag") == api["tag"]
            for tag in rule.get("inboundTag", [])
        }
        listeners = [i for i in config["inbounds"] if i.get("tag") in tags]
        if len(listeners) != 1:
            raise ValueError("Expected one Xray API inbound")
        address, port = listeners[0]["listen"], listeners[0]["port"]
    ip = ipaddress.ip_address(address.strip("[]"))
    if not ip.is_loopback or not 1 <= int(port) <= 65535:
        raise ValueError("The Xray API must be bound to loopback")
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


def category_payload(config: dict, settings) -> tuple[dict, dict]:
    """Keep control and block rules intact when adding category routes."""
    outbounds = config.get("outbounds", [])
    if not outbounds or outbounds[0].get("protocol") != "freedom":
        raise ValueError("Live category routing requires a direct default outbound")
    updated = copy.deepcopy(config)
    inject_into_core(updated, settings)
    rules = [r for r in updated.get("routing", {}).get("rules", []) if is_cat_tag(r.get("ruleTag"))]
    managed_tags = {r["outboundTag"] for r in rules}
    return (
        {"outbounds": [o for o in updated["outbounds"] if o.get("tag") in managed_tags]},
        {"routing": {"rules": rules}},
    )


def managed_tags(response, key):
    rows = json.loads(response)[key]
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError(f"Unexpected Xray {key} response")
    return {row["tag"] for row in rows if is_cat_tag(row.get("tag"))}


def reconcile(config, settings, call, *, apply=False, previous=None):
    outbounds, routing = category_payload(config, settings)
    desired = {outbound["tag"] for outbound in outbounds["outbounds"]}
    digest = hashlib.sha256(
        json.dumps((outbounds, routing), sort_keys=True).encode()
    ).hexdigest()
    rules = managed_tags(call("lsrules"), "rules")
    exits = managed_tags(call("lso"), "outbounds")
    if not apply or (rules == exits == desired and (previous == digest or not desired)):
        return digest, sorted(desired), sorted(rules), sorted(exits)
    with tempfile.TemporaryDirectory(prefix="shahrah-ig-") as directory:
        outbound_file = Path(directory) / "outbounds.json"
        rule_file = Path(directory) / "rules.json"
        outbound_file.write_text(json.dumps(outbounds), encoding="utf-8")
        rule_file.write_text(json.dumps(routing), encoding="utf-8")
        if rules:
            call("rmrules", *sorted(rules))
        if exits:
            call("rmo", *sorted(exits))
        if desired:
            call("ado", str(outbound_file))
            call("adrules", "-append", str(rule_file))
    rules = managed_tags(call("lsrules"), "rules")
    exits = managed_tags(call("lso"), "outbounds")
    if rules != desired or exits != desired:
        raise RuntimeError("Managed Xray categories did not converge")
    return digest, sorted(desired), sorted(rules), sorted(exits)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--policy", type=Path, help="Read policy from this file; default stdin")
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    proc = Path("/proc") / str(args.pid)
    argv = (proc / "cmdline").read_bytes().decode().rstrip("\0").split("\0")
    binary = proc / "exe"
    if Path(os.readlink(binary)).name != "xray.real":
        raise ValueError("Selected process is not xray.real")
    path = Path(argv[argv.index("-c") + 1])
    if not path.is_absolute():
        raise ValueError("Expected an absolute configuration path")
    config = json.loads((proc / "root" / str(path).lstrip("/")).read_bytes())
    endpoint = api_endpoint(config)
    policy = read_policy(args.policy.read_bytes() if args.policy else sys.stdin.buffer.read(16385))
    settings = Settings(
        enabled=policy["enabled"],
        user_ids=policy["user_ids"] if policy["enabled"] else [],
        domains=policy["domains"],
    )
    assets = proc / "root/usr/local/share/xray"
    env = dict(os.environ)
    if (assets / "geosite.dat").is_file():
        env["XRAY_LOCATION_ASSET"] = str(assets)

    def call(command, *values):
        result = subprocess.run(
            [str(binary), "api", command, "-s", endpoint, *values],
            capture_output=True, timeout=8, env=env,
        )
        if result.returncode:
            detail = (result.stderr or result.stdout).decode(errors="replace").strip()
            raise RuntimeError(f"Xray {command} failed: {detail[-700:]}")
        return result.stdout

    generation = (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
    prefix = f"{args.pid}:{generation}:"
    previous = args.state.read_text().strip() if args.state.exists() else ""
    digest, desired, rules, exits = reconcile(
        config, settings, call, apply=args.apply,
        previous=previous.removeprefix(prefix) if previous.startswith(prefix) else None,
    )
    if args.apply:
        args.state.write_text(prefix + digest + "\n")
    print(json.dumps({"desired": len(desired), "rules": len(rules), "outbounds": len(exits)}))


def read_policy(raw):
    if len(raw) > 16384:
        raise ValueError("Category policy exceeds the input limit")
    policy = json.loads(raw)
    if not isinstance(policy, dict) or set(policy) != {"enabled", "user_ids", "domains"}:
        raise ValueError("Invalid category policy fields")
    users, domains = policy["user_ids"], policy["domains"]
    if type(policy["enabled"]) is not bool:
        raise ValueError("Invalid category status")
    if (not isinstance(users, list) or len(users) > 512
            or any(type(uid) is not int or not 1 <= uid < 2**63 for uid in users)):
        raise ValueError("Invalid category user IDs")
    pattern = r"(?:geosite|full|domain|keyword|regexp|ext):[A-Za-z0-9._*:/?+-]+"
    if (not isinstance(domains, list) or len(domains) > 80
            or any(not isinstance(d, str) or not re.fullmatch(pattern, d) for d in domains)
            or (policy["enabled"] and users and not domains)):
        raise ValueError("Invalid category domains")
    return policy


if __name__ == "__main__":
    main()
