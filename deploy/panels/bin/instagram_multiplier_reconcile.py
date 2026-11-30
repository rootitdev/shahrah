#!/usr/bin/env python3
"""Reapply Instagram multiplier rules after PasarGuard regenerates Xray config."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "/usr/local/lib/instagram-multiplier")
from instagram_multiplier import load_settings, tag_for  # noqa: E402

EXPORT = Path("/usr/local/sbin/iran_sync_export.py")
NODE = "node"

def running_config() -> str:
    result = subprocess.run(["docker", "exec", NODE, "sh", "-c", "ps aux | grep 'xray.real -c' | grep -v grep | head -1"], check=True, capture_output=True, text=True, timeout=20)
    match = re.search(r"-c\s+(\S+)", result.stdout)
    if not match:
        raise RuntimeError("active Xray configuration was not found")
    return match.group(1)

def active_tags(path: str) -> set[str]:
    result = subprocess.run(["docker", "exec", NODE, "cat", path], check=True, capture_output=True, text=True, timeout=20)
    return set(re.findall(r"CAT-instagram-u\d+", result.stdout))

def main() -> int:
    expected = {tag_for(uid) for uid in load_settings().user_ids}
    actual = active_tags(running_config())
    if actual == expected:
        print(f"ok rules={len(actual)}")
        return 0
    subprocess.run(["/usr/bin/python3", str(EXPORT)], check=True, timeout=120)
    print(f"reconciled rules={len(expected)}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
