"""Offline tests of the AI web panel. No actual SSH or production users."""

import hashlib
import importlib.util
import json
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1] / "deploy" / "panels" / "ai-web"


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_web(tmp_path, monkeypatch):
    app = load("app")
    app.DIRECTORY = tmp_path / "directory"
    key = "a" * 64
    app.DIRECTORY.write_text(
        json.dumps([["22", "example", "active", key], ["11", "expired", "expired", key]])
    )
    commands = []

    def rpc(cmd):
        commands.append(cmd)
        return {"allowed": {"22": key}, "live": {"22": key}, "active": ["22"]}

    monkeypatch.setattr(app, "remote", rpc)
    assert app.manage({"id": "22;id", "action": "add"})[0] == 400
    assert app.manage({"id": "11", "action": "add"})[0] == 409
    assert commands == []
    code, state = app.manage({"id": "22", "action": "add"})
    assert commands == ["add 22 " + key]
    assert state["users"][0]["active"] and code == 200
    assert key not in json.dumps(state)
    os.utime(app.DIRECTORY, (0, 0))
    assert app.manage(None)[0] == 503


def test_gateway(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "fcntl", SimpleNamespace(LOCK_EX=1, flock=lambda *_: None))
    gw = load("gateway")
    path = tmp_path / "users.json"
    path.write_text("{}")
    key = hashlib.sha256(b"test").hexdigest()
    node = SimpleNamespace(live_fingerprints=lambda: {"22": key})
    api = dict(
        ROOT=tmp_path,
        Node=lambda: node,
        ID=re.compile("[1-9][0-9]*"),
        atomic=lambda path, d: path.write_text(json.dumps(d)),
        tag=str,
        reconcile=lambda *_: None,
        managed=lambda _: json.loads(path.read_text()),
    )
    for cmd in ("list;id", "add 22", "sync", "remove 22 " + key + " anything"):
        with pytest.raises(ValueError):
            gw.execute(api, cmd)
    assert gw.execute(api, "add 22 " + "b" * 64)["error"] == "identity"
    assert gw.execute(api, "add 22 " + key)["active"] == ["22"]
    assert gw.execute(api, "remove 22 " + key)["allowed"] == {}

    def fail(_, allowed, __):
        if allowed:
            raise RuntimeError

    api["reconcile"] = fail
    with pytest.raises(RuntimeError):
        gw.execute(api, "add 22 " + key)
    assert json.loads(path.read_text()) == {}
