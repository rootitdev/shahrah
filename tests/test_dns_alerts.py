import hashlib
import importlib
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def panel(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy/panels/path-web"))
    for name in ("dns_notify", "dns_mirror", "standby_dns"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    yield
    for name in ("dns_notify", "dns_mirror", "standby_dns"):
        sys.modules.pop(name, None)


def test_alert_transitions(panel):
    notify = importlib.import_module("dns_notify")
    normal = "example.org · بررسی دستی www"
    failure = "example.org · " + notify.ERROR
    state = hashlib.sha256(normal.encode()).hexdigest()
    for i, (msg, count) in enumerate([
        (normal, 0), (failure, 0), (normal, 0), (failure, 0), (failure, 1),
        (failure, 0), (normal, 1), (normal, 0), ("", 1), ("", 0),
    ]):
        state, alerts = notify.changes(state, msg, i * 900)
        assert len(alerts) == count


def test_inventory_retry(panel, monkeypatch, tmp_path):
    original = Path.read_text
    zones = "example.org\nexample.net\nexample.com"
    monkeypatch.setattr(Path, "read_text", lambda p: zones if p.name == "zones" else original(p))
    monkeypatch.setitem(sys.modules, "fcntl", SimpleNamespace())
    mirror = importlib.import_module("dns_mirror")
    assert mirror.s.ZONES == tuple(zones.splitlines())
    invalid = tmp_path / "invalid"
    invalid.write_text(zones.replace("example.net", "../bad"))
    with pytest.raises(ValueError):
        mirror.s.load_zones(invalid)
    results = iter([None, [1], None, None])
    monkeypatch.setattr(mirror.s, "task", lambda pair: (next(results), ""))
    monkeypatch.setattr(mirror, "time", SimpleNamespace(sleep=lambda _: None))
    assert mirror.records("example.org", "cf") == [1]
    with pytest.raises(ValueError):
        mirror.records("example.org", "ar")
