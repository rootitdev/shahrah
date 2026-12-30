"""Store boundaries and stale Telegram buttons, without Telegram or live panel calls."""

import importlib.util
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

PANELS = Path(__file__).resolve().parents[1] / "deploy" / "panels"


def module(path):
    spec = importlib.util.spec_from_file_location("under_test", PANELS / path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


@pytest.fixture
def store(tmp_path, monkeypatch):
    cfg = tmp_path / "seller6"
    cfg.mkdir()
    (cfg / "manager").write_text("55")
    user = dict(id=9, username="demo", created_at="today", admin_id=6, seller="shop")
    calls = []

    def manage(app, aid, data):
        assert aid == 6 and data["id"] == 9
        if data["action"] == "forget":
            assert data["handle"] == "exact"
            calls.append(data["handle"])
        return dict(devices=[dict(handle="exact", model="phone", last="today")])

    app = SimpleNamespace(
        load_cfg=lambda: {},
        pay=None,
        device_access=SimpleNamespace(manage=manage),
        panel_query=lambda sql: [user],
    )
    monkeypatch.setitem(sys.modules, "app", app)
    monkeypatch.setitem(sys.modules, "customers", SimpleNamespace(users=lambda app, aid: [user]))
    monkeypatch.setattr(sys, "path", sys.path.copy())
    bridge = module("seller-bot/bridge.py")
    bridge.verify_store = lambda: None
    bridge.init(cfg, tmp_path / "seller6.db")
    bridge.link(22, user)
    try:
        yield bridge, user, calls
    finally:
        bridge.db.close()


def test_approval_scope(store):
    b, _, calls = store
    req = dict(chat=22, op="request_removal", uid=9, handle="exact")
    for bad in [dict(chat=23), dict(op="forget"), dict(handle="different"), dict(uid=10)]:
        with pytest.raises(b.Denied):
            b.command(req | bad)
    result = b.command(req)
    decision = dict(chat=55, op="approve_removal", ref=result["ref"])
    with pytest.raises(b.Denied):
        b.command(req)
    with pytest.raises(b.Denied):
        b.command(decision | dict(chat=22))
    assert not calls
    b.command(decision)
    with pytest.raises(b.Denied):
        b.command(decision)
    assert calls == ["exact"]


def test_rejection_expiry_and_reused_id(store):
    b, user, calls = store
    req = dict(chat=22, op="request_removal", uid=9, handle="exact")
    decision = dict(chat=55, op="reject_removal", ref=b.command(req)["ref"])
    b.command(decision)
    decision["op"] = "approve_removal"
    with pytest.raises(b.Denied):
        b.command(decision)
    decision["ref"] = b.command(req)["ref"]
    b.db.execute("UPDATE removals SET expires=0")
    with pytest.raises(b.Denied):
        b.command(decision)
    decision["ref"] = b.command(req)["ref"]
    user["created_at"] = "tomorrow"
    with pytest.raises(b.Denied):
        b.command(decision)
    assert not calls


def test_directory_only_owner_current_links(store, tmp_path, monkeypatch):
    b, user, _ = store
    monkeypatch.setitem(sys.modules, "cryptography.fernet", SimpleNamespace(Fernet=None))
    stores = module("settle-web/stores.py")
    stores.data = tmp_path
    query = dict(action="directory")
    with pytest.raises(stores.Invalid):
        stores.handle(b.app, dict(role="admin", admin_id=6), query)

    def rows():
        return stores.handle(b.app, dict(role="op"), query)["customers"]

    b.db.execute(
        "INSERT INTO claims(ref,identity,chat,until_ts) VALUES(?,?,?,?)",
        ("pending", b.identity(user), 99, time.time() + 60),
    )
    b.command(dict(chat=22, op="devices", uid=9, telegram_name="example"))
    assert [(r["chat"], r["state"]) for r in rows()] == [("99", "pending"), ("22", "linked")]
    assert rows()[1]["handle"] == "example"
    b.command(dict(chat=22, op="devices", uid=9, telegram_name=""))
    assert rows()[1]["handle"] == ""
    user["created_at"] = "tomorrow"
    assert [r["state"] for r in rows()] == ["closed"]


def test_bot_request_and_decision(store, monkeypatch):
    bridge, _, deleted = store
    messages = []

    def telegram(method, **params):
        messages.append((method, params))

    monkeypatch.setitem(sys.modules, "inbox", SimpleNamespace())
    monkeypatch.setitem(
        sys.modules,
        "ui",
        SimpleNamespace(display=lambda api, chat, **kw: api("display", chat_id=chat, **kw)),
    )
    flow = module("seller-bot/checkout.py")
    flow.rpc = lambda chat, op, **args: bridge.command(dict(chat=chat, op=op, **args))
    bot = SimpleNamespace(telegram=telegram, manager=55, button=lambda *args: args)
    cb = {"from": dict(id=22, username="example")}
    flow.flow(bot, 22, {}, cb, "devices:9")
    for _ in range(2):
        action = messages[-1][1]["reply_markup"]["inline_keyboard"][0][0][1]
        flow.flow(bot, 22, {}, cb, action)
    msg = messages[-2][1]
    assert msg["chat_id"] == 55 and not deleted
    decision = msg["reply_markup"]["inline_keyboard"][0][0][1]
    flow.flow(bot, 55, dict(message_id=7, text="device"), {"from": dict(id=55)}, decision)
    assert deleted == ["exact"]
    assert messages[-1][1]["chat_id"] == 22


def test_claim_history_never_grants_access(store, tmp_path, monkeypatch):
    b, user, _ = store
    monkeypatch.setitem(sys.modules, "cryptography.fernet", SimpleNamespace(Fernet=None))
    stores = module("settle-web/stores.py")
    stores.data = tmp_path
    b.db.execute("DELETE FROM links")

    def request(chat):
        return b.command(
            dict(op="request_link", chat=chat, uid=9, name="demo", telegram_name="guest")
        )["ref"]

    def states():
        return {r["state"] for r in stores.customer_directory(b.app)["customers"]}

    original = request(23)
    new = request(23)
    assert states() == {"pending", "replaced"}
    with pytest.raises(b.Denied):
        b.command(dict(op="allow_link", chat=55, ref=original))
    with pytest.raises(b.Denied):
        b.command(dict(op="allow_link", chat=23, ref=new))
    b.command(dict(op="deny_link", chat=55, ref=new))
    assert states() == {"replaced", "rejected"}
    expired = request(24)
    b.db.execute("UPDATE claims SET until_ts=1 WHERE ref=?", (expired,))
    request(25)
    for ref in (new, expired):
        with pytest.raises(b.Denied):
            b.command(dict(op="allow_link", chat=55, ref=ref))
    for chat in (23, 24, 25):
        assert not b.connected(chat)
        for op in ("devices", "url"):
            with pytest.raises(b.Denied):
                b.command(dict(op=op, chat=chat, uid=9))
    allowed = request(26)
    b.command(dict(op="allow_link", chat=55, ref=allowed))
    assert b.connected(26) == [user]
    assert states() == {"linked", "expired", "closed", "rejected", "replaced"}
    assert not b.connected(25)
    for row in stores.customer_directory(b.app)["customers"]:
        assert "ref" not in row
        assert row["handle"] == "guest"
