from pathlib import Path
import runpy


MODULE = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "deploy/panels/bin/instagram_multiplier.py")
)
Settings = MODULE["Settings"]
weight_usage = MODULE["weight_panel_node_usage"]


def test_only_measured_category_bytes_receive_the_multiplier():
    users = [{"uid": 1, "value": 150}, {"uid": 2, "value": 100}]
    outbounds = [
        {"tag": "CAT-instagram-u1", "up": 70, "down": 30},
        {"tag": "CAT-instagram-u2", "up": 100},
        {"tag": "CAT-instagram-u3", "up": 100},
    ]
    settings = Settings(user_ids=[1, 3], multiplier=4)
    assert weight_usage(users, outbounds, settings) == [
        {"uid": 1, "value": 450}, users[1],
    ]


def test_missing_category_or_global_pause_preserves_native_usage():
    users = [{"uid": 1, "value": 100}]
    assert weight_usage(users, [], Settings(user_ids=[1], multiplier=4)) == users
    settings = Settings(user_ids=[1], multiplier=4, enabled=False)
    assert weight_usage(users, [{"tag": "CAT-instagram-u1", "up": 100}], settings) == users


def test_direct_exit_keeps_block_rules_ahead_of_category_rule():
    blocked = {"type": "field", "domain": ["domain:blocked.example"], "outboundTag": "block"}
    config = {
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"rules": [blocked]},
    }
    assert MODULE["inject_into_core"](config, Settings(user_ids=[1])) == 1
    assert config["routing"]["rules"][0] == blocked
    assert config["routing"]["rules"][1]["outboundTag"] == "CAT-instagram-u1"


def test_supplemental_charge_is_atomic_and_repeatable(monkeypatch):
    import sqlite3

    import pytest

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy/panels/bin"))
    from ig_accounting import apply_extra

    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE users (id, admin_id, used_traffic);
        CREATE TABLE admins (id, used_traffic);
        CREATE TABLE node_outbound_usages (id, node_id, outbound_tag, created_at, uplink, downlink);
        INSERT INTO users VALUES (1, 3, 150);
        INSERT INTO admins VALUES (3, 150);
        INSERT INTO node_outbound_usages VALUES (1, 8, 'CAT-instagram-u1', 'a', 20, 30);
    """)
    settings = Settings(user_ids=[1], multiplier=4)
    assert apply_extra(db, settings) == {}
    with db:
        db.execute("UPDATE node_outbound_usages SET uplink=120")
        db.execute("CREATE TRIGGER injected_failure BEFORE UPDATE ON admins "
                   "BEGIN SELECT RAISE(ABORT, 'test'); END")
    with pytest.raises(sqlite3.IntegrityError):
        apply_extra(db, settings)
    assert db.execute("SELECT used_traffic FROM users").fetchone() == (150,)
    assert db.execute("SELECT COUNT(*) FROM shahrah_ig_usage").fetchone() == (0,)
    with db:
        db.execute("DROP TRIGGER injected_failure")
    assert apply_extra(db, settings) == {1: 300}
    assert apply_extra(db, settings) == {}
    assert db.execute("SELECT used_traffic FROM users").fetchone() == (450,)
    assert db.execute("SELECT used_traffic FROM admins").fetchone() == (450,)
    assert db.execute("SELECT category_bytes,extra_bytes FROM shahrah_ig_usage").fetchone() == (100, 300)
    with db:
        db.execute("UPDATE node_outbound_usages SET uplink=220")
    changed = Settings(user_ids=[1], multiplier=2)
    assert apply_extra(db, changed) == {}
    with db:
        db.execute("UPDATE node_outbound_usages SET uplink=270")
    assert apply_extra(db, changed) == {1: 50}
    assert db.execute("SELECT used_traffic FROM users").fetchone() == (500,)


def test_live_payload_targets_only_category_rules_and_loopback(monkeypatch):
    import pytest

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy/panels/bin"))
    from ig_runtime import api_endpoint, category_payload

    config = {
        "api": {"tag": "API", "services": ["RoutingService", "HandlerService"]},
        "inbounds": [{"tag": "api-in", "listen": "127.0.0.1", "port": 36833}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"rules": [{"inboundTag": ["api-in"], "outboundTag": "API"}]},
    }
    assert api_endpoint(config) == "127.0.0.1:36833"
    outbounds, routing = category_payload(config, Settings(user_ids=[1]))
    assert [o["tag"] for o in outbounds["outbounds"]] == ["CAT-instagram-u1"]
    assert [r["outboundTag"] for r in routing["routing"]["rules"]] == ["CAT-instagram-u1"]
    assert len(config["routing"]["rules"]) == 1
    config["inbounds"][0]["listen"] = "0.0.0.0"
    with pytest.raises(ValueError, match="loopback"):
        api_endpoint(config)


def test_reconcile_only_manages_category_entries(monkeypatch):
    import json

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy/panels/bin"))
    from ig_runtime import reconcile

    config = {"outbounds": [{"tag": "direct", "protocol": "freedom"}], "routing": {"rules": []}}
    tags = {"rules": {"keep-block"}, "outbounds": {"direct"}}
    mutations = []

    def call(command, *args):
        if command in ("lsrules", "lso"):
            key = "rules" if command == "lsrules" else "outbounds"
            return json.dumps({key: [{"tag": tag} for tag in tags[key]]})
        mutations.append(command)
        if command in ("rmrules", "rmo"):
            tags["rules" if command == "rmrules" else "outbounds"].difference_update(args)
        else:
            config_fragment = json.loads(Path(args[-1]).read_text())
            if command == "ado":
                tags["outbounds"].update(x["tag"] for x in config_fragment["outbounds"])
            else:
                assert command == "adrules" and args[0] == "-append"
                tags["rules"].update(x["ruleTag"] for x in config_fragment["routing"]["rules"])

    settings = Settings(user_ids=[1])
    assert reconcile(config, settings, call)[1:] == (["CAT-instagram-u1"], [], [])
    assert not mutations
    digest, desired, rules, outbounds = reconcile(config, settings, call, apply=True)
    assert desired == rules == outbounds == ["CAT-instagram-u1"]
    assert mutations == ["ado", "adrules"]
    reconcile(config, settings, call, apply=True, previous=digest)
    assert mutations == ["ado", "adrules"]
    reconcile(config, Settings(), call, apply=True)
    assert mutations[-2:] == ["rmrules", "rmo"]
    assert tags == {"rules": {"keep-block"}, "outbounds": {"direct"}}


def test_panel_reports_posted_category_charges_in_tehran_day(tmp_path, monkeypatch):
    import sqlite3
    import sys
    from contextlib import closing
    from types import ModuleType

    path = tmp_path / "accounting.db"
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
            CREATE TABLE shahrah_ig_usage(user_id, bucket, category_bytes, extra_bytes);
            INSERT INTO shahrah_ig_usage VALUES (1, '2026-11-30 20:29:59', 99, 99);
            INSERT INTO shahrah_ig_usage VALUES (1, '2026-11-30 20:30:00', 100, 300);
            INSERT INTO shahrah_ig_usage VALUES (1, '2026-12-01 20:29:59', 5, 15);
            INSERT INTO shahrah_ig_usage VALUES (1, '2026-12-01 20:30:00', 99, 99);
        """)
    monkeypatch.setenv("IG_ACCOUNTING_DB", str(path))
    monkeypatch.setenv("IG_STATS_TZ", "Asia/Tehran")
    if sys.platform == "win32":
        monkeypatch.setitem(sys.modules, "fcntl", ModuleType("fcntl"))
    app = runpy.run_path(str(Path(__file__).resolve().parents[1] / "deploy/panels/ig-mult-web/app.py"))
    assert app["posted_category_totals"]({"2026-12-01"}) == {1: (105, 315)}
    from types import SimpleNamespace
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
            CREATE TABLE users(id, username, status);
            INSERT INTO users VALUES (1,'former','active'),(2,'current','active');
            INSERT INTO shahrah_ig_usage VALUES (2,'2026-12-01 11:00:00',20,20);
        """)
    cli = SimpleNamespace(
        load_settings=lambda: Settings(user_ids=[2], multiplier=2),
        current_ids=lambda: [2], today_str=lambda: "2026-12-01",
        stats_date_span=lambda n: {"2026-12-01"}, STATS_LOG=tmp_path / "missing",
        tag_for=str, format_bytes=str, ig_extra_bytes=lambda x, m: 0,
    )
    monkeypatch.setitem(app["stats_payload"].__globals__, "_cli", cli)
    stats = app["stats_payload"](1)
    assert stats["totals"]["ig"] == 125 and stats["totals"]["extra"] == 335
    assert stats["users"][1]["historical"]
    members = app["list_payload"]()["users"]
    assert len(members) == 1 and members[0]["ig"] == 20



def test_supplemental_charge_can_exclude_other_exits(monkeypatch):
    import sqlite3
    from contextlib import closing

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy/panels/bin"))
    from ig_accounting import apply_extra

    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
            CREATE TABLE users (id, admin_id, used_traffic);
            CREATE TABLE admins (id, used_traffic);
            CREATE TABLE node_outbound_usages (id, node_id, outbound_tag, created_at, uplink, downlink);
            INSERT INTO users VALUES (1, 3, 0);
            INSERT INTO admins VALUES (3, 0);
            INSERT INTO node_outbound_usages VALUES (1, 1, 'CAT-instagram-u1', 'a', 0, 0);
            INSERT INTO node_outbound_usages VALUES (2, 2, 'CAT-instagram-u1', 'a', 0, 0);
        """)
        settings = Settings(user_ids=[1], multiplier=4)
        assert apply_extra(db, settings, node_id=2) == {}
        with db:
            db.execute("UPDATE node_outbound_usages SET downlink=100")
        assert apply_extra(db, settings, node_id=2) == {1: 300}
        assert db.execute("SELECT node_id FROM shahrah_ig_usage").fetchall() == [(2,)]


def test_controller_requires_exit_confirmation_before_billing(monkeypatch):
    import json
    import pytest

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy/panels/bin"))
    import ig_controller

    charges = []
    monkeypatch.setattr(
        ig_controller, "apply_extra",
        lambda db, settings, *, node_id, rates: charges.append((settings.user_ids, node_id)) or {4: 300},
    )
    settings = Settings(user_ids=[4], multiplier=4)
    with pytest.raises(RuntimeError, match="did not confirm"):
        ig_controller.run_cycle(None, settings, 2, lambda _: dict(desired=1, rules=0, outbounds=1))
    assert charges == []

    def confirmed(payload):
        assert json.loads(payload)["user_ids"] == [4]
        return dict(desired=1, rules=1, outbounds=1)

    assert ig_controller.run_cycle(None, settings, 2, confirmed) == {4: 300}
    assert charges == [([4], 2)]


def test_exit_policy_rejects_non_policy_input(monkeypatch):
    import pytest

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy/panels/bin"))
    from ig_runtime import read_policy

    assert read_policy(b'{"enabled":true,"user_ids":[4],"domains":["full:example.com"]}')["user_ids"] == [4]
    with pytest.raises(ValueError, match="user IDs"):
        read_policy(b'{"enabled":true,"user_ids":[true],"domains":[]}')
    with pytest.raises(ValueError, match="fields"):
        read_policy(b'{"script":"test"}')


def test_pilot_rejects_a_mismatched_host_or_unknown_user(monkeypatch):
    import sqlite3
    from contextlib import closing

    import pytest

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy/panels/bin"))
    from ig_controller import validate_pilot

    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
            CREATE TABLE nodes(id, address);
            CREATE TABLE users(id);
            INSERT INTO nodes VALUES (2, '192.0.2.21');
            INSERT INTO users VALUES (7);
        """)
        validate_pilot(db, 2, "root@192.0.2.21", 7)
        with pytest.raises(ValueError, match="does not match"):
            validate_pilot(db, 2, "root@192.0.2.22", 7)
        with pytest.raises(ValueError, match="does not exist"):
            validate_pilot(db, 2, "root@192.0.2.21", 8)


def test_membership_and_individual_rate_boundaries(monkeypatch):
    import sqlite3
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "deploy/panels/bin"))
    from ig_accounting import apply_extra
    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE users(id,admin_id,used_traffic);
        CREATE TABLE node_outbound_usages(id,node_id,outbound_tag,created_at,uplink,downlink);
        INSERT INTO users VALUES(1,NULL,0),(2,NULL,0);
        INSERT INTO node_outbound_usages VALUES
            (1,8,'CAT-instagram-u1','a',0,0),(2,8,'CAT-instagram-u2','a',0,0);
    """)
    def step(ids, rates=None):
        with db:
            db.execute("UPDATE node_outbound_usages SET uplink=uplink+100")
        return apply_extra(db, Settings(user_ids=ids, multiplier=2), rates=rates)
    assert step([1]) == {}
    assert step([1, 2]) == {1: 100}
    assert step([1, 2], {"2": 4}) == {1: 100}
    assert step([1, 2], {"2": 4}) == {1: 100, 2: 300}
    assert step([1]) == {1: 100}
    assert step([1, 2]) == {1: 100}
    assert step([1, 2]) == {1: 100, 2: 100}
