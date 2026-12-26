import importlib
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
import sqlite3
import threading

import pytest


@pytest.fixture
def env(tmp_path, monkeypatch):
    folder = Path(__file__).resolve().parents[1] / "deploy/panels/settle-web"
    monkeypatch.syspath_prepend(str(folder))
    module = importlib.import_module("device_access")
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE users(id,username,admin_id,created_at,status,hwid_limit);
        CREATE TABLE user_hwids(id,user_id,hwid,device_model,device_os,last_used_at,created_at);
        INSERT INTO users VALUES(8,'Example',2,'birth','active',1);
        INSERT INTO user_hwids VALUES(10,8,'old-device','Phone','A',12,10);
    """)
    sent = []

    def request(method, path, *args):
        sent.append((method,path,args))
        if method=="DELETE":
            db.execute("DELETE FROM user_hwids WHERE id=10")

    app = SimpleNamespace(_cfg={"DB_PATH":str(tmp_path/"data.db"),"SESSION_SECRET":"fixture"},
                          PG_PATH=tmp_path, customers=SimpleNamespace(_activity={}),
                          _finance_lock=threading.RLock(),pay=SimpleNamespace(_panel_request=request),
                          panel_query=lambda sql,args:[dict(r) for r in db.execute(sql,args)])
    yield module,app,sent
    db.close()


def test_explicit_delete(env):
    d,a,sent = env
    data = dict(id=8,action="devices")
    row = d.manage(a,2,data)["devices"][0]
    assert "old-device" not in str(row)
    data.update(action="forget",handle=row["handle"])
    with pytest.raises(ValueError):
        d.manage(a,3,data)
    with pytest.raises(ValueError):
        d.manage(a,2,dict(data,handle="other"))
    assert not sent
    assert d.manage(a,2,data)["ok"]
    assert sent[0][1]=="/api/user/8/hwids/old-device"
    with pytest.raises(ValueError):
        d.manage(a,2,data)


def test_alerts_are_scoped_and_opt_in(env,monkeypatch):
    d,a,sent = env
    path = "/sub/example_token"
    lookup = lambda _: {"id":8,"username":"Example"}
    for device in ["","old-device"]:
        d.denied(a,path,device,lookup)
    assert not d.alerts(a,2)
    start = int(d.time.time())
    for offset in (0,1,300,600):
        monkeypatch.setattr(d.time,"time",lambda: start+offset)
        d.denied(a,path,"new-device",lookup)
    assert d.alerts(a,2)[8,"birth"]["hits"]==3
    assert not d.alerts(a,3) and not sent
    a._cfg["DEVICE_AUTO_SUSPEND"]="1"
    for offset in (90000,90300,90600):
        d.denied(a,path,"new-device",lookup)
    assert sent==[("PUT","/api/user/by-id/8",({"status":"disabled"},))]


def test_gate_uses_verified_identity(env,monkeypatch):
    gate = importlib.import_module("owner_gate")
    headers = Message()
    assert not gate.owner(headers)
    headers["Authorization"]="Bearer example"
    monkeypatch.setattr(gate,"request",lambda *a:(200,b'{"id":12}'))
    assert not gate.owner(headers)
    monkeypatch.setattr(gate,"request",lambda *a:(200,b'{"id":1}'))
    assert gate.owner(headers)
    headers["X-API-Key"]="ambiguous"
    assert not gate.owner(headers)
