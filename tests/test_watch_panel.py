import importlib.util
import json
import time
from pathlib import Path

import pytest


@pytest.fixture
def watch(tmp_path):
    source = Path(__file__).parents[1] / "deploy/panels/sni-watch/app.py"
    spec = importlib.util.spec_from_file_location("watch_app", source)
    app = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(app)
    path = tmp_path / "access.log"
    path.touch()
    app._cfg = dict(DB_PATH=str(tmp_path / "watch.db"), USERMAP=str(tmp_path/"map"),
                    ACCESS_LOGS=str(path), PANEL_STATUS=str(tmp_path/"status"))
    app._adult = {"example.org"}
    conn = app.db()
    conn.execute("INSERT INTO watchlist(email,created,label) VALUES('11',0,'demo')")
    app.refresh_watch()
    app.read_batch(conn, path)
    yield app, conn, path
    conn.close()


def event(ts):
    return time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(ts)).encode() + (
        b" from 192.0.2.1:20 accepted tcp:example.org:443 email: 11\n"
    )


def test_offset_pause_rotation_and_replay(watch):
    a, c, path = watch
    now = int(time.time()) - 30
    line = event(now)
    path.write_bytes(line + line[:-1])
    a.read_batch(c, path)
    assert tuple(c.execute("select ts,count from hits").fetchone()) == (now, 1)
    with path.open("ab") as f:
        f.write(b"\n")
    with a.closing(a.db()) as other:
        a.read_batch(other, path)
        a.read_batch(other, path)
    assert c.execute("select count from hits").fetchone()[0] == 2
    a.set_collector_paused(True)
    with path.open("ab") as f:
        f.write(line)
    a.set_collector_paused(False)
    a.read_batch(c, path)
    assert c.execute("select count from hits").fetchone()[0] == 2
    a.ingest_line(c, line.decode(), now)
    assert c.execute("select count from hits").fetchone()[0] == 2
    path.rename(path.with_suffix(".old"))
    path.write_bytes(event(a._resume_from))
    a.read_batch(c, path)
    assert c.execute("select sum(count) from hits").fetchone()[0] == 3
    c.execute("update watchlist set enabled=0")
    a.refresh_watch()
    a.ingest_line(c, line.decode(), now)
    assert not a._last_seen
    assert c.execute("select sum(count) from hits").fetchone()[0] == 3


def test_api_counts_and_pages(watch):
    a, c, path = watch
    c.executemany("insert into hits(ts,log_ts,email,domain,count) values(?,?,?,?,?)",
                  [(time.time(), "test", "11", "example.org", 2)] * 51)
    class Request:
        path = "/api/hits?page=2&client=11"
        def _send(self, status, body, mime):
            self.data = json.loads(body)
    req = Request()
    a.Handler._api_hits(req)
    assert len(req.data["hits"]) == 1
    assert req.data["stats"]["groups"] == 51
    assert req.data["stats"]["total"] == 102

def test_relay_rotation_waits_for_checkpoint(watch, monkeypatch):
    from io import BytesIO
    a, c, path = watch
    spec = importlib.util.spec_from_file_location("watch_relay", Path(a.__file__).with_name("relay.py"))
    relay = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(relay)
    monkeypatch.setattr(relay, "LIMIT", 1)
    line = event(int(time.time()) - 1)
    path.write_bytes(line)
    relay.mirror(path, BytesIO(line))
    assert path.read_bytes() == line * 2
    a.read_batch(c, path)
    relay.mirror(path, BytesIO(line + b"partial"))
    assert path.read_bytes() == line
    assert path.with_suffix(".log.1").read_bytes() == line * 2
    a.read_batch(c, path)
    assert c.execute("select sum(count) from hits").fetchone()[0] == 3
