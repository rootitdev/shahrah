import asyncio
import json
import socket
from unittest.mock import AsyncMock

import pytest

from shahrah import ai


def config(**kwargs):
    data = dict(
        port=38445,
        password="a" * 64,
        exits=[{"name": "local", "port": None}],
        probe_seconds=0,
        pins={},
    )
    data.update(kwargs)
    return ai.parse(data)


def test_private_init(tmp_path, monkeypatch, capsys):
    def deny(*args, **kwargs):
        pytest.fail("offline command attempted network access")

    monkeypatch.setattr(socket, "getaddrinfo", deny)
    monkeypatch.setattr(socket, "create_connection", deny)
    monkeypatch.setattr(asyncio, "open_connection", deny)
    path = tmp_path / "owner.json"
    for command in ("init", "check", "render"):
        monkeypatch.setattr("sys.argv", ["shahrah-ai", command, str(path)])
        ai.main()
        result = capsys.readouterr().out
        if command == "check":
            assert result == "OK (offline)\n"
    with pytest.raises(FileExistsError):
        ai.initialize(path)
    cfg = ai.parse(json.loads(path.read_text()))
    assert cfg.interval == 0
    assert json.loads(result) == ai.fragment(cfg)


def test_exact_scope():
    d = ai.fragment(config())
    (rule,) = d["routing"]["rules"]
    assert rule["user"] == ["1"]
    assert rule["inboundTag"] == ["ge-in-main", "ge-in-53"]
    assert rule["port"] == "443" and rule["network"] == "tcp"
    assert set(rule["domain"]) == {"full:" + h for h in ai.HOSTS}
    assert "full:gemini.google.com" in rule["domain"]
    for host in (
        "geminiweb-pa.clients6.google.com",
        "robinfrontend-pa.googleapis.com",
        "gemini.gstatic.com",
    ):
        assert "full:" + host in rule["domain"]
        assert ai.HOSTS[host] == "gemini"
    assert "full:aistudio.google.com" in rule["domain"]
    for host in ("labs.google", "flow.google.com", "aisandbox-pa.googleapis.com",
                 "notebooklm.google.com", "stitch.withgoogle.com", "jules.google.com"):
        assert "full:" + host in rule["domain"]
    assert len(ai.HOSTS) == sum(map(len, ai.SERVICES.values()))
    assert not set(ai.HOSTS) & {
        "www.google.com",
        "google.com",
        "googleapis.com",
        "accounts.google.com",
        "mail.google.com",
        "youtube.com",
        "googleusercontent.com",
        "storage.googleapis.com",
    }
    assert d["outbounds"][0]["settings"]["servers"][0]["address"] == "127.0.0.1"


@pytest.mark.parametrize(
    "bad",
    [
        {"report_url": "https://example.org"},
        {"probe_seconds": True},
        {"probe_seconds": 1},
        {"exits": [{"name": "loop", "port": 38445}]},
        {"pins": {"api": "other"}},
        {"exits": [{"name": "remote", "port": 9000, "address": "example.org"}]},
        {"exits": []},
        {"password": ""},
    ],
)
def test_reject(bad):
    with pytest.raises((ValueError, TypeError)):
        config(**bad)


def test_select():
    a, b, c = ai.Exit("a", None, "DE"), ai.Exit("b", 9000, "NL"), ai.Exit("c", 9001, "DE")
    exits = (a, b, c)
    assert ai.choose(exits, {"a", "b"}, b) == b
    assert ai.choose(exits, {"b", "c"}, a) == c
    assert ai.choose(exits, set(), a) is None
    assert ai.choose(exits, {"a"}, None, "b") == b


def test_separate_services(monkeypatch):
    async def healthy(x, s):
        return (x.name, s) in {("direct", "studio"), ("backup", "gemini")}

    mock = AsyncMock(side_effect=healthy)
    monkeypatch.setattr(ai, "probe", mock)
    router = ai.Router(
        config(exits=[{"name": "direct", "port": None}, {"name": "backup", "port": 9191}])
    )
    asyncio.run(router.refresh())
    assert {s: x.name for s, x in router.routes.items()} == dict(
        gemini="backup", api="backup", studio="direct"
    )
    assert mock.await_count == 4
    mock.side_effect = None
    mock.return_value = False
    asyncio.run(router.refresh())
    assert all(x is None for x in router.routes.values())


@pytest.mark.parametrize(
    "service,marker", [("studio", b"Google AI Studio"), ("gemini", b"BardChatUi")]
)
def test_denials(service, marker):
    assert ai.available(service, 200, marker)
    for status in (301, 403, 429, 503):
        assert not ai.available(service, status, marker)
    assert not ai.available(service, 200, b"Sign in")
    assert not ai.available(service, 200, marker + b" not supported in your country")


def test_probes_send_only_public_requests(monkeypatch):
    from contextlib import asynccontextmanager

    sent = []

    @asynccontextmanager
    async def fake(exit_, host):
        r = asyncio.StreamReader()
        r.feed_data(b"HTTP/1.1 200 OK\r\n\r\nBardChatUi Google AI Studio")
        r.feed_eof()
        w = AsyncMock()
        w.write = sent.append
        yield r, w
        w.start_tls.assert_awaited_once()
        assert w.start_tls.await_args.kwargs["server_hostname"] == host

    monkeypatch.setattr(ai, "connection", fake)
    asyncio.run(ai.Router(config()).refresh())
    assert set(sent) == {
        (
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
            "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ).encode()
        for host, path in (("gemini.google.com", "/app"), ("aistudio.google.com", "/welcome"))
    }


def test_loopback_end_to_end(monkeypatch):
    asyncio.run(loopback(monkeypatch))


def test_psiphon_never_falls_back_to_direct(monkeypatch):
    cfg = config(exits=[{"name": "de", "port": "psiphon"}])
    dial = AsyncMock(side_effect=ConnectionRefusedError)
    direct = AsyncMock()
    monkeypatch.setattr(asyncio, "open_unix_connection", dial, raising=False)
    monkeypatch.setattr(asyncio, "open_connection", direct)
    for service in ("gemini", "studio"):
        assert not asyncio.run(ai.probe(cfg.exits[0], service))
    assert dial.await_count == 2
    dial.assert_called_with("/run/shahrah-psi/socks")
    direct.assert_not_called()


async def loopback(monkeypatch):
    seen = []

    async def echo(r, w):
        try:
            assert await r.readexactly(3) == b"\x05\x01\x00"
            await ai.send(w, b"\x05\x00")
            assert await r.readexactly(4) == b"\x05\x01\x00\x03"
            seen.append(await ai.address(r, 3))
            assert await r.readexactly(2) == b"\x01\xbb"
            await ai.send(w, b"\x05\x00\x00\x01" + bytes(6))
            await ai.send(w, await r.readexactly(5))
        finally:
            w.close()

    connect = asyncio.open_connection

    async def guarded(host, port):
        assert host == "127.0.0.1"
        return await connect(host, port)

    monkeypatch.setattr(asyncio, "open_connection", guarded)
    async with await asyncio.start_server(echo, ai.LOOPBACK, 0) as upstream:
        port = upstream.sockets[0].getsockname()[1]
        cfg = config(exits=[{"name": "test", "port": port}])
        router = ai.Router(cfg)
        async with await asyncio.start_server(router.handle, ai.LOOPBACK, 0) as srv:

            async def request(host, password=cfg.password, port=443):
                r, w = await guarded(ai.LOOPBACK, srv.sockets[0].getsockname()[1])
                try:
                    await ai.send(w, b"\x05\x02\x00\x02")
                    assert await r.readexactly(2) == b"\x05\x02"
                    await ai.send(w, b"\x01\x05owner\x40" + password.encode())
                    auth = await r.readexactly(2)
                    if password != cfg.password:
                        assert auth == b"\x01\x01"
                        return
                    assert auth == b"\x01\x00"
                    await ai.send(
                        w, b"\x05\x01\x00\x03" + bytes([len(host)]) + host + port.to_bytes(2)
                    )
                    reply = await r.readexactly(10)
                    if reply[1]:
                        return False
                    await ai.send(w, b"hello")
                    return await r.readexactly(5) == b"hello"
                finally:
                    w.close()
                    await w.wait_closed()

            async with asyncio.timeout(5):
                await request(b"gemini.google.com", "b" * 64)
                assert not await request(b"gemini.google.com.attacker.test")
                assert not await request(b"accounts.google.com")
                assert not await request(b"gemini.google.com", port=80)
                assert await request(b"gemini.google.com")
                assert await request(b"aistudio.google.com")
                assert seen == [b"gemini.google.com", b"aistudio.google.com"]
