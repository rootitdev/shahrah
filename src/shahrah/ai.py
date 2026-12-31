"""Owner-only Gemini/AI Studio router. No telemetry, updater or external control plane."""

import argparse
import asyncio
import contextlib
import hmac
import json
import os
import re
import secrets
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

LOOPBACK = "127.0.0.1"
PSIPHON_SOCKET = "/run/shahrah-psi/socks"
SERVICES = {
    "gemini": (
        "gemini.google.com",
        "gemini.google",
        "geminiapi.google.com",
        "geminiweb-pa.clients6.google.com",
        "robinfrontend-pa.googleapis.com",
        "gemini.gstatic.com",
    ),
    "studio": ("aistudio.google.com", "alkalimakersuite-pa.clients6.google.com"),
    # Shared API traffic must not inherit the availability of the Studio UI.
    "api": (
        "generativelanguage.googleapis.com",
        # Exact AI endpoints follow the Gemini exit without extra probes.
        "bard.google.com",
        "gemini.google.dev",
        "gemini.googleusercontent.com",
        "proactivebackend-pa.googleapis.com",
        "makersuite.google.com",
        "ai.google.dev",
        "ai.google",
        "alkalimakersuite-pa.googleapis.com",
        "labs.google",
        "labs.google.com",
        "flow.google.com",
        "flow.google",
        "labs.googleusercontent.com",
        "aisandbox-pa.googleapis.com",
        "aisandbox-pa.clients6.google.com",
        "flowmusic.google",
        "www.flowmusic.app",
        "notebooklm.google",
        "notebooklm.google.com",
        "notebook.google.com",
        "notebooklm.googleapis.com",
        "notebooklm-pa.googleapis.com",
        "notebooklm-pa.clients6.google.com",
        "stitch.withgoogle.com",
        "stitch.google.com",
        "stitch.googleapis.com",
        "stitch-pa.googleapis.com",
        "jules.google.com",
        "jules.googleapis.com",
        "antigravity.google",
        "antigravity.googleapis.com",
        "codeassist.google",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "cloudaicompanion.googleapis.com",
        "aiplatform.googleapis.com",
        "us-central1-aiplatform.googleapis.com",
        "us-east4-aiplatform.googleapis.com",
        "europe-west4-aiplatform.googleapis.com",
        "firebasevertexai.googleapis.com",
        "generativelanguage.clients6.google.com",
        "deepmind.google",
        "opal.google",
        "opal.withgoogle.com",
        "learnyourway.withgoogle.com",
        "stax.withgoogle.com",
        "colab.research.google.com",
        "colab.sandbox.google.com",
        "pomelli.google.com",
    ),
}
HOSTS = {host: name for name, hosts in SERVICES.items() for host in hosts}
PAGES = {"gemini": "/app", "studio": "/welcome"}
TAG = "shahrah-ai-owner"


@dataclass(frozen=True)
class Exit:
    name: str
    port: int | Literal["psiphon"] | None
    country: str = ""


@dataclass(frozen=True)
class Config:
    port: int
    password: str
    exits: tuple[Exit, ...]
    interval: int
    pins: dict[str, str]


def port_number(value):
    if type(value) is not int or not 1024 <= value <= 65535:
        raise ValueError("expected an unprivileged port")
    return value


def parse(data):
    if not isinstance(data, dict) or set(data) != {
        "port",
        "password",
        "exits",
        "probe_seconds",
        "pins",
    }:
        raise ValueError("invalid configuration keys")
    port = port_number(data["port"])
    password = data["password"]
    if not isinstance(password, str) or not re.fullmatch("[a-f0-9]{64}", password):
        raise ValueError("generate a private password with secrets.token_hex(32)")
    interval = data["probe_seconds"]
    if type(interval) is not int or (interval != 0 and not 300 <= interval <= 86400):
        raise ValueError("probe_seconds must be zero or 300..86400")
    exits = []
    names = set()
    ports = {port}
    if not isinstance(data["exits"], list) or not 1 <= len(data["exits"]) <= 8:
        raise ValueError("expected 1..8 exits")
    for item in data["exits"]:
        x = Exit(**item)
        if not re.fullmatch("[a-z][a-z0-9_-]{0,31}", x.name) or x.name in names:
            raise ValueError("invalid or duplicate exit")
        if not re.fullmatch("([A-Z]{2})?", x.country):
            raise ValueError("invalid country")
        if x.port is not None and x.port != "psiphon":
            port_number(x.port)
        if x.port in ports:
            raise ValueError("duplicate port, loop or duplicate direct exit")
        names.add(x.name)
        ports.add(x.port)
        exits.append(x)
    pins = data["pins"]
    if (
        not isinstance(pins, dict)
        or not pins.keys() <= SERVICES.keys()
        or not set(pins.values()) <= names
    ):
        raise ValueError("unknown pin")
    return Config(port, password, tuple(exits), interval, pins)


def initialize(path):
    data = {
        "port": 38445,
        "password": secrets.token_hex(32),
        "exits": [{"name": "direct", "port": None}],
        "probe_seconds": 0,
        "pins": {},
    }
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as stream:
        json.dump(data, stream, indent=2)


def fragment(cfg):
    """An append-only fragment, never a replacement for the primary Xray config."""
    server = {
        "address": LOOPBACK,
        "port": cfg.port,
        "users": [{"user": "owner", "pass": cfg.password}],
    }
    rule = {
        "ruleTag": TAG,
        "type": "field",
        "user": ["1"],
        "inboundTag": ["ge-in-main", "ge-in-53"],
        "network": "tcp",
        "port": "443",
        "domain": ["full:" + h for h in HOSTS],
        "outboundTag": TAG,
    }
    return {
        "outbounds": [{"protocol": "socks", "tag": TAG, "settings": {"servers": [server]}}],
        "routing": {"rules": [rule]},
    }


def choose(exits, healthy, current, pin=None):
    # Python adaptation of NeoExit v1.1.0 internal/engine/engine.go choose.
    # Copyright (c) 2026 NeoAurora, MIT, see data/neoexit-MIT.txt.
    if pin:
        return next((x for x in exits if x.name == pin), None)
    working = [x for x in exits if x.name in healthy]
    if current in working:
        return current
    if current and current.country:
        for x in working:
            if x.country == current.country:
                return x
    return working[0] if working else None


async def send(w, data):
    w.write(data)
    await w.drain()


async def address(r, kind):
    if kind == 3:
        size = (await r.readexactly(1))[0]
    elif kind in (1, 4):
        size = 4 if kind == 1 else 16
    else:
        raise ValueError("invalid address")
    return await r.readexactly(size)


@contextlib.asynccontextmanager
async def connection(exit_, host):
    if host not in HOSTS:
        raise ValueError("unlisted destination")
    if exit_.port == "psiphon":
        dial = asyncio.open_unix_connection(PSIPHON_SOCKET)
    elif exit_.port:
        dial = asyncio.open_connection(LOOPBACK, exit_.port)
    else:
        dial = asyncio.open_connection(host, 443)
    r, w = await asyncio.wait_for(dial, 10)
    try:
        if exit_.port:
            async with asyncio.timeout(10):
                await send(w, b"\x05\x01\x00")
                if await r.readexactly(2) != b"\x05\x00":
                    raise OSError("local SOCKS unavailable")
                await send(
                    w, b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + b"\x01\xbb"
                )
                reply = await r.readexactly(4)
                if reply[:3] != b"\x05\x00\x00":
                    raise OSError("upstream refused")
                await address(r, reply[3])
                await r.readexactly(2)
        yield r, w
    finally:
        w.close()


def available(service, status, body):
    if status != 200:
        return False
    text = body.lower()
    if any(
        s in text
        for s in (
            b"not supported in your country",
            b"not available in your country",
            b"available-regions",
            b"unusual traffic",
            b"accounts.google.com/signin/v2/challenge",
        )
    ):
        return False
    markers = {
        "gemini": (b"bardchatui", b"boq_gemini"),
        "studio": (b"google ai studio", b"boq_makersuite"),
    }
    return any(s in text for s in markers[service])


async def probe(exit_, service):
    host = SERVICES[service][0]
    try:
        async with asyncio.timeout(20), connection(exit_, host) as (r, w):
            await w.start_tls(ssl.create_default_context(), server_hostname=host)
            request = (
                f"GET {PAGES[service]} HTTP/1.1\r\nHost: {host}\r\n"
                "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
            )
            await send(w, request.encode("ascii"))
            headers = await r.readuntil(b"\r\n\r\n")
            status = int(headers.split(b" ", 2)[1])
            if status != 200:
                return False
            body = bytearray()
            while len(body) < 1_500_000:
                chunk = await r.read(32768)
                if not chunk:
                    break
                body.extend(chunk)
            return available(service, status, body)
    except (
        OSError,
        ValueError,
        IndexError,
        asyncio.IncompleteReadError,
        asyncio.LimitOverrunError,
    ):
        return False


async def relay(r, w):
    while chunk := await r.read(65536):
        await send(w, chunk)
    if w.can_write_eof():
        w.write_eof()


class Router:
    def __init__(self, cfg):
        self.cfg = cfg
        self.routes = {
            s: choose(cfg.exits, {cfg.exits[0].name}, None, cfg.pins.get(s)) for s in SERVICES
        }
        if "api" not in cfg.pins:
            self.routes["api"] = self.routes["gemini"]
        self.active = 0

    async def refresh(self):
        for service in PAGES:
            if service in self.cfg.pins:
                continue
            outcomes = await asyncio.gather(*(probe(x, service) for x in self.cfg.exits))
            good = {x.name for x, ok in zip(self.cfg.exits, outcomes, strict=True) if ok}
            self.routes[service] = choose(self.cfg.exits, good, self.routes[service])
        # No synthetic requests to a paid API. It follows Gemini unless pinned.
        if "api" not in self.cfg.pins:
            self.routes["api"] = self.routes["gemini"]

    async def monitor(self):
        while True:
            await asyncio.sleep(self.cfg.interval)
            await self.refresh()

    async def authenticate(self, r, w):
        read = r.readexactly
        ver, count = await read(2)
        if ver != 5 or 2 not in await read(count):
            await send(w, b"\x05\xff")
            return None
        await send(w, b"\x05\x02")
        ver, size = await read(2)
        user = await read(size)
        password = await read((await read(1))[0])
        if (
            ver != 1
            or user != b"owner"
            or not hmac.compare_digest(password, self.cfg.password.encode())
        ):
            await send(w, b"\x01\x01")
            return None
        await send(w, b"\x01\x00")
        if await read(4) != b"\x05\x01\x00\x03":
            return ""
        host = (await address(r, 3)).decode("ascii").lower()
        return host if await read(2) == b"\x01\xbb" and host in HOSTS else ""

    async def handle(self, r, w):
        if self.active >= 128:
            w.close()
            return
        self.active += 1
        pending = False
        try:
            async with asyncio.timeout(8):
                host = await self.authenticate(r, w)
            if host is None:
                return
            pending = True
            x = self.routes.get(HOSTS.get(host))
            if not x:
                raise ValueError("blocked")
            async with connection(x, host) as (up, down):
                pending = False
                await send(w, b"\x05\x00\x00\x01" + bytes(6))
                tasks = [asyncio.create_task(relay(r, down)), asyncio.create_task(relay(up, w))]
                try:
                    await asyncio.gather(*tasks)
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
        except (ValueError, OSError, asyncio.IncompleteReadError):
            if pending:
                w.write(b"\x05\x02\x00\x01" + bytes(6))
        finally:
            self.active -= 1
            w.close()

    async def serve(self):
        if self.cfg.interval:
            await self.refresh()
        async with (
            await asyncio.start_server(self.handle, LOOPBACK, self.cfg.port) as server,
            asyncio.TaskGroup() as group,
        ):
            if self.cfg.interval:
                group.create_task(self.monitor())
            await server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["init", "check", "render", "serve", "probe"])
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "init":
            initialize(args.config)
            return
        cfg = parse(json.loads(args.config.read_text(encoding="utf-8-sig")))
        if args.command == "check":
            print("OK (offline)")
        elif args.command == "render":
            print(json.dumps(fragment(cfg), indent=2))
        elif args.command == "probe":
            router = Router(cfg)
            asyncio.run(router.refresh())
            print(json.dumps({s: x.name if x else None for s, x in router.routes.items()}))
        else:
            asyncio.run(Router(cfg).serve())
    except (OSError, TypeError, ValueError):
        parser.error("invalid configuration or unavailable local socket")


if __name__ == "__main__":
    main()
