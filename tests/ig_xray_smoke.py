"""Loopback-only Xray category traffic smoke test. Pass an Xray executable."""
import http.server
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack
from pathlib import Path


def smoke(binary):
    with ExitStack() as ports:
        sockets = [ports.enter_context(socket.socket()) for _ in range(3)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        api_port, entry, socks_port = [sock.getsockname()[1] for sock in sockets]
    identity = str(uuid.uuid4())
    payload = b"x" * 100000
    tag = "CAT-instagram-u900001"
    hostname = "ig-smoke.test"

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_):
            pass

    with tempfile.TemporaryDirectory() as work, http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), Origin
    ) as origin:
        threading.Thread(target=origin.serve_forever, daemon=True).start()

        def save(name, config):
            path = Path(work) / f"{name}.json"
            path.write_text(json.dumps(config))
            return str(path)

        server = save("server", {
            "api": {"tag": "api", "listen": f"127.0.0.1:{api_port}",
                    "services": ["HandlerService", "RoutingService", "StatsService"]},
            "stats": {},
            "dns": {"hosts": {hostname: "127.0.0.1"}, "servers": ["localhost"]},
            "policy": {"system": {"statsOutboundDownlink": True},
                       "levels": {"0": {"statsUserDownlink": True}}},
            "routing": {"rules": [{"type": "field", "ruleTag": "existing-block",
                                   "protocol": ["bittorrent"], "outboundTag": "block"}]},
            "inbounds": [{"listen": "127.0.0.1", "port": entry, "protocol": "vless",
                          "settings": {"decryption": "none",
                                       "clients": [{"id": identity, "email": "900001"}]}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"},
                          {"tag": "block", "protocol": "blackhole"}],
        })
        client = save("client", {
            "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks"}],
            "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
                "address": "127.0.0.1", "port": entry,
                "users": [{"id": identity, "encryption": "none"}],
            }]}}],
        })

        def api(command, *args):
            cmd = [binary, "api", command, "-s", f"127.0.0.1:{api_port}", *args]
            result = subprocess.run(cmd, capture_output=True, timeout=6)
            if result.returncode:
                raise RuntimeError(f"{command}: {result.stdout!r} {result.stderr!r}")
            return result.stdout

        processes = []
        try:
            for name, path in (("server", server), ("client", client)):
                log = Path(work) / f"{name}.log"
                with log.open("wb") as stream:
                    processes.append(subprocess.Popen(
                        [binary, "run", "-c", path],
                        stdout=stream, stderr=subprocess.STDOUT,
                    ))
            time.sleep(1)
            assert all(p.poll() is None for p in processes)
            api("ado", save("out", {"outbounds": [{
                "tag": tag, "protocol": "freedom", "settings": {
                    "domainStrategy": "UseIPv4",
                    "finalRules": [{
                        "action": "allow", "network": "tcp",
                        "ip": ["127.0.0.1/32"], "port": str(origin.server_port),
                    }],
                },
            }]}))
            api("adrules", "-append", save("rule", {"routing": {"rules": [{
                "type": "field", "ruleTag": tag, "user": ["900001"],
                "domain": [f"full:{hostname}"], "outboundTag": tag,
            }]}}))
            assert subprocess.check_output([
                "curl", "-fsS", "--noproxy", "", "--socks5-hostname", f"127.0.0.1:{socks_port}",
                f"http://{hostname}:{origin.server_port}/",
            ], timeout=8) == payload
            stats = {r["name"]: int(r.get("value", 0)) for r in json.loads(api("statsquery"))["stat"]}
            category = stats[f"outbound>>>{tag}>>>traffic>>>downlink"]
            user = stats["user>>>900001>>>traffic>>>downlink"]
            assert category >= len(payload) and category == user, (category, user)
            print(f"Origin body {len(payload)} bytes; matched category and user counters {category} bytes")
        except Exception:
            for log in Path(work).glob("*.log"):
                print(log.name, log.read_text(errors="replace")[-2000:], file=sys.stderr)
            raise
        finally:
            for process in processes:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            origin.shutdown()


if __name__ == "__main__":
    smoke(sys.argv[1])
