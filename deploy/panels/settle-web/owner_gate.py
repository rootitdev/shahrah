"""Private Caddy authorization endpoint and rejected subscription observer."""
import http.client
import json
import queue
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import app
import device_access

pending = queue.Queue(maxsize=64)


def request(path, headers=None, body=None):
    con = http.client.HTTPConnection("127.0.0.1",8000,timeout=10)
    try:
        con.request("GET" if body is None else "POST",path,body,headers or {})
        response = con.getresponse()
        return response.status,response.read(262144)
    finally:
        con.close()


def lookup(path):
    status, raw = request(path, {"Accept":"application/json"})
    return json.loads(raw) if status == 200 else {}


def worker():
    while True:
        try:
            device_access.denied(app,*pending.get(),lookup)
        except Exception:
            print("Device event could not be verified",flush=True)


def owner(headers):
    auth = {}
    for key in ("Authorization","X-API-Key"):
        values = headers.get_all(key) or []
        if len(values)>1:
            return False
        if values:
            auth[key] = values[0]
    if len(auth)!=1:
        return False
    status, raw = request("/api/admin",auth)
    return status==200 and json.loads(raw).get("id")==1


class Gate(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def reply(self,status,data=b""):
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?")[0]=="/denied":
            try:
                pending.put_nowait((self.headers.get("X-Sub-Path",""),self.headers.get("X-HWID","")))
            except queue.Full:
                pass
            self.reply(204)
            return
        try:
            allowed = self.path.split("?")[0]=="/owner" and owner(self.headers)
        except Exception:
            allowed = False
        self.reply(204 if allowed else 403, b"" if allowed else b'{"detail":"Owner only"}')

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length","0"))
            if not 0<size<=16384 or self.path.split("?")[0].rstrip("/")!="/api/admin/token":
                return self.reply(400)
            body = self.rfile.read(size)
            form = parse_qs(body.decode(),keep_blank_values=True,max_num_fields=20)
            users = form.get("username",[])
            if len(users)!=1 or not app.panel_query(
                    "SELECT id FROM admins WHERE id=1 AND status='active' AND lower(username)=lower(?)", users):
                return self.reply(403,b'{"detail":"Owner only"}')
            status,raw = request("/api/admin/token",{"Content-Type":"application/x-www-form-urlencoded"},body)
            if status==200:
                token = json.loads(raw)["access_token"]
                code,who = request("/api/admin",{"Authorization":"Bearer "+token})
                if code!=200 or json.loads(who).get("id")!=1:
                    return self.reply(403)
            self.reply(status,raw)
        except Exception:
            self.reply(502)


if __name__=="__main__":
    app._cfg=app.load_cfg()
    threading.Thread(target=worker,daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1",8797),Gate).serve_forever()
