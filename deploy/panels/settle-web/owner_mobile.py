"""Installable settlement UI. PasarGuard verifies all passkeys."""
import http.client
import base64
import hmac
import json
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).with_name("owner_mobile")
ORIGIN = "https://panel.hoshmehr.ir"


def owner(session):
    return bool(session and session["role"] == "op" and session.get("admin_id") == 1)


def marker(app, row):
    aid = row["id"]
    signature = app._sign(f"mobile-v2:{aid}:{row['created_at']}:{row['username']}")
    return f"settle_key_{aid}={signature}"


def paired(handler, app, row=None):
    cookies = handler.headers.get("Cookie", "").split("; ")
    legacy = "settle_mobile=" + app._sign("owner-mobile-v1")
    if row is None:
        return legacy in cookies or any(c.startswith("settle_key_") for c in cookies)
    expected = marker(app, row)
    return (row["id"] == 1 and legacy in cookies) or any(
        hmac.compare_digest(c.encode(), expected.encode()) for c in cookies)


def login(html):
    script = (ROOT/"auth.js").read_text("utf8")
    return html.replace("</form>", """<button type="button" hidden id="loginKey">ورود با قفل گوشی</button>
    </form><script>""" + script + """
    const keyButton=document.getElementById('loginKey');
    if(window.PublicKeyCredential?.parseRequestOptionsFromJSON && localStorage.getItem('settle-key-ready')){
      keyButton.hidden=false;
      const user=document.querySelector('input[name=user]');
      if(!user.value)user.value=localStorage.getItem('settle-key-name')||'';
      keyButton.onclick=()=>mobileKey(false,undefined,user.value.trim()).catch(e=>alert(e.message));
    }
    </script>""")


def page(html, manifest_id):
    html = html.replace('id=${u.id}</div></td>', 'id=${u.id}</div>${u.deleted?"":`<button type="button" class="ghost" data-uid="${u.id}" data-name="${esc(u.username)}" onclick="shareOwner(this)">ارسال اشتراک</button>`}</td>')
    return html.replace("</head>", (ROOT/"head.html").read_text("utf8").replace("MANIFEST_ID",manifest_id).replace("/*AUTH*/",(ROOT/"auth.js").read_text("utf8")) + "</head>")


def reseller_page(html):
    head = (ROOT/"head.html").read_text("utf8")
    head = head.replace("?v=MANIFEST_ID","").replace("/*AUTH*/",(ROOT/"auth.js").read_text("utf8"))
    head = head.split("/*OWNER_TOOLS*/")[0] + "});\n</script>"
    return html.replace("</head>", head.replace("/*RESELLER*/false", "true") + "</head>")


def get(handler, path, session, manifest_id):
    if path in ("/manager-102.apk","/manager-103.apk"):
        if not session or session.get("role") not in ("op", "ro"):
            return handler._fail("دسترسی ندارید.",403)
        apk = ROOT / path[1:]
        version = "1.0.3" if path == "/manager-103.apk" else "1.0.2"
        if not apk.is_file():
            return handler._fail("فایل موجود نیست.",404)
        return handler._send(200, apk.read_bytes(), "application/vnd.android.package-archive",
                             [("Content-Disposition", f'attachment; filename="Shahrah-Manager-{version}.apk"')])
    if path == "/mobile.webmanifest":
        handler._send(200, (ROOT/"manifest.json").read_bytes(), "application/manifest+json")
    elif path in ("/icon192.png","/icon512.png","/worker.js"):
        mime = "image/png" if path.endswith(".png") else "text/javascript"
        handler._send(200, (ROOT/path[1:]).read_bytes(), mime)
    else:
        handler._fail("دسترسی ندارید.",403)


def panel(path, payload=None, token=None, form=False):
    headers = {"Origin":ORIGIN}
    if token:
        headers["Authorization"] = "Bearer " + token
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
        body = (urllib.parse.urlencode(payload) if form else json.dumps(payload)).encode()
    conn = http.client.HTTPConnection("127.0.0.1",8000,timeout=12)
    try:
        conn.request("GET" if body is None else "POST", "/api/admin"+path, body, headers)
        res = conn.getresponse()
        if res.status != 200:
            raise ValueError
        return json.loads(res.read())
    finally:
        conn.close()


def post(handler, app, path, session):
    if handler.headers.get("Origin") != ORIGIN or handler.headers.get("X-Owner-Mobile") != "1":
        return handler._fail("دسترسی ندارید.",403)
    try:
        data = handler._read_json()
        if path == "/mobile/share":
            if not owner(session) or type(data.get("id")) is not int:
                raise ValueError
            user = app.pay._panel_request("GET", f"/api/user/by-id/{data['id']}")
            url = user["subscription_url"]
            if user["username"] != data.get("username") or not url.startswith("https://"):
                raise ValueError
            return handler._ok({"url":url})
        if path not in ("/mobile/register/options","/mobile/register/verify",
                        "/mobile/login/options","/mobile/login/verify"):
            raise ValueError
        register = "/register/" in path
        if register:
            if not session or not (owner(session) or session["role"] == "ro" and session["admin_id"] > 1):
                raise ValueError
            aid = session["admin_id"]
            if not data.get("password") or not app.login_allowed(f"key-register:{aid}"):
                raise ValueError
        else:
            if session or not paired(handler, app) or not app.login_allowed(handler._client_ip()):
                raise ValueError
            requested = str(data.get("username") or "").strip()
            aid = app.panel_admin_by_name(requested)["id"] if requested else 1
        row = app.panel_query("SELECT id,username,created_at FROM admins WHERE id=? AND status='active'", [aid])[0]
        if not register and not paired(handler, app, row):
            raise ValueError
        name = row["username"]
        token = None
        if register:
            token = panel("/token",dict(username=name,password=data["password"]),form=True)["access_token"]
            if panel("",token=token)["id"] != aid:
                raise ValueError
        payload = {"name":"Shahrah mobile"} if register else {"username":name}
        if path.endswith("/verify"):
            payload["credential"] = data["credential"]
            if not register:
                raw = data["credential"]["response"]["authenticatorData"]
                signed = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
                if len(signed) < 37 or signed[32] & 5 != 5:
                    raise ValueError
        result = panel("/passkey/"+path.split("/mobile/")[1],payload,token)
        cookie = marker(app,row) + "; Secure; HttpOnly; SameSite=Strict; Path=/settle/; Max-Age=15552000"
        if path.endswith("/options"):
            if register:
                result.setdefault("authenticatorSelection", {})["userVerification"]="required"
                result["authenticatorSelection"]["authenticatorAttachment"]="platform"
                if result.get("excludeCredentials"):
                    return handler._send(200,json.dumps(result).encode(),"application/json",
                                         [("Set-Cookie",cookie)])
            else:
                result["userVerification"]="required"
            return handler._ok(result)
        if register:
            return handler._send(200,json.dumps({"ok":True,"username":name}).encode(),"application/json",
                                 [("Set-Cookie",cookie)])
        if (panel("",token=result["access_token"])["id"] != aid or
                not app.panel_query("SELECT id FROM admins WHERE id=? AND status='active' AND created_at=?",
                                    [aid,row["created_at"]])):
            raise ValueError
        role, ttl = ("op",app.OPERATOR_TTL) if aid == 1 else ("ro",app.RESELLER_TTL)
        handler._send(200,b'{"ok":true}',"application/json",
                      [handler._set_cookie_header(app.make_session(role,aid),max_age=ttl)])
    except Exception:
        handler._fail("تأیید کلید ورود انجام نشد. ورود با رمز را امتحان کنید.",403)
