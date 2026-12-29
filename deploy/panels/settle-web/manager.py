"""Device policy, download settings and private alert subscriptions."""
import json, os, re, secrets, sqlite3, time
from pathlib import Path
from contextlib import closing,contextmanager
from urllib.parse import urlsplit
import settle_controls as controls

ROOT=Path('/var/lib/settle-web')
PUBLIC=Path('/var/lib/shahrah-downloads/catalog.json')
DEFAULT=dict(enabled=False,limit=3,gap=5,hours=1,scope=[],since=0)
LINKS=[
 ['اندروید','v2rayNG','https://github.com/2dust/v2rayNG/releases/latest'],
 ['ویندوز','v2rayN','https://github.com/2dust/v2rayN/releases/latest'],
 ['آیفون','V2Box','https://apps.apple.com/us/app/v2box-v2ray-client/id6446814690'],
 ['لینوکس','v2rayN','https://github.com/2dust/v2rayN/releases/latest']]
TOPICS = {
    "warning":"دستگاه اضافه", "end":"پایان تعلیق یا نیاز به بررسی",
    "credit":"نزدیک شدن به سقف اعتبار", "due":"یادآوری تسویه",
    "settlement":"ثبت تسویه", "waive_request":"حذف بدون هزینه",
    "bot":"قطعی ربات فروش", "day":"گزارش روزانه", "month":"گزارش ماهانه",
}
TOKEN = Path("/etc/settle-web/manager.token")


def rotate(value):
    import fcntl, subprocess, stores, tempfile
    value = str(value).strip()
    check(re.fullmatch(r"[0-9]{5,15}:[A-Za-z0-9_-]{30,100}", value), "فرمت توکن صحیح نیست.")
    with (ROOT / "rotation.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = TOKEN.read_text().strip()
        check(value.split(":")[0] == old.split(":")[0], "فقط توکن جدید همین ربات پذیرفته می‌شود.")
        try:
            bot = stores.tg(value, "getMe")
            hook = stores.tg(value, "getWebhookInfo")
        except Exception:
            raise ValueError("تلگرام توکن را تأیید نکرد. توکن و اتصال را بررسی کنید.") from None
        check(str(bot["id"]) == old.split(":")[0] and not hook["url"], "شناسه ربات یا وب‌هوک ناسازگار است.")
        def install(secret):
            with tempfile.NamedTemporaryFile(dir=TOKEN.parent, delete=False, mode="w") as tmp:
                tmp.write(secret + "\n")
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, TOKEN)
            subprocess.run(["systemctl","restart","shahrah-manager.service"],check=True,timeout=25)
            subprocess.run(["systemctl","is-active","--quiet","shahrah-manager.service"],check=True,timeout=5)
        if value != old:
            try:
                install(value)
            except Exception:
                install(old)
                raise ValueError("راه‌اندازی ناموفق بود. فایل قبلی برگردانده شد.") from None
        return bot["username"]


def check(ok,msg='درخواست نامعتبر است'):
    if not ok:raise ValueError(msg)

@contextmanager
def database():
    with closing(sqlite3.connect(ROOT/'manager.db',timeout=4,isolation_level=None)) as db:
        db.row_factory=sqlite3.Row
        if not db.execute('pragma user_version').fetchone()[0]:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT);
            CREATE TABLE IF NOT EXISTS bindings(aid INTEGER PRIMARY KEY,identity TEXT,chat INTEGER UNIQUE,stamp INTEGER);
            CREATE TABLE IF NOT EXISTS pairing(key TEXT PRIMARY KEY,aid INTEGER UNIQUE,identity TEXT,expires INTEGER);
            CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY,aid INTEGER,uid INTEGER,born TEXT,name TEXT,stamp INTEGER,kind TEXT);
            CREATE INDEX IF NOT EXISTS history ON log(aid,uid,born,stamp);
            CREATE TABLE IF NOT EXISTS holds(uid INTEGER PRIMARY KEY,aid INTEGER,born TEXT,edit TEXT,until_ts INTEGER,identity TEXT);
            CREATE TABLE IF NOT EXISTS seen(k TEXT PRIMARY KEY,stamp INTEGER);
            CREATE TABLE IF NOT EXISTS queue(id INTEGER PRIMARY KEY,aid INTEGER,chat INTEGER,body TEXT,event INTEGER,tries INTEGER DEFAULT 0);
            PRAGMA user_version=1;
            """)
        yield db

def get(db,k,default=None):
    row=db.execute('SELECT v FROM kv WHERE k=?',(k,)).fetchone()
    return json.loads(row[0]) if row else default

def put(db,k,v):
    db.execute('REPLACE INTO kv VALUES(?,?)',(k,json.dumps(v)))

def identities(app):
    rows=app.panel_query("SELECT id,username,created_at FROM admins WHERE status='active'")
    return {r['id']:(controls.identity(r),r['username']) for r in rows}

def catalog():
    if PUBLIC.exists():return json.loads(PUBLIC.read_text())
    return [dict(os=o,title=t,url=u,version='',note='') for o,t,u in LINKS]

def save_links(rows):
    check(len(rows)==4)
    result=[]
    for (platform,_,_),item in zip(LINKS,rows):
        title,url,version,note=[str(item.get(k,'')).strip() for k in ('title','url','version','note')]
        target=urlsplit(url)
        check(target.scheme=='https' and target.hostname and not target.username and len(url)<500 and not re.search(r'\s',url),'لینک HTTPS معتبر وارد کنید.')
        check(0<len(title)<=24 and len(version)<=15 and len(note)<=180)
        result.append(dict(os=platform,title=title,url=url,version=version,note=note))
    tmp=PUBLIC.with_suffix('.'+secrets.token_hex(8))
    tmp.write_text(json.dumps(result))
    tmp.chmod(0o644)
    tmp.replace(PUBLIC)

def user(app,aid,uid,born):
    rows=app.panel_query("""SELECT id,username,admin_id,created_at,status,edit_at,hwid_limit,expire,data_limit,used_traffic,
        (SELECT count(*) FROM user_hwids WHERE user_id=u.id) AS devices FROM users u
        WHERE id=? AND admin_id=? AND created_at=?""",[uid,aid,born])
    return rows[0] if rows else None

def log(db,u,kind,now):
    db.execute('INSERT INTO log(aid,uid,born,name,stamp,kind) VALUES(?,?,?,?,?,?)',
      (u['admin_id'],u['id'],u['created_at'],u['username'],now,kind))

def change(app,db,u,identity,hours,now,release=False):
    uid=u['id']
    if release:
        hold=db.execute('SELECT * FROM holds WHERE uid=?',(uid,)).fetchone()
        check(hold and hold['identity']==identity and hold['born']==u['created_at'] and hold['edit']==str(u['edit_at']) and u['status']=='disabled','وضعیت حساب تغییر کرده است. بررسی دستی لازم است.')
        check((not u['expire'] or u['expire']>now) and (not u['data_limit'] or u['used_traffic']<u['data_limit']),'حجم یا زمان حساب تمام شده است.')
    else:
        check(not db.execute('SELECT 1 FROM holds WHERE uid=?',(uid,)).fetchone(),'قبلاً تعلیق شده است.')
        check(u['status']=='active' and (u['hwid_limit'] or 0)>0 and u['devices']>=u['hwid_limit'],'ظرفیت تکمیل نیست یا حساب فعال نیست.')
    status='active' if release else 'disabled'
    app.pay._panel_request('PUT',f'/api/user/by-id/{uid}',{'status':status})
    after=user(app,u['admin_id'],uid,u['created_at'])
    check(after and after['status']==status,'تغییر وضعیت تأیید نشد.')
    if release:db.execute('DELETE FROM holds WHERE uid=?',(uid,))
    else:db.execute('REPLACE INTO holds VALUES(?,?,?,?,?,?)',(uid,u['admin_id'],u['created_at'],str(after['edit_at']),now+hours*3600,identity))
    log(db,u,'رفع تعلیق' if release else 'تعلیق',now)

def handle(app,sess,x):
    owner=sess['role']=='op'
    aid=0 if owner else int(sess['admin_id'])
    admins=identities(app)
    identity='owner' if owner else admins[aid][0]
    now=int(time.time())
    action=x.get('action')
    if action=="token":
        check(owner,"فقط مالک مجاز است.")
        name=rotate(x.get("token",""))
        with database() as conn:
            put(conn,"bot",name)
        action=None
    with database() as db:
        link=''
        if action:
            db.execute('BEGIN IMMEDIATE')
            if action=='pair':
                name=get(db,'bot')
                check(name,'ربات اعلان هنوز متصل نیست.')
                key=secrets.token_urlsafe(24)
                db.execute('REPLACE INTO pairing VALUES(?,?,?,?)',(key,aid,identity,now+300))
                link=f'https://t.me/{name}?start={key}'
            elif action=='unlink':
                for table in ('bindings','pairing','queue'):
                    db.execute('DELETE FROM '+table+' WHERE aid=?',(aid,))
            else:
                check(owner,'فقط مالک مجاز است.')
                if action=="test":
                    dst=db.execute("SELECT chat FROM bindings WHERE aid=0 AND identity='owner' AND chat>0").fetchone()
                    check(dst,"ابتدا حساب مالک را به ربات متصل کنید.")
                    check(now-get(db,"last_test",0)>=60,"یک دقیقه تا تست بعدی صبر کنید.")
                    db.execute("INSERT INTO queue(aid,chat,body) VALUES(0,?,?)",
                               (dst[0],"🟢 پیام آزمایشی شاهراه\nاتصال حساب مالک برقرار است."))
                    put(db,"last_test",now)
                elif action=="topics":
                    items=x.get("topics")
                    check(isinstance(items,list) and all(t in TOPICS for t in items))
                    put(db,"owner_topics",items)
                elif action=='policy':
                    n,g,h=(int(x[k]) for k in ('limit','gap','hours'))
                    check(2<=n<=20 and 5<=g<=1440 and 1<=h<=720)
                    scope=[admins[int(i)][0] for i in x['scope'] if int(i)>1]
                    check(scope or not x['enabled'],'حداقل یک مدیر انتخاب کنید.')
                    put(db,'policy',dict(enabled=x['enabled'] is True,scope=scope,limit=n,gap=g,hours=h,since=now))
                elif action=='catalog':save_links(x['rows'])
                elif action in ('hold','release','ignore'):
                    r=db.execute('SELECT * FROM log WHERE id=?',(int(x['id']),)).fetchone()
                    check(r and r['aid'] in admins)
                    if action!='release':
                        check(r['kind']=='رد دستگاه اضافه' and r['stamp']>now-86400)
                        check(not db.execute('SELECT 1 FROM log WHERE uid=? AND born=? AND id>?',(r['uid'],r['born'],r['id'])).fetchone(),'اعلان تغییر کرده است. صفحه را تازه کنید.')
                    u=user(app,r['aid'],r['uid'],r['born'])
                    check(u,'حساب تغییر کرده است.')
                    if action=='ignore':log(db,u,'نادیده گرفته شد',now)
                    else:change(app,db,u,admins[r['aid']][0],get(db,'policy',DEFAULT)['hours'],now,action=='release')
                else:raise ValueError()
            db.commit()
        bound=db.execute('SELECT 1 FROM bindings WHERE aid=? AND identity=?',(aid,identity)).fetchone()
        out=dict(owner=owner,linked=bool(bound),link=link,bot=get(db,'bot',''))
        if owner:
            out.update(topics=TOPICS,selected=get(db,'owner_topics',list(TOPICS)))
            policy=get(db,'policy',DEFAULT)
            out.update(policy=policy,admins=[[i,n,k in policy['scope']] for i,(k,n) in admins.items() if i>1],catalog=catalog())
            out['events']=[dict(r) for r in db.execute('SELECT * FROM log ORDER BY id DESC LIMIT 100')]
            out['holds']=[dict(r) for r in db.execute("""SELECT l.id,l.name,l.aid,h.until_ts FROM holds h JOIN log l
            ON l.id=(SELECT max(id) FROM log WHERE uid=h.uid AND born=h.born AND kind='تعلیق')""")]
        return out
