import socket,json,os,re,secrets,sqlite3,subprocess,threading,time
from pathlib import Path
from contextlib import closing
from urllib.error import HTTPError
from urllib.request import Request,urlopen
from cryptography.fernet import Fernet

base=Path('/etc/shahrah-stores')
data=Path('/var/lib/settle-web')
health=Path('/var/lib/shahrah-fleet')
lock=threading.Lock()
class Invalid(ValueError):pass

def require(test,msg='دسترسی ندارید.'):
    if not test:raise Invalid(msg)

def write(p,obj):
    tmp=p.with_suffix('.tmp')
    with os.fdopen(os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o640),'w') as f:
        os.fchmod(f.fileno(),0o640)
        f.write(obj)
    tmp.replace(p)

def tg(token,method,**kw):
    try:
        req=Request('https://api.telegram.org/bot'+token+'/'+method,json.dumps(kw).encode(),{'Content-Type':'application/json'})
        with urlopen(req,timeout=6) as r:return json.load(r)['result']
    except HTTPError as exc:
        if exc.code in (401,404):raise Invalid('توکن نامعتبر یا لغو شده است. توکن جدید را از BotFather بگیرید.') from None
        if exc.code==429:raise Invalid('درخواست بیش از حد. چند دقیقه بعد دوباره تلاش کنید.') from None
        if method=='sendMessage':
            if exc.code==403:raise Invalid('ربات را در تلگرام از مسدودی خارج کنید و Start بزنید.') from None
            if exc.code==400:raise Invalid('گفت‌وگو پیدا نشد. با حساب مدیر وارد ربات جدید شوید و /start بفرستید. سپس دوباره کد بگیرید.') from None
        raise Invalid('تلگرام درخواست را نپذیرفت.') from None
    except Exception:raise Invalid('ارتباط با تلگرام برقرار نشد. کمی بعد دوباره تلاش کنید.') from None


def read(p):
    return json.loads(p.read_text()) if p.is_file() else {}

def stats(a,detail=False):
    p=data/f'seller{a}.db'
    if not p.is_file():return {}
    with closing(sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=2)) as c:
        n,amount=c.execute("select count(*),coalesce(sum(json_extract(plan,'$.price_toman')),0) from orders where state='paid'").fetchone()
        pending=c.execute("select count(*) from orders where state in ('review','receipt') or (state in ('waiting','checkout') and ts>?)",(time.time()-1800,)).fetchone()[0]
        result=dict(sales=n,total=amount,pending=pending)
        if detail:
            result['orders']=c.execute("select id,name,method,case when state in ('waiting','checkout') and ts<? then 'expired' else state end,json_extract(plan,'$.price_toman') from orders order by id desc limit 30",(time.time()-1800,)).fetchall()
            result['wallets']=c.execute("select chat,sum(amount) from wallet group by chat order by max(ts) desc limit 50").fetchall()
        return result

def unit(*args):
    return subprocess.run(['systemctl',*args],capture_output=True,timeout=15).returncode==0

def update(app,owner,a,x):
    key=app.seller_key(a)
    folder=base/f'seller{a}'
    path=folder/'store.json'
    cfg=read(path)
    action=x['action']
    if action=='access':
        require(owner)
        on=x.get('on') is True
        if a==12:
            require(unit('enable' if on else 'disable','--now','seller12.service'),'خطای سرویس')
            return
        if on:
            require(app.admin_active(a))
            if cfg:require(cfg['shop']==key)
            else:require(not (data/f'seller{a}.db').exists(),'داده قدیمی باید بررسی شود.')
        folder.mkdir(exist_ok=True)
        folder.chmod(0o2750)
        cfg.update(allowed=on,shop=cfg.get('shop',key))
        write(path,json.dumps(cfg))
        (folder/'pending').unlink(missing_ok=True)
        return
    if action=='credit':
        require(not owner)
        if a==12:
            require(unit('is-active','seller12.service'))
            home=Path('/etc/shahrah-seller12')
        else:
            require(cfg.get('allowed') and cfg.get('bot'))
            home=folder
        require((home/'shop').read_text().strip()==key)
        require(re.fullmatch('[a-f0-9-]{36}',x['nonce']))
        payload=dict(op='credit',chat=int((home/'manager').read_text()),dest=int(x['dest']),amount=int(x['amount']),nonce=x['nonce'])
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(8)
            sock.connect(f'/run/seller{a}.sock')
            sock.sendall(json.dumps(payload).encode()+bytes([10]))
            reply=json.load(sock.makefile('rb'))
            require('amount' in reply,'شارژ نشد. موجودی را بررسی کنید.')
        return
    require(not owner and a!=12 and cfg.get('allowed') and cfg['shop']==key)
    cipher=Fernet((base/'key').read_bytes())
    pending=folder/'pending'
    if action=='methods':
        require(cfg.get('bot'))
        cfg['methods']=[m for m in ['card','stars','wallet'] if m in x['methods']]
        write(path,json.dumps(cfg))
    elif action=='connect':
        require(not pending.exists() or time.time()-pending.stat().st_mtime>60,'یک دقیقه صبر کنید.')
        token=x.get('token','').strip()
        require(re.fullmatch(r'[0-9]{5,15}:[A-Za-z0-9_-]{30,80}',token),'توکن معتبر نیست.')
        require(str(x.get('manager','')).isdecimal(),'شناسه عددی حساب تلگرام را وارد کنید.')
        manager=int(x['manager'])
        require(not cfg.get('manager') or cfg['manager']==manager,'شناسه واردشده با مدیر ثبت‌شده متفاوت است. تغییر مدیر نیاز به بررسی مالک دارد.')
        require(0<manager<2**53,'شناسه معتبر نیست.')
        me=tg(token,'getMe')
        require(not tg(token,'getWebhookInfo')['url'],'وب‌هوک ربات فعال است.')
        require(manager!=me['id'],'شناسه حساب شخصی مدیر را وارد کنید.')
        code=secrets.token_hex(5)
        write(pending,cipher.encrypt(json.dumps(dict(code=code,manager=manager,token=token,bot=me['username'],ts=time.time())).encode()).decode())
        try:tg(token,'sendMessage',chat_id=manager,text=f'تأیید مدیریت فروشگاه {a} در شاهراه. فقط در پنل خود وارد کنید. اعتبار ۵ دقیقه\n{code}')
        except Invalid:
            pending.unlink(missing_ok=True)
            raise
    elif action=='verify':
        require(pending.exists(),'ابتدا کد بگیرید.')
        req=json.loads(cipher.decrypt(pending.read_bytes()))
        require(time.time()-req['ts']<300 and secrets.compare_digest(req['code'],x.get('code','').strip()),'کد معتبر نیست.')
        bot=req['bot']
        require(tg(req['token'],'getMe')['username']==bot,'مشخصات ربات تغییر کرده است.')
        require(bot.lower()!=Path('/etc/shahrah-seller12/botname').read_text().strip().lower())
        for other in base.glob('seller*/store.json'):
            require(other==path or read(other).get('bot','').lower()!=bot.lower(),'ربات قبلاً ثبت شده است.')
        require(not cfg.get('manager') or cfg['manager']==req['manager'],'تغییر مدیر نیاز به بررسی مالک دارد.')
        require(unit('enable','--now',f'storebridge@{a}.socket'),'خطای اتصال فروشگاه')
        write(folder/'manager',str(req['manager']))
        write(folder/'shop',key)
        cfg.update(bot_id=int(req['token'].split(':')[0]),manager=req['manager'],bot=bot,secret=cipher.encrypt(req['token'].encode()).decode(),revision=time.time_ns())
        write(path,json.dumps(cfg))
        pending.unlink()
    else:raise Invalid('عملیات نامعتبر')

def customer_directory(app):
    live={json.dumps([r['admin_id'],r['id'],r['username'],r['created_at']]):r
          for r in app.panel_query("""SELECT u.id,u.username,u.admin_id,u.created_at,a.username AS seller
            FROM users u JOIN admins a ON a.id=u.admin_id WHERE u.admin_id>1""")}
    result=[]
    for path in sorted(data.glob('seller[0-9]*.db')):
        if not re.fullmatch(r'seller[0-9]+',path.stem):continue
        aid=int(path.stem[6:])
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=2)) as conn:
            names=dict(conn.execute('SELECT chat,username FROM telegram_names')) if conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='telegram_names'").fetchone() else {}
            for key,chat in conn.execute('SELECT identity,chat FROM links ORDER BY identity'):
                user=live.get(key)
                if user and user['admin_id']==aid:
                    result.append(dict(user=user['username'],seller=user['seller'],aid=aid,
                                       chat=str(chat),handle=names.get(chat) or '',state='linked',stamp=0))
            cols={r[1] for r in conn.execute('pragma table_info(claims)')}
            if not cols:continue
            fields="decision,handle" if 'handle' in cols else "'pending',NULL"
            for key,chat,deadline,state,handle in conn.execute(
                    "SELECT identity,chat,until_ts,"+fields+" FROM claims"):
                if state=='approved':continue  # Display verified accounts from live links only.
                store_id,_,requested,_=json.loads(key)
                if store_id!=aid:continue
                if state=='pending':
                    if deadline<=time.time():state='expired'
                    elif key not in live:state='closed'
                result.append(dict(user=requested,seller=live[key]['seller'] if key in live else 'اشتراک قبلی',
                    aid=aid,chat=str(chat),handle=handle if handle is not None else names.get(chat,''),
                    state=state,stamp=int(deadline-1800)))
    result.sort(key=lambda r:(r['state']!='pending',-r['stamp']))
    return dict(customers=result)

def handle(app,sess,x):
    owner=sess['role']=='op'
    if x.get('action')=='directory':
        require(owner)
        return customer_directory(app)
    aid=int(x.get('id',0) if owner else sess['admin_id'])
    rows=app.panel_query('SELECT id,username,status FROM admins WHERE id>1'+('' if owner else ' AND id=?'),[] if owner else [aid])
    sellers={r['id']:r for r in rows}
    if x.get('action') and x['action']!='detail':
        require(aid in sellers)
        with lock:update(app,owner,aid,x)
    result=[]
    for a,r in sellers.items():
        cfg=read(base/f'seller{a}'/'store.json')
        if a==12:
            allowed=unit('is-enabled','seller12.service')
            beat=Path('/var/lib/seller12/telegram-ok')
            online=allowed and beat.exists() and time.time()-beat.stat().st_mtime<75 and unit('is-active','seller12.service')
            bot=Path('/etc/shahrah-seller12/botname').read_text().strip()
        else:
            allowed=cfg.get('allowed',False)
            bot=cfg.get('bot','')
            beat=read(health/f'{a}.json')
            online=allowed and beat.get('revision')==cfg.get('revision') and time.time()-beat.get('ok',0)<75
        info=stats(a,not owner or aid==a) if bot and (owner or (allowed and (a==12 or cfg['shop']==app.seller_key(a)))) else {}
        result.append(dict(id=a,name=r['username'],allowed=allowed,online=online,bot=bot,manager=cfg.get('manager') if not owner and allowed and cfg.get('shop')==app.seller_key(a) else None,methods=cfg.get("methods",["card","wallet","stars"]),**info))
    return dict(owner=owner,items=result)
