"""Private settlement adapter. One sequential worker per store."""
import json, os, re, secrets, socket, sqlite3, sys, time
from pathlib import Path
from contextlib import closing

sys.path.insert(0,'/usr/local/lib/settle-web')
import app, customers
from app import pay

class Denied(Exception): pass
def check(ok, msg='درخواست نامعتبر یا منقضی است.'):
    if not ok: raise Denied(msg)

def init(config, path):
    global A, ADMIN, config_dir, db
    config_dir=Path(config)
    A=int(config_dir.name.split('seller')[-1])
    ADMIN=int((config_dir/'manager').read_text())
    check(A>0 and ADMIN>0)
    app._cfg=app.load_cfg()
    db=sqlite3.connect(path,isolation_level=None)
    db.row_factory=sqlite3.Row
    db.executescript("""
      CREATE TABLE IF NOT EXISTS telegram_names(chat INTEGER PRIMARY KEY, username TEXT, seen INTEGER);
      CREATE TABLE IF NOT EXISTS removals(ref TEXT PRIMARY KEY, identity TEXT, chat INTEGER,
        device TEXT, manager INTEGER, expires INTEGER, UNIQUE(identity,device));
      CREATE TABLE IF NOT EXISTS links(identity TEXT PRIMARY KEY,chat INTEGER);
      CREATE TABLE IF NOT EXISTS claims(ref TEXT PRIMARY KEY,identity TEXT,chat INTEGER,until_ts REAL);
      CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY AUTOINCREMENT, chat INTEGER,
        name TEXT,identity TEXT,plan TEXT,rate INTEGER,ts REAL,state TEXT,request TEXT UNIQUE,
        proof TEXT UNIQUE, mobile TEXT, version TEXT);
      CREATE TABLE IF NOT EXISTS wallet(ref TEXT PRIMARY KEY,chat INTEGER,amount INTEGER,ts REAL);
      CREATE TABLE IF NOT EXISTS stars(charge TEXT PRIMARY KEY,oid INTEGER UNIQUE,amount INTEGER);
    """)
    columns={row[1] for row in db.execute('pragma table_info(claims)')}
    if 'decision' not in columns:
        db.execute("ALTER TABLE claims ADD COLUMN decision TEXT DEFAULT 'pending'")
    if 'handle' not in columns:
        db.execute("ALTER TABLE claims ADD COLUMN handle TEXT")
    db.execute("CREATE INDEX IF NOT EXISTS claims_active ON claims(identity,chat) WHERE decision='pending'")
    if 'method' not in [r[1] for r in db.execute('pragma table_info(orders)')]:
        db.execute("alter table orders add column method text default 'card'")

def balance(chat):
    return db.execute('select coalesce(sum(amount),0) from wallet where chat=?',(chat,)).fetchone()[0]

def capacity(uid,n):
    count=app.panel_query('select count(*) as n from user_hwids where user_id=?',[uid])[0]['n']
    check(count<=n,f'این بسته برای {n} دستگاه است. اکنون {count} دستگاه ثبت شده. در «سرویس‌های من» درخواست حذف دستگاه بدهید و منتظر تأیید فروشنده بمانید.')

def save_panel(app,profile,user,action,fields):
    if action=='renew':
        capacity(user['id'],fields['hwid_limit'])
    return customers.write_panel(app,profile,user,action,fields)

def identity(u):return json.dumps([A,u['id'],u['username'],u['created_at']])
def connected(chat):
    keys={r[0] for r in db.execute('select identity from links where chat=?',(chat,))}
    return [u for u in customers.users(app,A) if identity(u) in keys]

def link(chat,u):
    db.execute('insert or ignore into links values(?,?)',(identity(u),chat))
    check(db.execute('select chat from links where identity=?',(identity(u),)).fetchone()[0]==chat)

def verify_store():
    check(app.resolve_shop((config_dir/'shop').read_text().strip())==A)
    rows=app.panel_query('SELECT status FROM admins WHERE id=?',[A])
    check(rows and rows[0]['status']=='active')

def setup_plan(pid,chat,name,mobile,uid):
    verify_store()
    with closing(app.db()) as con:
        card=pay.get_seller_card(con,A)
        digits=re.sub(r'[- ]','',card['card_number'])
        check(re.fullmatch('[0-9]{16}',digits) and card['card_name'].strip(),
              'کارت فروشنده هنوز کامل ثبت نشده است. پرداخت بسته است.')
        check(pay.seller_pay_mode(con,A)=='manual','تأیید دستی فروشگاه فعال نیست.')
        p=next((x for x in pay.list_plans(con,A,active_only=True) if x['id']==pid),None)
        check(p and p['price_toman']>0 and p['gib']>0 and float(p['gib']).is_integer(),
              'این بسته در فروش آزمایشی قابل ارائه نیست.')
        app.controls.guard(con,A,p,app.DEFAULT_PRICE,app.PG_PATH)
        check(not pay.pending_for_username(con,name),'سفارش باز دارید. ابتدا همان سفارش را پیگیری کنید.')
    ttl=pay.duration_seconds(p['days'],p['hours'])
    data={'volume':int(p['gib']),'expire':int(time.time())+ttl,'rate':app.price_for(A)}
    limits=customers.policy(app,A)['limits']
    check(ttl<=(limits.get('expire_max') or 315360000),'مدت بسته از سقف مجاز فروشگاه بیشتر است. بسته دیگری انتخاب کنید.')
    check((limits.get('min_hwid_per_user') or 1)<=p['user_count']<=(limits.get('max_hwid_per_user') or 100),'تعداد دستگاه بسته خارج از محدوده مجاز است.')
    if uid:
        capacity(uid,p['user_count'])
        u=next((x for x in connected(chat) if x['id']==uid and x['username']==name),None)
        check(u,'مالکیت حساب تأیید نشد.')
        data.update(action='renew',id=uid,version=u['version'])
    else:
        check(not mobile or pay.normalize_mobile(mobile)==mobile)
        _,gid,devices=app.signup_target(A,p)
        data.update(action='create',username=name,status='active',groups=[gid],devices=devices)
    customers.validate(app,A,data,customers.policy(app,A))
    return p,data,digits,card['card_name']

def available(name):
    check(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{2,31}',name))
    if app.panel_query('SELECT 1 FROM users WHERE username=? COLLATE NOCASE LIMIT 1',[name]):return False
    with closing(app.db()) as con:
        if pay.pending_for_username(con,name):return False
    for path in Path(app._cfg['DB_PATH']).parent.glob('seller[0-9]*.db'):
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=2)) as con:
            if con.execute('''SELECT 1 FROM orders WHERE name=? COLLATE NOCASE AND
                (state IN ('receipt','review') OR (state IN ('waiting','checkout') AND ts>?)) LIMIT 1''',(name,time.time()-1800)).fetchone():return False
    return True

def order(chat,x):
    if x.get('uid'):return make_order(chat,x)
    import fcntl
    with Path(app._cfg['DB_PATH']).with_name('bot-signup.lock').open('a') as guard:
        fcntl.flock(guard,fcntl.LOCK_EX)
        if not available(x['name']):return dict(taken=True)
        return make_order(chat,x)

def make_order(chat,x):
    uid=x.get('uid',0)
    name=x['name']
    mobile=x.get('mobile','')
    now=time.time()
    db.execute("update orders set state='expired',mobile='' where ts<? and state in ('waiting','checkout')",(now-1800,))
    check(not db.execute("select 1 from orders where (chat=? or lower(name)=lower(?)) and state in ('waiting','receipt','review','checkout')",(chat,name)).fetchone(),
          'برای این نام کاربری سفارش باز وجود دارد. از خانه سفارش خود را بررسی کنید یا به پشتیبانی پیام دهید.')
    p,d,card,owner=setup_plan(x['pid'],chat,name,mobile,uid)
    check(int(x['amount'])==p['price_toman'],'قیمت تغییر کرده است. دوباره بسته را انتخاب کنید.')
    method=x.get('method','card')
    check(method in ('stars','wallet','card'))
    if config_dir.parent.name=='shahrah-stores':check(method in json.loads((config_dir/'store.json').read_text()).get('methods',['card','stars','wallet']),'روش پرداخت غیرفعال است.')
    if method=='wallet':check(balance(chat)>=p['price_toman'],'موجودی کیف پول کافی نیست.')
    if method=='stars':check(p.get('stars') and x.get('stars')==p['stars'],'قیمت استار را دوباره بررسی کنید.')
    oid=db.execute("""insert into orders(chat,name,identity,plan,rate,ts,state,request,mobile,version,method)
        values(?,?,?,?,?,?,'waiting',?,?,?,?)""",(chat,name,str(uid),json.dumps(p),d['rate'],now,secrets.token_hex(16),mobile,d.get('version',''),method)).lastrowid
    if method=='wallet':return command(dict(chat=chat,op='spend',oid=oid))
    return dict(payload=db.execute('select request from orders where id=?',(oid,)).fetchone()[0],id=oid,card=card,owner=owner,rial=p['price_toman']*10)

def removal(chat,op,x,now):
    verify_store()
    if op=='request_removal':
        uid=x['uid']
        user=next((u for u in connected(chat) if u['id']==uid),None)
        check(user)
        devices=app.device_access.manage(app,A,dict(id=uid,action='devices'))['devices']
        device=next((d for d in devices if d['handle']==x['handle']),None)
        check(device,'دستگاه پیدا نشد. فهرست را دوباره باز کنید.')
        key=identity(user)
        db.execute('DELETE FROM removals WHERE expires<=? OR manager!=?',(now,ADMIN))
        ref=secrets.token_hex(16)
        created=db.execute('INSERT OR IGNORE INTO removals VALUES(?,?,?,?,?,?)',
            (ref,key,chat,x['handle'],ADMIN,int(now)+86400))
        check(created.rowcount==1,'درخواست حذف این دستگاه در انتظار بررسی فروشنده است.')
        return dict(ref=ref,name=user['username'],model=device['model'] or device['os'] or 'نامشخص',last=str(device['last'])[:16])
    if op=='withdraw_removal':
        db.execute('DELETE FROM removals WHERE ref=? AND chat=?',(x['ref'],chat))
        return {}
    check(chat==ADMIN)
    row=db.execute('SELECT * FROM removals WHERE ref=? AND manager=? AND expires>?',(x['ref'],chat,now)).fetchone()
    check(row,'این درخواست قبلاً بررسی شده یا مهلت آن به پایان رسیده است.')
    user=next((u for u in connected(row['chat']) if identity(u)==row['identity']),None)
    check(user,'مالک اشتراک تغییر کرده یا اشتراک حذف شده است.')
    # The bridge serializes commands. Consume before the external call to prevent replay.
    check(db.execute('DELETE FROM removals WHERE ref=?',(x['ref'],)).rowcount==1)
    if op=='approve_removal':
        app.device_access.manage(app,A,dict(id=user['id'],action='forget',handle=row['device']))
    return dict(chat=row['chat'],name=user['username'],uid=user['id'])

def command(x):
    chat=x['chat']
    check(type(chat)==int and chat>0)
    op=x['op']
    now=time.time()
    if 'telegram_name' in x and op in ('mine','devices','url','request_link','create','open','receipt','spend'):
        name=x['telegram_name'] or ''
        if re.fullmatch('[a-zA-Z0-9_]{0,32}',name) and (op in ('create','request_link') or
                db.execute('SELECT 1 FROM links WHERE chat=?',(chat,)).fetchone()):
            db.execute('''INSERT INTO telegram_names VALUES(?,?,?) ON CONFLICT(chat)
                DO UPDATE SET username=excluded.username,seen=excluded.seen
                WHERE username!=excluded.username OR seen<?''',(chat,name,int(now),int(now)-86400))
    if op=='available':
        verify_store()
        return dict(ok=available(x['name']))
    if op=='balance':return dict(amount=balance(chat))
    if op=='credit':
        check(chat==ADMIN)
        verify_store()
        dest=x['dest']
        check(type(dest)==int and dest>0 and type(x['amount'])==int and 0<x['amount']<=500000000)
        check(db.execute('insert or ignore into wallet values(?,?,?,?)',('credit:'+x['nonce'],dest,x['amount'],now)).rowcount==1)
        return dict(amount=balance(dest))
    if op=='forget':raise Denied('برای حذف دستگاه، درخواست را برای فروشنده بفرستید.')
    if op in ('request_removal','withdraw_removal','approve_removal','reject_removal'):
        return removal(chat,op,x,now)
    if op=='devices':
        verify_store()
        uid=x['uid']
        check(any(u['id']==uid for u in connected(chat)))
        return app.device_access.manage(app,A,dict(id=uid,action=op,handle=x.get('handle')))
    if op=='customer':
        return dict(known=bool(db.execute("select 1 from orders where chat=? and state in ('paid','receipt','review') limit 1",(chat,)).fetchone() or connected(chat)))
    if op=='lookup':
        verify_store()
        rows=app.panel_query('select id,username,created_at from users where admin_id=? and username=? collate nocase',[A,x['name']])
        if len(rows)!=1:return dict(found=False)
        row=rows[0]
        linked=db.execute('select 1 from links where chat=? and identity=?',(chat,identity(row))).fetchone()
        return dict(found=True,name=row['username'],uid=row['id'] if linked else 0,target=row['id'])
    if op=='request_link':
        verify_store()
        u=next((u for u in customers.users(app,A) if u['id']==x['uid'] and u['username']==x['name']),None)
        check(u)
        key=identity(u)
        check(not db.execute('select 1 from links where identity=?',(key,)).fetchone(),'این سرویس قبلاً به حساب دیگری متصل شده است. با پشتیبانی تماس بگیرید.')
        ref=secrets.token_hex(12)
        db.execute('BEGIN IMMEDIATE')
        try:
            db.execute("""UPDATE claims SET decision='replaced'
                WHERE identity=? AND chat=? AND decision='pending' AND until_ts>?""",(key,chat,now))
            db.execute("""INSERT INTO claims(ref,identity,chat,until_ts,handle)
                VALUES(?,?,?,?,(SELECT username FROM telegram_names WHERE chat=?))""",
                (ref,key,chat,now+1800,chat))
            db.commit()
        except Exception:
            db.rollback()
            raise
        return dict(ref=ref)
    if op in ('allow_link','deny_link'):
        check(chat==ADMIN)
        verify_store()
        r=db.execute("select * from claims where ref=? and decision='pending' and until_ts>?",(x['ref'],now)).fetchone()
        check(r,'درخواست منقضی یا بررسی شده است.')
        u=next((u for u in customers.users(app,A) if identity(u)==r['identity']),None)
        check(u)
        db.execute('BEGIN IMMEDIATE')
        try:
            decision='approved' if op=='allow_link' else 'rejected'
            check(db.execute("""UPDATE claims SET decision=? WHERE ref=? AND decision='pending'
                AND until_ts>?""",(decision,x['ref'],time.time())).rowcount==1)
            if op=='allow_link':
                link(r['chat'],u)
                db.execute("""UPDATE claims SET decision='closed' WHERE identity=?
                    AND decision='pending' AND until_ts>?""",(r['identity'],now))
            db.commit()
        except Exception:
            db.rollback()
            raise
        return dict(chat=r['chat'],uid=u['id'])
    if op in ('mine','url'):
        verify_store()
        users=connected(chat)
        if op=='mine':return dict(users=[[u['id'],u['username']] for u in users])
        u=next((u for u in users if u['id']==x['uid']),None)
        check(u)
        return dict(url=customers.subscription(app,A,u)['url'],name=u['username'])
    if op=='open':
        row=db.execute("select * from orders where chat=? and state in ('waiting','receipt','checkout','review') order by id desc limit 1",(chat,)).fetchone()
        if not row:return {}
        left=int(row['ts']+1800-now)
        if row['state'] in ('waiting','checkout') and left<=0:return {}
        plan=json.loads(row['plan'])
        info=dict(id=row['id'],state=row['state'],method=row['method'],title=plan['title'],name=row['name'],left=left,rial=plan['price_toman']*10)
        if x.get('resume') and row['state']=='waiting' and row['method']=='card':
            try:
                current,d,card,owner=setup_plan(plan['id'],chat,row['name'],row['mobile'],int(row['identity']))
                if current==plan and row['version']==d.get('version','') and row['rate']==d['rate']:
                    info.update(card=card,owner=owner)
            except (Denied,ValueError):pass
        return info
    if op=='create':return order(chat,x)
    if op in ('pre','paid'):
        r=db.execute('select * from orders where request=? and chat=?',(x['payload'],chat)).fetchone()
    elif op=='status':
        r=db.execute('select * from orders where chat=? order by id desc limit 1',(chat,)).fetchone()
    else:r=db.execute('select * from orders where id=?',(x['oid'],)).fetchone()
    check(r,'سفارشی یافت نشد.')
    oid=r['id']
    p=json.loads(r['plan'])
    p.setdefault('stars',0)
    info=dict(oid=oid,name=r['name'],rial=p['price_toman']*10,title=p['title'],state=r['state'])
    if op=='receipt_info':
        check(chat==ADMIN and r['method']=='card')
        return info
    if op=='status':
        if r['state']=='waiting' and now>r['ts']+1800:info['state']='expired'
        return info
    if op=='retry':
        check(chat==r['chat'] and r['state']=='receipt' and r['proof']==x['proof'])
        db.execute("update orders set state='waiting',proof=NULL where id=?",(oid,))
        return {}
    if op=='receipt':check(r['method']=='card')
    if op in ('receipt','cancel'):
        check(chat==r['chat'] and r['state']=='waiting')
        if op=='cancel':
            db.execute("update orders set state='cancelled',mobile='' where id=?",(oid,))
            return {}
        check(now<=r['ts']+1800,'مهلت گذشته است. اگر واریز کرده‌اید با پشتیبانی تماس بگیرید.')
        try:db.execute("update orders set state='receipt',proof=? where id=?",(x['proof'],oid))
        except sqlite3.IntegrityError:raise Denied('این تصویر قبلاً ثبت شده است.')
        return info
    if op in ('pre','paid','spend'):
        check(chat==r['chat'] and r['state']==('checkout' if op=='paid' else 'waiting'))
        check(r['method']==('wallet' if op=='spend' else 'stars'))
        if op!='spend':check(x['currency']=='XTR' and x['amount']==p['stars']>0)
        if op!='paid':check(now<=r['ts']+1800)
    else:check(chat==ADMIN and r['state']=='receipt','سفارش قبلاً بررسی شده یا مجاز نیست.')
    if op=='reject':
        db.execute("update orders set state='rejected',mobile='' where id=?",(oid,))
        return dict(chat=r['chat'])
    check(op in ('approve','pre','paid','spend'))
    uid=int(r['identity'])
    current,d,_,_=setup_plan(p['id'],r['chat'],r['name'],r['mobile'],uid)
    check(current==p and r['version']==d.get('version','') and r['rate']==d['rate'],
          'اطلاعات سفارش تغییر کرده است. برای بررسی با مالک تماس بگیرید.')
    d['request']=r['request']
    if op=='pre':
        check(db.execute("update orders set state='checkout',ts=? where id=? and state='waiting'",(now,oid)).rowcount==1)
        return {}
    db.execute('BEGIN IMMEDIATE')
    try:
        if op=='paid':db.execute('insert into stars values(?,?,?)',(x['charge'],oid,p['stars']))
        if op=='spend':
            check(balance(chat)>=p['price_toman'])
            db.execute('insert into wallet values(?,?,?,?)',('sale:'+str(oid),chat,-p['price_toman'],now))
        check(db.execute("update orders set state='review' where id=? and state=?",(oid,r['state'])).rowcount==1)
        db.commit()
    except Exception:
        db.rollback()
        raise
    def writer(a,profile,user,action,fields):
        if action=='renew':fields['hwid_limit']=p['user_count']
        return save_panel(a,profile,user,action,fields)
    customers.change(app,A,d,writer=writer)
    u=next(u for u in customers.users(app,A) if u['username']==r['name'] and (not uid or uid==u['id']))
    link(r['chat'],u)
    with closing(app.db()) as con:
        con.execute("""INSERT INTO pay_order(admin_id,user_id,username,plan_id,gib,days,hours,
            price_toman,pay_amount,status,ts,expires_ts,paid_ts,detail,mobile,is_signup)
            VALUES(?,?,?,?,?,?,?,?,?,'paid',?,?,?,?,?,?)""",
            (A,u['id'],r['name'],p['id'],p['gib'],p['days'],p['hours'],p['price_toman'],p['price_toman'],
             r['ts'],r['ts']+1800,now,'Telegram '+r['method']+' #'+str(oid),r['mobile'],int(not uid)))
        con.commit()
    db.execute("update orders set state='paid',mobile='' where id=?",(oid,))
    return dict(chat=r['chat'],uid=u['id'])

if __name__=='__main__':
    os.umask(0o077)
    init(sys.argv[1],sys.argv[2])
    sock=socket.socket(fileno=3)
    managed=config_dir.parent.name=='shahrah-stores'
    if managed:sock.settimeout(45)
    while True:
        try:client,_=sock.accept()
        except socket.timeout:break
        with client as c:
            c.settimeout(8)
            try:
                packet=json.loads(c.makefile('rb').readline(4096))
                if managed:
                    cfg=json.loads((config_dir/'store.json').read_text())
                    check(cfg['allowed'] and cfg['manager']==ADMIN and app.resolve_shop(cfg['shop'])==A)
                reply=command(packet)
            except ValueError as exc:
                print('validation',type(exc).__name__,flush=True)
                reply={'error':str(exc) if re.fullmatch(r'[آ-ی۰-۹0-9 .،؛‌]+',str(exc)) else 'اطلاعات بسته یا نام کاربری معتبر نیست.'}
            except Denied as exc:reply={'error':str(exc)}
            except Exception as exc:
                print(type(exc).__name__,flush=True)
                reply={'error':'عملیات کامل نشد. قبل از پرداخت یا تلاش دوباره، وضعیت سفارش را بررسی کنید.'}
            try:c.sendall(json.dumps(reply).encode())
            except OSError:pass
