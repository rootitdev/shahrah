"""Private notifications. All billing queries are read-only."""
import os,time,threading,customers
from pathlib import Path
from datetime import datetime
from contextlib import closing
import app,manager as m,stores,settle_controls as controls,settle_ledger as ledger
from shadow_sales import source
URL='https://panel.hoshmehr.ir/settle/'
def api(method,**kw):
    if method == 'getUpdates':
        import json
        from urllib.request import Request, urlopen
        request = Request('https://api.telegram.org/bot'+token+'/getUpdates',
                          json.dumps(kw).encode(), {'Content-Type':'application/json'})
        with urlopen(request, timeout=kw['timeout']+12) as result:
            return json.load(result)['result']
    return stores.tg(token,method,**kw)

def enqueue(db,admins,aid,key,body,now,event=None):
    if not db.execute('INSERT OR IGNORE INTO seen VALUES(?,?)',(key,now)).rowcount:return
    for target in {0,aid}:
        if not target and key.split(':',1)[0] not in m.get(db,'owner_topics',m.TOPICS):
            continue
        ident='owner'  if not target else admins.get(target,('',))[0]
        r=db.execute('SELECT chat FROM bindings WHERE aid=? AND identity=?',(target,ident)).fetchone()
        if r:
            text=body if target==aid else f"مدیر {aid} · {admins.get(aid,('',''))[1]}\n"+body
            db.execute('INSERT INTO queue(aid,chat,body,event) VALUES(?,?,?,?)',(target,r[0],text,event))

def devices(db,admins,now):
    alerts=m.ROOT/'device-alerts.db'
    if not alerts.exists():return
    with closing(source(alerts)) as c:
        warnings=list(c.execute('SELECT * FROM warning WHERE stamp>?',(now-86400,)))
    for row in warnings:
        a,u,b,t=row['aid'],row['uid'],row['born'],row['stamp']
        k=f'warning:{a}:{u}:{b}:{t}'
        if a not in admins or db.execute('SELECT 1 FROM seen WHERE k=?',(k,)).fetchone():continue
        account=m.user(app,a,u,b)
        if not account:continue
        db.execute('BEGIN IMMEDIATE')
        policy=m.get(db,'policy',m.DEFAULT)
        m.log(db,account,'رد دستگاه اضافه',t)
        event=db.execute('SELECT last_insert_rowid()').fetchone()[0]
        last=db.execute("SELECT max(stamp) FROM log WHERE uid=? AND born=? AND kind!='رد دستگاه اضافه'",(u,b)).fetchone()[0] or 0
        stamps=db.execute("SELECT stamp FROM log WHERE uid=? AND born=? AND kind='رد دستگاه اضافه' AND stamp>? ORDER BY stamp",(u,b,max(last,now-86400,policy['since'])))
        count=prev=0
        for stamp, in stamps:
            if stamp-prev>=policy['gap']*60:count+=1;prev=stamp
        suspended=False
        note=f"🔴 ثبت دستگاه جدید رد شد\nنام کاربری: {account['username']}\nدستگاه‌های ثبت‌شده: {account['devices']} از {account['hwid_limit']} مجاز\nتعداد تلاش‌های ناموفق: {row['hits']}\nاین عدد تعداد دستگاه‌های متفاوت نیست."
        if policy['enabled'] and admins[a][0] in policy['scope'] and count>=policy['limit'] and prev==t and t>now-120:
            try:
                m.change(app,db,account,admins[a][0],policy['hours'],now)
                suspended=True
                note+=f"\nحساب کاربر به مدت {policy['hours']} ساعت تعلیق شد."
            except Exception:note+='\nوضعیت تعلیق نیاز به بررسی دارد.'
        enqueue(db,admins,a,k,note,now,event if account["status"]=="active" and not suspended else None)
        db.commit()
    for hold in list(db.execute('SELECT * FROM holds WHERE until_ts<=?',(now,))):
        a,u=hold['aid'],hold['uid']
        if a not in admins:continue
        db.execute('BEGIN IMMEDIATE')
        if not db.execute('SELECT 1 FROM holds WHERE uid=? AND until_ts=?',(u,hold['until_ts'])).fetchone():
            db.rollback();continue
        try:
            account=m.user(app,a,u,hold['born'])
            m.change(app,db,account,admins[a][0],0,now,True)
            body=f'🟢 حساب {account["username"]} دوباره فعال شد.'
        except Exception:body=f'⚠️ رفع تعلیق خودکار برای شناسهٔ کاربر {u} تأیید نشد. وضعیت حساب را در پنل بررسی کنید.'
        enqueue(db,admins,a,f"end:{u}:{hold['until_ts']}",body,now)
        db.commit()

def finance(db,admins,now):
    last=m.get(db,'last',now)
    dt=datetime.fromtimestamp(now,ledger.TEHRAN)
    midnight=dt.replace(hour=0,minute=0,second=0,microsecond=0)
    with closing(source(app._cfg['DB_PATH'])) as c:
        c.execute('BEGIN')
        ids=controls.owners(app.PG_PATH)
        policies=controls.evaluate(c,ids,app.DEFAULT_PRICE,now)
        for table,label in [('settlement','تسویه'),('waive_request','درخواست حذف بدون هزینه')]:
            cond=" AND kind='charge' AND coalesce(method,'')=''" if table=='settlement' else ''
            for i,a,amount in c.execute('SELECT id,admin_id,toman FROM '+table+' WHERE ts>=? AND ts<=?'+cond,(last,now)):
                if a in admins:enqueue(db,admins,a,f'{table}:{i}',f'{label} ثبت شد.\nشماره پیگیری: {i}\nمبلغ: {amount:,} تومان',now)
        for a,p in policies.items():
            if a not in admins or a==1:continue
            if p['credit'] and p['ceiling'] and p['amount']>=.9*p['ceiling']:
                enqueue(db,admins,a,f'credit:{a}:{dt.date()}',f"⚠️ دست‌کم ۹۰٪ اعتبار مصرف شده است.\nبدهی: {p['amount']:,} تومان\nسقف اعتبار: {p['ceiling']:,} تومان\nبرای ادامهٔ فروش، بدهی را زیر سقف نگه دارید.",now)
            if p['monthly'] and p['due'] and dt.hour>=9:
                enqueue(db,admins,a,f'due:{a}:{dt.date()}',f"یادآوری تسویه\nبدهی تسویه‌نشده از ماه‌های قبل: {p['due']:,} تومان",now)
        for file in stores.base.glob('seller*/store.json'):
            cfg=stores.read(file)
            if not cfg.get('allowed') or not cfg.get('bot'):continue
            a=int(file.parent.name[6:])
            if now-max(file.stat().st_mtime,stores.read(stores.health/f'{a}.json').get('ok',0))>180:
                enqueue(db,admins,a,f'bot:{a}:{now//3600}','⚠️ بیش از سه دقیقه است که وضعیت ربات فروش به‌روز نشده است. در تنظیمات فروشگاه «بررسی وضعیت» را بزنید.',now)
        if stores.unit('is-enabled','seller12.service'):
            beat=Path('/var/lib/seller12/telegram-ok')
            if not beat.exists() or now-beat.stat().st_mtime>180:
                enqueue(db,admins,12,f'bot:12:{now//3600}','⚠️ اتصال ربات فروش تأیید نشد. در تنظیمات فروشگاه «بررسی وضعیت» را بزنید.',now)
        for mode,start,label in [('day',midnight.timestamp()-86400,'دیروز'),('month',app.sales_performance.starts(midnight.timestamp()-1)[-1][0],'ماه گذشته')]:
            if dt.hour<9 or (mode=='month' and controls.clock(now)[1]!=1):continue
            key=f'{mode}:{dt.date()}'
            if m.get(db,key):continue
            totals={}
            for aid,count,amount in c.execute("""SELECT admin_id,count(*),sum(price_toman) FROM pay_order
                    WHERE status='paid' AND paid_ts>=? AND paid_ts<? GROUP BY admin_id""",(start,midnight.timestamp())):
                totals[aid]=[count,amount]
            for aid in admins:
                if aid==1:continue
                n,amount=totals.get(aid,(0,0))
                enqueue(db,admins,aid,key+str(aid),f'گزارش فروش آنلاین {label}\nتعداد سفارش‌های پرداخت‌شده: {n}\nمجموع قیمت سفارش‌ها: {amount:,} تومان',now)
            m.put(db,key,True)
    m.put(db,'last',now)
    db.execute('DELETE FROM seen WHERE stamp<?',(now-60*86400,))
    db.execute("DELETE FROM log WHERE stamp<? AND uid NOT IN (SELECT uid FROM holds)",(now-180*86400,))

def incoming(db,msg):
    chat=msg.get('chat',{})
    if chat.get('type')!='private' or chat.get('id')!=msg.get('from',{}).get('id'):return
    cid=chat['id']
    text='برای اتصال اعلان‌ها از بخش «مدیریت دستگاه و اعلان‌ها» در پنل وارد شوید.'
    cmd=msg.get('text','').split()
    if len(cmd)==2 and cmd[0]=='/start':
        db.execute('BEGIN IMMEDIATE')
        r=db.execute('SELECT * FROM pairing WHERE key=? AND expires>?',(cmd[1],time.time())).fetchone()
        if r and not db.execute('SELECT 1 FROM bindings WHERE chat=? AND aid!=?',(cid,r['aid'])).fetchone():
            db.execute('DELETE FROM pairing WHERE aid=?',(r['aid'],))
            db.execute('DELETE FROM queue WHERE aid=?',(r['aid'],))
            db.execute('REPLACE INTO bindings VALUES(?,?,?,?)',(r['aid'],r['identity'],cid,int(time.time())))
            text='🟢 اعلان‌های شاهراه برای حساب شما فعال شد.'
        else:text='اتصال انجام نشد. از پنل لینک تازه بگیرید و مطمئن شوید این تلگرام به مدیر دیگری وصل نیست.'
        db.commit()
    api('sendMessage',chat_id=cid,text=text)

def callback(db,q):
    msg=q.get('message',{})
    chat=msg.get('chat',{}).get('id')
    if not chat or chat!=q['from']['id']:return
    notice='اعلان معتبر نیست یا دسترسی ندارید.'
    try:
        op,num=q['data'].split(':')
        event=int(num)
        admins=m.identities(app)
        db.execute('BEGIN IMMEDIATE')
        binding=db.execute('SELECT * FROM bindings WHERE chat=?',(chat,)).fetchone()
        row=db.execute('SELECT * FROM log WHERE id=?',(event,)).fetchone()
        m.check(binding and row and row['kind']=='رد دستگاه اضافه' and row['stamp']>time.time()-86400)
        a=binding['aid']
        m.check(a==0 or (a==row['aid'] and binding['identity']==admins[a][0] and customers.policy(app,a)['edit']))
        m.check(not db.execute('SELECT 1 FROM log WHERE uid=? AND born=? AND id>?',(row['uid'],row['born'],event)).fetchone())
        hours=m.get(db,'policy',m.DEFAULT)['hours']
        if op=='ask':
            buttons=[[dict(text=f'تأیید تعلیق {hours} ساعته',callback_data=f'yes{hours}:{event}',style='danger'),dict(text='انصراف',callback_data=f'cancel:{event}')]]
            notice='با تأیید، دسترسی کاربر موقتاً قطع می‌شود.'
        else:
            buttons=[]
            if op=='cancel':notice='درخواست تعلیق لغو شد.'
            else:
                u=m.user(app,row['aid'],row['uid'],row['born'])
                m.check(u)
                if op=='skip':
                    m.log(db,u,'نادیده گرفته شد',int(time.time()))
                    notice='اعلان بسته شد. وضعیت حساب تغییر نکرد.'
                else:
                    m.check(op==f'yes{hours}')
                    m.change(app,db,u,admins[row['aid']][0],hours,int(time.time()))
                    notice='حساب موقتاً تعلیق شد.'
        db.commit()
        api('editMessageReplyMarkup',chat_id=chat,message_id=msg['message_id'],reply_markup={'inline_keyboard':buttons})
    except Exception:
        db.rollback()
    api('answerCallbackQuery',callback_query_id=q['id'],text=notice)

def telegram():
    with m.database() as db:
        while True:
            try:
                updates=api('getUpdates',offset=m.get(db,'offset',0),timeout=3,allowed_updates=['message','callback_query'])
                for update in updates:
                    try:
                        if 'callback_query' in update:callback(db,update['callback_query'])
                        else:incoming(db,update.get('message',{}))
                    finally:m.put(db,'offset',update['update_id']+1)
                admins=m.identities(app)
                for r in list(db.execute('SELECT * FROM queue ORDER BY id LIMIT 8')):
                    aid=r['aid']
                    ident=admins.get(aid,('',))[0] if aid else 'owner'
                    if db.execute('SELECT 1 FROM bindings WHERE aid=? AND identity=? AND chat=?',(aid,ident,r['chat'])).fetchone():
                        try:
                            buttons=[[dict(text='مدیریت دستگاه‌ها' if r['event'] else 'مشاهده پنل',url=URL+(('customers' if aid else 'manager') if r['event'] else ''))]]
                            if r['event']:
                                buttons.append([dict(text='تعلیق موقت',callback_data='ask:'+str(r['event']),style='danger'),dict(text='نادیده گرفتن',callback_data='skip:'+str(r['event']))])
                            api('sendMessage',chat_id=r['chat'],text=r['body'],protect_content=False,reply_markup={'inline_keyboard':buttons})
                        except Exception:
                            if r['tries']<3:
                                db.execute('UPDATE queue SET tries=tries+1 WHERE id=?',(r['id'],));continue
                    db.execute('DELETE FROM queue WHERE id=?',(r['id'],))
            except Exception as e:
                db.rollback()
                print('telegram',type(e).__name__,flush=True)
                time.sleep(8)

if __name__=='__main__':
    app._cfg=app.load_cfg()
    token=(Path(os.environ['CREDENTIALS_DIRECTORY'])/'token').read_text().strip()
    with m.database() as db:
        if not m.get(db,'bot'):m.put(db,'bot',api('getMe')['username'])
        threading.Thread(target=telegram,daemon=True).start()
        next_report=0
        while True:
            try:
                now=int(time.time())
                admins=m.identities(app)
                devices(db,admins,now)
                if now>=next_report:
                    finance(db,admins,now)
                    next_report=now+120
            except Exception as e:
                db.rollback()
                print('monitor',type(e).__name__,flush=True)
            time.sleep(15)
