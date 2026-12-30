"""Private storefront, no panel credentials."""
import sys
if __name__=="__main__":sys.path.insert(0,str(__import__('pathlib').Path(__file__).parent))
import checkout
import os, time, socket, re, json, html
from pathlib import Path
from urllib.request import Request, urlopen
from functools import lru_cache

OWNER = 12
BOT = 'testbotshahrahadmin12bot'
CATALOG = 'https://panel.hoshmehr.ir/pay/api/catalog?shop='
escape = html.escape

def fa(value):
    return str(value).translate(str.maketrans('0123456789', '۰۱۲۳۴۵۶۷۸۹'))

def button(label, action, style=None):
    label=label.replace('👛 ','').replace('💳 ','').replace('⭐ ویژه','ویژه').replace('⭐','استار')
    item = {'text': label, 'callback_data': action}
    if style:
        item['style'] = style
    return item

def apps():
    file=Path('/var/lib/shahrah-downloads/catalog.json')
    return json.loads(file.read_text()) if file.exists() else []

def channel(link):
    return re.fullmatch(r'https://t[.]me/c/([0-9]{5,15})/([0-9]{1,10})',link)

def screen(catalog, action, support):
    if catalog['admin_id'] != OWNER:
        raise ValueError('seller mismatch')
    brand = escape((catalog['business_name'] or 'رادین')[:48])
    plans = sorted(catalog['plans'], key=lambda p:p['price_toman'])
    home = button('خانه', 'home')
    back = button('همه بسته‌ها', 'list:0')
    help_btn = button('پشتیبانی', 'help')
    rows = []
    title = '✦  <b>'+brand+'</b>\n\n'
    def price(p):
        return fa(format(p['price_toman'], ','))+' تومان'+(f" · {p['stars']} ⭐" if p.get('stars') else '')
    def summary(p):
        return fa(p['volume_h'])+'  ·  '+fa(p['user_count'])+' دستگاه'
    def plan_btn(p):
        return button(('⭐ ویژه · ' if p.get('promo') else '')+summary(p)+'  │  '+price(p), 'p:'+str(p['id']))
    if action=='home':
        body = escape(ui.state('intro') or 'خوش آمدی! چطور می‌تونم کمکت کنم؟')
        rows = [[button('خرید اشتراک','new','success'),button('تمدید اشتراک','extend','primary')],
                [button('سرویس‌های من','mine'),button('👛 کیف پول','wallet','success')],
                [back],[button('دانلود نرم‌افزارها','downloads','primary')],[button('درخواست نمایندگی','agency','primary'),help_btn]]
    elif action=='downloads':
        body=('<b>دانلود نرم‌افزارها</b>\n\nسیستم‌عامل خود را انتخاب کنید.\n'
              'در گیت‌هاب از قسمت Assets فایل مناسب دستگاهتان را بگیرید. برای آیفون، اپ استور باز می‌شود.')
        desktop='https://github.com/2dust/v2rayN/releases/latest'
        rows=[[dict(text='اندروید · v2rayNG',url='https://github.com/2dust/v2rayNG/releases/latest')],
              [dict(text='ویندوز · v2rayN',url=desktop)],
              [dict(text='آیفون · V2Box',url='https://apps.apple.com/us/app/v2box-v2ray-client/id6446814690')],
              [dict(text='لینوکس · v2rayN',url=desktop)],
              [button('بازگشت به منوی اصلی','home','primary')]]
        catalog_apps=apps()
        if catalog_apps:
            body='<b>دانلود نرم‌افزارها</b>\nسیستم‌عامل خود را انتخاب کنید.'
            rows=[]
            for idx,item in enumerate(catalog_apps):
                label=f"{item['os']} · {item['title']} {item['version']}".strip()
                if item['note']:body+='\n\n<b>'+escape(item['os'])+'</b> · '+escape(item['note'])
                rows.append([button(label,'file:'+str(idx)) if channel(item['url']) else dict(text=label,url=item['url'])])
            rows.append([button('بازگشت به منوی اصلی','home','primary')])
    elif re.fullmatch(r'(list|n):[0-9]{1,5}',action):
        kind,number=action.split(':')
        start=int(number) if kind=='list' else 0
        details = plans if kind=='list' else [p for p in plans if p['user_count']>=int(number)]
        body = '<b>بسته‌های فعال</b>\nبرای دیدن جزئیات، یک بسته رو انتخاب کن.' if details else 'فعلاً بسته‌ای با این مشخصات نداریم.'
        rows = [[plan_btn(p)] for p in details[start:start+5]]
        nav=[]
        if start: nav.append(button('قبلی','list:'+str(max(start-5,0))))
        if len(details)>start+5:
            nav.append(button('بعدی','list:'+str(start+5)) if kind=='list' else back)
        if nav: rows.append(nav)
        rows.append([home,help_btn])
    elif action.startswith('p:'):
        p=next((x for x in plans if str(x['id'])==action[2:]),None)
        body='این بسته دیگر فعال نیست.'
        if p:
            term=' · '.join(fa(p[k])+' '+label for k,label in [('days','روز'),('hours','ساعت')] if p.get(k))
            body=("💎 ویژه · " if p.get("promo") else "")+f"<b>{escape(p['title'][:80])}</b>\n{summary(p)}  ·  {term}\n\n<b>{price(p)}</b>"
            if p.get('description'):body+='\n'+escape(p['description'][:300])
            if not catalog['has_card']:body+='\n\n🟠 فروش این فروشگاه فعلاً بسته است.'
            rows.append([button('انتخاب این بسته','buy:'+str(p['id']),'success')])
            rows.append([help_btn])
        rows.append([home,back])
    else:
        body='برای گفت‌وگو با فروشنده، پشتیبانی را انتخاب کن.'
        rows=[[help_btn,home]]
    return dict(text=title+body,parse_mode='HTML',reply_markup={'inline_keyboard':rows},
                link_preview_options={'is_disabled':True})

def fetch(url, data=None, timeout=7):
    req=Request(url,None if data is None else json.dumps(data).encode(),{'Content-Type':'application/json'})
    with urlopen(req, timeout=timeout) as response:
        return json.load(response)

def telegram(method,**kw):
    return fetch('https://api.telegram.org/bot'+token+'/'+method, kw, 38 if method=='getUpdates' else 7)['result']

@lru_cache(maxsize=1)
def catalogue(bucket):
    c=fetch(CATALOG+shop)
    if c['admin_id']!=OWNER:raise ValueError()
    return c

import ui
def install_menu():
    commands=[dict(command=k,description=v) for k,v in [
        ('start','منوی اصلی'),('plans','مشاهده بسته‌ها'),('help','پشتیبانی')]]
    try:
        telegram('setMyCommands',commands=commands)
        telegram('setChatMenuButton',menu_button={'type':'commands'})
    except Exception as exc:
        print('menu',type(exc).__name__,flush=True)

def handle(update):
    if ui.payments(sys.modules[__name__],update):return
    cb=update.get('callback_query')
    msg=(cb or update).get('message') or {}
    chat=msg.get('chat',{})
    if chat.get('type')!='private' or chat.get('id')!=(cb or msg).get('from',{}).get('id'):return
    if cb:
        try:telegram('answerCallbackQuery',callback_query_id=cb['id'])
        except Exception:pass
    action=cb.get('data','home') if cb else {'/plans':'list:0','/help':'help','/paysupport':'help'}.get(msg.get('text'),'home')
    if cb and re.fullmatch('file:[0-3]',action):
        try:
            item=apps()[int(action[-1])]
            post=channel(item['url'])
            if not post:return
            telegram('copyMessage',chat_id=chat['id'],from_chat_id=int('-100'+post[1]),message_id=int(post[2]))
        except Exception:
            telegram('sendMessage',chat_id=chat['id'],text='فایل در دسترس نیست. از پشتیبانی راهنمایی بگیرید.')
        return
    if action in ('status','setup','guide','android','ios','win'):action='home'
    starting=not cb and (msg.get('text') or '').strip().split(' ',1)[0]=='/start'
    if starting:checkout.sessions.pop(chat['id'],None)
    if not starting and not cb and msg.get('text') and (msg['text'].startswith('/') or checkout.sessions.get(chat['id'],{}).get('step') in ('name','old','contact','ready','pick')):
        try:telegram('deleteMessage',chat_id=chat['id'],message_id=msg['message_id'])
        except Exception:pass
    try:
        action=checkout.flow(sys.modules[__name__],chat['id'],msg,cb,action)
        if not action:return
    except checkout.Stop as error:
        ui.display(telegram,chat['id'],text=str(error),reply_markup={'inline_keyboard':[[button('خانه','home')]]})
        return
    except Exception as error:
        print('checkout',type(error).__name__,flush=True)
        telegram('sendMessage',chat_id=chat['id'],text='نتیجهٔ عملیات مشخص نشد. قبل از تکرار، وضعیت سفارش را بررسی کنید. اگر پولی پرداخت شده، دوباره واریز نکنید.')
        return
    try:
        catalog=globals().get('home_catalog') if action in ('home','downloads') else None
        if not catalog:catalog=catalogue(int(time.monotonic()/20))
        st=checkout.sessions.get(chat['id'],{})
        payload=screen(catalog,action,support)
    except Exception:
        payload=dict(text='دسترسی به فروشگاه موقتاً برقرار نیست.',reply_markup={'inline_keyboard':[[button('تلاش دوباره','home')]]})
    if action=='home':
        try:
            pending=checkout.rpc(chat['id'],'open')
            if pending:
                label='ادامه یا لغو سفارش' if pending['state']=='waiting' else 'وضعیت سفارش'
                payload['reply_markup']['inline_keyboard'].insert(0,[button(label+' #'+str(pending['id']),'pending','primary')])
        except Exception:
            payload['reply_markup']['inline_keyboard'].append([button('سفارش باز','pending')])
    if chat['id']==manager and action=='home':
        payload['text']+='\n\n<b>مدیریت فروش</b>\nمتن معرفی و خوشامدگویی: /intro\nلوگوی فروشگاه: /logo\nبرای شارژ کیف پول، زیر پیام مشتری «شارژ کیف پول» را بزنید یا دستور زیر را با شناسهٔ عددی مشتری و مبلغ به تومان بفرستید.\n<code>/credit ID AMOUNT</code>'
    if starting:
        try:ui.start(telegram,chat['id'])
        except Exception:pass
    if starting:
        for attempt in range(2):
            try:
                ui.display(telegram,chat['id'],fresh=True,**payload)
                break
            except OSError as exc:
                if attempt or 400<=getattr(exc,'code',0)<500:raise
                time.sleep(.4)
        try:telegram('deleteMessage',chat_id=chat['id'],message_id=msg['message_id'])
        except Exception:pass
    else:ui.display(telegram,chat['id'],**payload)

if __name__=='__main__':
    resolve=socket.getaddrinfo
    socket.getaddrinfo=lambda host,port,*a,**kw:resolve(host,port,socket.AF_INET,socket.SOCK_STREAM)
    root=Path(os.environ['CREDENTIALS_DIRECTORY'])
    manager=int((root/'manager').read_text())
    token,shop,support=[(root/k).read_text().strip() for k in ('token','shop','support')]
    OWNER=int(os.environ.get('SELLER_ID','12'))
    BOT=(root/'botname').read_text().strip().lower()
    if not re.fullmatch(str(OWNER)+'-[a-f0-9]{32}',shop):raise SystemExit('wrong shop')
    if not re.fullmatch('[a-zA-Z][a-zA-Z0-9_]{4,31}',support):support=''
    try:
        if telegram('getMe')['username'].lower()!=BOT or telegram('getWebhookInfo')['url']:raise ValueError()
        if not ui.state('intro'):
            try:ui.state('intro',telegram('getMyDescription').get('description',''))
            except Exception:pass
        home_catalog=c=catalogue(0)
        screen(c,'home',support)
        install_menu()
        print('ready',len(c['plans']),c['has_card'],bool(support),flush=True)
    except Exception as e:raise SystemExit(type(e).__name__) from None
    state=Path(os.environ['STATE_DIRECTORY'])/'offset'
    offset=int(state.read_text()) if state.exists() else 0
    while True:
        try:
            updates=telegram('getUpdates',offset=offset,timeout=25,allowed_updates=['message','callback_query','pre_checkout_query'])
            state.with_name('telegram-ok').touch()
            for item in updates:
                try:handle(item)
                except Exception as e:print('event',type(e).__name__,flush=True)
                offset=item['update_id']+1
                state.with_suffix('.next').write_text(str(offset))
                state.with_suffix('.next').replace(state)
        except Exception as e:
            print('poll',type(e).__name__,flush=True)
            time.sleep(2)
