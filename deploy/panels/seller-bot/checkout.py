import ui
import inbox
import io, json, os, re, socket, sys, time
from pathlib import Path
from html import escape
from urllib.request import Request, urlopen

seller_id=None
sessions={}
class Stop(Exception):pass

def rpc(chat,op,**kw):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(120)
        s.connect('/run/seller'+str(seller_id or int(os.getenv('SELLER_ID','12')))+'.sock')
        s.sendall(json.dumps(dict(chat=chat,op=op,**kw)).encode()+b'\n')
        result=json.load(s.makefile('rb'))
        if 'error' in result:raise Stop(result['error'])
        return result

import threading
_qr_lock=threading.Lock()

def qr(url):
    with _qr_lock:return _qr(url)

def _qr(url):
    sys.path[:0]=[str(Path(__file__).with_name(k+'.whl')) for k in ('qr','png')]
    try:
        import qrcode
        from qrcode.image.pure import PyPNGImage
        buf=io.BytesIO()
        qrcode.make(url,image_factory=PyPNGImage,box_size=9,border=4).save(buf)
        return buf.getvalue()
    finally:del sys.path[:2]

def deliver(bot,chat,uid):
    data=rpc(chat,'url',uid=uid)
    url=data['url']
    bot.telegram('sendMessage',chat_id=chat,parse_mode='HTML',
        text='🔐 <b>'+escape(data['name'])+'</b>\nلینک خصوصی اشتراک\n<code>'+escape(url)+'</code>',
        reply_markup={'inline_keyboard':[[{'text':'کپی لینک اشتراک','copy_text':{'text':url}}]]} if len(url)<=256 else {'inline_keyboard':[]},
        link_preview_options={'is_disabled':True})
    boundary=os.urandom(18).hex()
    parts=[]
    for k,v in [('chat_id',str(chat)),('caption','کد QR اشتراک شماست. آن را برای دیگران نفرستید.')]:
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    parts.extend([f'--{boundary}\r\nContent-Disposition: form-data; name="photo"; filename="subscription.png"\r\nContent-Type: image/png\r\n\r\n'.encode(),qr(url),f'\r\n--{boundary}--\r\n'.encode()])
    request=Request('https://api.telegram.org/bot'+bot.token+'/sendPhoto',b''.join(parts),
                    {'Content-Type':'multipart/form-data; boundary='+boundary})
    with urlopen(request,timeout=15) as result:
        if not json.load(result)['ok']:raise Stop('ارسال QR کامل نشد. از «سرویس‌های من» دوباره بگیرید.')

def flow(bot,chat,msg,cb,action):
    sender=(cb or msg).get('from',{})
    def request(op,**kw):
        if sender.get('id')==chat:
            kw['telegram_name']=sender.get('username','')
        return rpc(chat,op,**kw)
    btn=bot.button
    admin=bot.manager
    text=msg.get('text','').strip() if not cb else ''
    home=[btn('بازگشت به منوی اصلی','home','primary')]
    support=btn('پشتیبانی','help')
    def send(body,*rows,to=chat,keyboard=None):
        markup=keyboard or {'inline_keyboard':rows or [home]}
        if to==chat and not keyboard:return ui.display(bot.telegram,to,text=body,parse_mode='HTML',reply_markup=markup)
        bot.telegram('sendMessage',chat_id=to,text=body,parse_mode='HTML',reply_markup=markup)
    def save(step,**fields):
        sessions[chat]=dict(step=step,until=time.time()+900,**fields)
    st=sessions.get(chat,{})
    if st.get('until',0)<time.time():st={}
    step=st.get('step')
    if len(sessions)>1000:
        for key in list(sessions):
            if sessions[key]['until']<time.time():sessions.pop(key)
    def prompt():
        save('old',pid=st.get('pid',0) if step=='pick' else 0)
        send('نام کاربری خود را وارد کنید. اگر نام کاربری خود را نمی‌دانید از پشتیبانی سؤال کنید.',[support],home)
    def show_card(bill):
        left=bill.get('left',1800)
        cancel=[btn('لغو سفارش پرداخت‌نشده',f"cancel:{bill['id']}",'danger')]
        send(f"💳 <b>کارت به کارت · سفارش {bill['id']}</b>\n\nمبلغ قابل پرداخت <b>{bill['rial']:,} ریال</b>\n<code>{bill['card']}</code>\nبه نام {escape(bill['owner'])}\n\n⚠️ مبلغ را دقیق و بدون گرد کردن واریز کنید. فقط کارت به کارت، بدون پایا یا شبا.\n\n⏳ مهلت ارسال رسید {left//60}:{left%60:02d} دقیقه\nپس از واریز، «ارسال رسید» را بزنید و عکس رسید را همین‌جا بفرستید. اطلاعات محرمانه را بپوشانید.\n\nبعد از ارسال رسید می‌توانید ربات را ببندید. پس از تأیید فروشنده، پیام فعال‌سازی، لینک و QR همین‌جا می‌آید.",
             [dict(text='کپی مبلغ ریال',copy_text=dict(text=str(bill['rial']))),dict(text='کپی کارت',copy_text=dict(text=bill['card']))],[btn('ارسال رسید',f"proof:{bill['id']}",'success')],cancel,[support])
    if action in ('new','extend','pending') or action.startswith(('proof:','bill:','wallet:','stars:','renew:')):
        pending=request('open',resume=action=='pending')
        if action.startswith('proof:'):
            if not pending or pending['state']!='waiting' or pending['method']!='card' or action!='proof:'+str(pending['id']):
                return send('این سفارش دیگر در انتظار رسید نیست. اگر واریز کرده‌اید دوباره پرداخت نکنید.',[support],home)
            save('proof',oid=pending['id'])
            return send(f"ارسال رسید سفارش #{pending['id']}\nبا سنجاق کنار کادر پیام، عکس رسید را از گالری انتخاب و به صورت عکس ارسال کنید. اطلاعات محرمانه را بپوشانید.",[btn('بازگشت به سفارش','pending')],home)
        if pending:
            sessions.pop(chat,None)
            oid=pending['id']
            if pending.get('card'):return show_card(pending)
            body=f"سفارش #{oid} · {escape(pending['name'])} · {escape(pending['title'])}\n"
            if pending['state']!='waiting':
                return send(body+'در حال بررسی است. مجدد پرداخت نکنید. نتیجه در همین گفتگو اعلام می‌شود.',[support],home)
            rows=[]
            if pending['method']=='card':
                if action=='pending':body+='مشخصات سفارش نیاز به بررسی دارد. واریز جدید انجام ندهید.'
                else:rows.append([btn('مشاهده اطلاعات واریز','pending','primary')])
                rows.append([btn('ارسال رسید',f'proof:{oid}','success')])
            else:body+='اگر فاکتور را ندارید و هنوز پرداخت نکرده‌اید، سفارش را لغو و دوباره انتخاب کنید.'
            return send(body+f"\nمهلت باقی‌مانده {pending['left']//60}:{pending['left']%60:02d} دقیقه",*rows,[btn('لغو سفارش پرداخت‌نشده',f'cancel:{oid}','danger')],[support],home)
        if action=='pending':return send('سفارش بازی ندارید. اگر واریز کرده‌اید، قبل از خرید مجدد به پشتیبانی پیام دهید.',[support],home)
    if action=='wallet':
        send(f"👛 موجودی شما • {rpc(chat,'balance')['amount']:,} تومان\nشناسه شارژ <code>{chat}</code>",[support],home)
    elif chat==admin and action.startswith('fund:'):
        target=inbox.ticket(key=action.split(':')[1])
        if not target:raise Stop('پیام منقضی شده است.')
        save('fund',dest=target[1])
        send(f"شناسهٔ تلگرام مشتری: <code>{target[1]}</code>\nمبلغی را که می‌خواهید به کیف پول مشتری اضافه شود به تومان وارد کنید. ابتدا واریز را در حساب بانکی بررسی کنید.",home)
    elif chat==admin and step=='fund' and not cb and not text.startswith('/'):
        if not re.fullmatch(r'\d{1,9}',text) or not 0<int(text)<=500000000:raise Stop('مبلغ صحیح به تومان وارد کنید.')
        nonce=os.urandom(10).hex()
        save('credit',dest=st['dest'],amount=int(text),nonce=nonce)
        send(f"مبلغ شارژ کیف پول مشتری با شناسهٔ تلگرام {st['dest']} برابر است با {int(text):,} تومان. شارژ شود؟",[btn('تأیید شارژ','credit:'+nonce,'success')],home)
    elif chat==admin and text.startswith('/credit '):
        if not re.fullmatch(r'/credit [0-9]{1,16} [0-9]{1,9}',text):raise Stop('پس از /credit ابتدا شناسهٔ عددی تلگرام مشتری و سپس مبلغ به تومان را با فاصله وارد کنید.')
        _,dest,amount=text.split()
        nonce=os.urandom(10).hex()
        save('credit',dest=int(dest),amount=int(amount),nonce=nonce)
        send(f"مبلغ شارژ کیف پول مشتری با شناسهٔ تلگرام {dest} برابر است با {int(amount):,} تومان. شارژ شود؟",[btn('تأیید شارژ','credit:'+nonce,'success')],home)
    elif action.startswith('credit:') and chat==admin:
        if step!='credit' or action!='credit:'+st['nonce']:raise Stop('درخواست منقضی شد.')
        result=rpc(chat,'credit',**{k:st[k] for k in ('dest','amount','nonce')})
        sessions.pop(chat,None)
        send(f"کیف پول مشتری {st['dest']} شارژ شد.\nموجودی جدید: {result['amount']:,} تومان")
    elif action=='agency':
        save('agency')
        send('درخواست نمایندگی را در یک پیام کوتاه بنویسید. در مرحله بعد یک عکس ارسال کنید.')
    elif step=='agency' and not cb and not text.startswith('/'):
        if not 1<=len(text)<=500:raise Stop('۱ تا ۵۰۰ حرف بنویسید.')
        save('picture',note=text)
        send('حالا عکس درخواست را بفرستید. اطلاعات محرمانه ارسال نکنید.')
    elif step=='picture' and not cb and not text.startswith('/'):
        if not msg.get('photo'):raise Stop('یک عکس ارسال کنید.')
        if not inbox.allow(chat,'agency',1,86400,30):raise Stop('هر روز یک درخواست مجاز است.')
        key=inbox.ticket(chat=chat)[0]
        bot.telegram('sendPhoto',chat_id=admin,photo=msg['photo'][-1]['file_id'],caption='درخواست نمایندگی'+'\n'+st['note'],reply_markup={'inline_keyboard':[[btn('پاسخ','reply:'+key)]]})
        sessions.pop(chat,None)
        send('درخواست نمایندگی ارسال شد.')
    elif action.startswith('devices:'):
        uid=int(action.split(':')[1])
        devices=request('devices',uid=uid)['devices']
        nonce=os.urandom(6).hex()
        save('devices',devices=devices,uid=uid,nonce=nonce)
        rows=[[btn('درخواست حذف '+str(i+1)+' · '+(d['model'] or d['os'] or 'دستگاه')[:30]+' '+str(d['last'])[:10],f'drop:{nonce}:{i}')] for i,d in enumerate(devices[:90])]
        send(f'{len(devices)} دستگاه ثبت شده. حذف فقط با تأیید فروشنده انجام می‌شود. برای ارسال درخواست، دستگاه را انتخاب کنید.',*rows,home)
    elif action.startswith(('drop:','ask_remove:','forget:')):
        cmd,nonce,i=action.split(':')
        if cmd=='forget' or step!='devices' or nonce!=st['nonce'] or not i.isdecimal() or int(i)>=len(st['devices']):
            raise Stop('فهرست دستگاه‌ها را دوباره باز کنید.')
        d=st['devices'][int(i)]
        if cmd=='drop':
            st['confirmed']=i
            send('درخواست حذف '+escape(d['model'] or d['os'] or 'این دستگاه')+' به فروشنده ارسال شود؟',
                 [btn('ارسال درخواست',f'ask_remove:{nonce}:{i}','primary')],home)
        elif st.get('confirmed')==i:
            info=rpc(chat,'request_removal',uid=st['uid'],handle=d['handle'])
            ref=info['ref']
            try:
                bot.telegram('sendMessage',chat_id=admin,parse_mode='HTML',
                    text=f"<b>درخواست حذف دستگاه</b>\nاشتراک: <code>{escape(info['name'])}</code>\n"
                         f"دستگاه: {escape(info['model'])}\nآخرین فعالیت یا ثبت: {escape(info['last'])}\n"
                         f"شناسهٔ تلگرام مشتری: <code>{chat}</code>\n\n"
                         "با تأیید شما این دستگاه از فهرست اشتراک حذف و یک جایگاه آزاد می‌شود. مهلت بررسی ۲۴ ساعت است.",
                    reply_markup={'inline_keyboard':[[btn('تأیید حذف','approve_removal:'+ref,'danger'),btn('رد درخواست','reject_removal:'+ref)]]})
            except Exception:
                rpc(chat,'withdraw_removal',ref=ref)
                raise Stop('ارسال درخواست به فروشنده به مشکل خورد. دوباره تلاش کنید.')
            sessions.pop(chat,None)
            send('درخواست برای فروشنده ارسال شد. هنوز دستگاه حذف نشده است. نتیجه همین‌جا اعلام می‌شود.',home)
    elif chat==admin and cb and action.startswith(('approve_removal:','reject_removal:')):
        op,ref=action.split(':')
        result=rpc(chat,op,ref=ref)
        status='🟢 دستگاه از فهرست حذف شد.' if op=='approve_removal' else 'درخواست حذف رد شد. دستگاه حذف نشد.'
        try:
            bot.telegram('editMessageText',chat_id=admin,message_id=msg['message_id'],
                         text=msg.get('text','').split('\n\n')[0]+'\n\n'+status,
                         reply_markup={'inline_keyboard':[]})
        except Exception:send(status)
        try:
            send('اشتراک '+escape(result['name'])+'\n'+status,[btn('دستگاه‌ها',f"devices:{result['uid']}")],to=result['chat'])
        except Exception:send(status+' ارسال نتیجه به مشتری ناموفق بود.')
    elif chat==admin and text in ('/intro','/logo'):
        save(text[1:])
        send('متن معرفی و خوشامدگویی فروشگاه را در یک پیام تا ۵۱۲ حرف ارسال کنید.' if text=='/intro' else 'لوگوی مربعی فروشگاه را به‌صورت عکس ارسال کنید.',home)
    elif chat==admin and step in ('intro','logo') and not cb and not text.startswith('/'):
        if step=='intro':
            if not 1<=len(text)<=512:raise Stop('یک متن کوتاه‌تر از ۵۱۳ حرف بفرست.')
            ui.state('intro',text)
            bot.telegram('setMyDescription',description=text)
        else:
            if not msg.get('photo'):raise Stop('عکس را به صورت تصویر بفرست.')
            ui.state('logo',msg['photo'][-1]['file_id'])
            inbox.logo(bot,msg['photo'][-1])
        sessions.pop(chat,None)
        send('متن معرفی و خوشامدگویی فروشگاه ذخیره شد.' if step=='intro' else 'لوگوی فروشگاه ذخیره شد.')
    elif action=='help' or (chat==admin and action.startswith('reply:')):
        if action=='help':
            if chat!=admin and not rpc(chat,'customer')['known']:
                sessions.pop(chat,None)
                send('برای چه موضوعی راهنمایی می‌خواهید؟ مهمان‌ها هر ساعت یک پیام کوتاه می‌توانند بفرستند.',
                    [btn('نام کاربری را فراموش کردم','guest:name')],[btn('سؤال پیش از خرید','guest:buy'),btn('مشکل پرداخت','guest:pay')],home)
                return
            save('support')
            send('پیام متنی‌ات را همین‌جا بنویس. برای پیگیری، شماره سفارش را بنویس. رمز و لینک اشتراک نفرست.',home)
        else:
            save('support',key=action.split(':')[1])
            send('پاسخ را اینجا بنویسید. ربات آن را بدون نمایش نام و شناسهٔ شما برای مشتری می‌فرستد.',home)
    elif action in ('guest:name','guest:buy','guest:pay'):
        save('support',guest=action.split(':')[1])
        send('سؤالتان را در یک پیام کوتاه بنویسید. رمز، کد و لینک اشتراک نفرستید.',home)
    elif step=='support' and not cb and not text.startswith('/'):
        if not 1<=len(text)<=3000:raise Stop('فقط پیام متنی حداکثر ۳۰۰۰ حرفی بفرست.')
        if 'key' in st:
            target=inbox.ticket(key=st['key'])
            if not target:raise Stop('گفت‌وگو منقضی شده است.')
            send('<b>پاسخ پشتیبانی</b>\n'+escape(text),[btn('پاسخ','help')],to=target[1])
        else:
            guest=st.get('guest')
            if guest and len(text)>350:raise Stop('حداکثر ۳۵۰ حرف بنویسید.')
            if guest and not inbox.allow(chat,'guest',1,3600,20):raise Stop('ظرفیت پیام مهمان تکمیل است. یک ساعت دیگر امتحان کنید.')
            if not guest and not inbox.allow(chat,'member',5,60,120):raise Stop('یک دقیقه دیگر تلاش کنید.')
            key=inbox.ticket(chat=chat)[0]
            category={'name':'بازیابی نام کاربری','buy':'پیش از خرید','pay':'پرداخت'}.get(guest,'مشتری')
            send('<b>پیام '+category+'</b>\n'+escape(text),[btn('پاسخ','reply:'+key),btn('شارژ کیف پول','fund:'+key)],to=admin)
        sessions.pop(chat,None)
        send('پیام ارسال شد.',home)
    elif text=='/id':
        send('شناسه تلگرام شما\n<code>'+str(chat)+'</code>')
    elif action.startswith(('allow_link:','deny_link:')) and chat==admin:
        op,ref=action.split(':')
        try:
            result=rpc(chat,op,ref=ref)
        except Stop as exc:
            if str(exc)!='درخواست منقضی یا بررسی شده است.':raise
            return send('این درخواست دیگر معتبر نیست. اگر برای همین اشتراک و همین شخص درخواست جدیدتری دارید، آن را بررسی کنید. در غیر این صورت از مشتری بخواهید وضعیت را در «سرویس‌های من» ببیند.',home)
        status='🟢 اتصال اشتراک تأیید شد.' if op=='allow_link' else '🔴 درخواست اتصال رد شد.'
        try:
            bot.telegram('editMessageText',chat_id=admin,message_id=msg['message_id'],
                         text=status+'\nشناسهٔ اشتراک: '+str(result['uid'])+'\nشناسهٔ تلگرام: '+str(result['chat']),
                         reply_markup={'inline_keyboard':[]})
        except Exception:
            send(status)
        if op=='allow_link':
            send('اشتراک به تلگرام شما متصل شد. برای خرید بسته، «تمدید اشتراک» را بزنید.',[btn('تمدید اشتراک',f"renew:{result['uid']}")],to=result['chat'])
        else:send('درخواست اتصال اشتراک رد شد. اگر این اشتراک متعلق به شماست، به پشتیبانی پیام بدهید.',[support],to=result['chat'])
    elif action=='ask_link' and step=='ready' and st.get('target') and not st.get('uid'):
        if not inbox.allow(chat,'claim',2,3600,30):raise Stop('تعداد درخواست‌ها زیاد است. بعداً تلاش کنید.')
        ref=request('request_link',name=st['name'],uid=st['target'])['ref']
        handle=sender.get('username')
        who=('@'+escape(handle) if handle else 'بدون نام کاربری تلگرام')
        send(
            '<b>درخواست اتصال اشتراک به تلگرام</b>\n'
            f"نام اشتراک: <code>{escape(st['name'])}</code>\n"
            f"درخواست‌کننده: {who}\nشناسهٔ تلگرام: <code>{chat}</code>\n\n"
            'با تأیید شما، این شخص می‌تواند لینک اشتراک را بگیرد و دستگاه‌ها را مدیریت کند.\n'
            'از طریق شماره یا گفت‌وگویی که از قبل از مشتری دارید، از او بپرسید آیا این درخواست را خودش فرستاده است. اگر مطمئن نیستید، درخواست را رد کنید.\n\n'
            'مهلت بررسی ۳۰ دقیقه است. برای همین شخص و اشتراک فقط آخرین درخواست معتبر است.',
            [btn('تأیید اتصال','allow_link:'+ref,'success'),btn('رد درخواست','deny_link:'+ref,'danger')],to=admin)
        sessions.pop(chat,None)
        send('درخواست برای فروشنده فرستاده شد. نتیجه همین‌جا اعلام می‌شود.',home)
    elif chat==admin and cb and action.startswith(('ok:','approve:','reject:','backproof:')):
        cmd,oid=action.split(':')
        oid=int(oid)
        info=rpc(chat,'receipt_info',oid=oid)
        state=info['state']
        photo=bool(msg.get('photo'))
        mid=msg['message_id']
        def clear_receipt():
            if photo:
                try:
                    bot.telegram('deleteMessage',chat_id=admin,message_id=mid)
                    return
                except Exception:pass
            try:bot.telegram('editMessageReplyMarkup',chat_id=admin,message_id=mid,reply_markup={'inline_keyboard':[]})
            except Exception:pass
        def notice(target,body,button):
            bot.telegram('sendMessage',chat_id=target,text=body,parse_mode='HTML',
                         reply_markup={'inline_keyboard':[[button]]})
        if state=='receipt' and cmd=='ok':
            rows=[[btn('واریز را تأیید می‌کنم',f'approve:{oid}','success')],
                  [btn('رد فیش',f'reject:{oid}','danger'),btn('بازگشت',f'backproof:{oid}')]]
            bot.telegram('editMessageReplyMarkup',chat_id=admin,message_id=mid,reply_markup={'inline_keyboard':rows})
            return
        if state=='receipt' and cmd=='backproof':
            rows=[[btn('بررسی و تأیید',f'ok:{oid}','success'),btn('رد فیش',f'reject:{oid}','danger')]]
            bot.telegram('editMessageReplyMarkup',chat_id=admin,message_id=mid,reply_markup={'inline_keyboard':rows})
            return
        result=None
        if state=='receipt' and cmd in ('approve','reject'):
            result=rpc(chat,cmd,oid=oid)
            state='paid' if cmd=='approve' else 'rejected'
        if state not in ('paid','rejected'):
            return send(f'سفارش #{oid} در انتظار تأیید نیست. وضعیت سفارش را بررسی کنید.')
        paid=state=='paid'
        heading='🟢 <b>پرداخت تأیید شد</b>' if paid else '🔴 <b>رسید تأیید نشد</b>'
        summary=f"{heading}\n\nسفارش <b>#{oid}</b> · <code>{escape(info['name'])}</code>\n{escape(info['title'][:80])} · <b>{info['rial']:,} ریال</b>"
        clear_receipt()
        note=''
        if result:
            dest=result['chat']
            try:
                if paid:
                    notice(dest,summary+'\n\nاشتراک شما فعال شد. لینک و QR را از «سرویس‌های من» هم می‌توانید دریافت کنید.',btn('سرویس‌های من','mine','success'))
                else:
                    notice(dest,summary+'\n\nاگر مبلغ از حساب شما کسر شده، دوباره واریز نکنید. برای پیگیری، شماره سفارش را به پشتیبانی بدهید.',btn('پیگیری با پشتیبانی','help','primary'))
            except Exception:note+='\n⚠️ ارسال پیام وضعیت به مشتری تأیید نشد.'
            if paid:
                try:deliver(bot,dest,result['uid'])
                except Exception:note+='\n⚠️ ارسال اطلاعات اشتراک کامل نشد. به مشتری بگویید لینک و QR را از «سرویس‌های من» بگیرد.'
        else:note='\nاین سفارش قبلاً بررسی شده است.'
        notice(admin,summary+note,btn('بازگشت به خانه','home','success' if paid else 'danger'))
    elif action in ('mine','extend'):
        users=request('mine')['users']
        if action=='extend':
            if not users:return prompt()
            send('کدام اشتراک را تمدید می‌کنید؟',*[[btn(name,f'renew:{uid}')] for uid,name in users[:40]],[btn('ورود نام کاربری','existing')],home)
            return
        if not users:
            send('در حال حاضر شما سرویسی ندارید.',[btn('تمدید اشتراک','existing'),btn('خرید اشتراک','new')],home)
            return
        rows=[[btn(name,f'account:{uid}')] for uid,name in users[:40]]
        send('اشتراک موردنظرت را انتخاب کن.',*rows,[btn('تمدید با نام کاربری دیگر','existing')],home)
    elif action.startswith('account:'):
        uid=int(action.split(':')[1])
        name=next((x for i,x in request('mine')['users'] if i==uid),None)
        if not name:raise Stop('این حساب در دسترس نیست.')
        send('<b>'+escape(name)+'</b>',[btn('لینک اشتراک و QR',f'url:{uid}','primary'),btn('تمدید از نو',f'renew:{uid}')],[btn('دستگاه‌ها',f'devices:{uid}')],home)
    elif action.startswith('url:'):
        deliver(bot,chat,int(action.split(':')[1]))
    elif action.startswith('cancel:'):
        oid=int(action.split(':')[1])
        send(f'سفارش #{oid} لغو شود؟ فقط اگر واریز نکرده‌اید تأیید کنید.',[btn('واریز نکردم، لغو شود',f'void:{oid}','danger')],[btn('بازگشت به سفارش','pending')])
    elif action.startswith('void:'):
        rpc(chat,'cancel',oid=int(action.split(':')[1]))
        sessions.pop(chat,None)
        key=f'invoice:{chat}'
        oid,_,mid=ui.state(key).partition(':')
        if oid==action.split(':')[1] and mid.isdigit():
            try:bot.telegram('deleteMessage',chat_id=chat,message_id=int(mid))
            except Exception:pass
            ui.state(key,'')
        ui.display(bot.telegram,chat,fresh=True,text='سفارش لغو شد.',reply_markup={'inline_keyboard':[home,[btn('خرید اشتراک','new'),btn('تمدید اشتراک','extend')]]})
    elif not cb and msg.get('document'):
        raise Stop('فیش را به‌صورت عکس بفرست، نه فایل.')
    elif not cb and msg.get('photo'):
        info=rpc(chat,'status')
        oid=info['oid']
        if step=='proof' and st['oid']!=oid:raise Stop('شماره سفارش تغییر کرده است. سفارش را بررسی کنید.')
        photo=msg['photo'][-1]
        request('receipt',oid=oid,proof=photo['file_unique_id'])
        try:
            bot.telegram('sendPhoto',chat_id=admin,photo=photo['file_id'],protect_content=True,
              caption=f"رسید سفارش شماره {oid}\nنام کاربری: {info['name']}\n{info['title'][:80]}\n{info['rial']:,} ریال\nقبل از تأیید، مبلغ واریزی را در حساب بانکی خود بررسی کنید.",
              reply_markup={'inline_keyboard':[[btn('بررسی و تأیید',f'ok:{oid}','success'),btn('رد فیش',f'reject:{oid}','danger')]]})
        except Exception:
            rpc(chat,'retry',oid=oid,proof=photo['file_unique_id'])
            raise Stop('ارسال فیش به مدیر کامل نشد. دوباره عکس را بفرستید. دوباره واریز نکنید.')
        send('فیش برای مدیر ارسال شد. می‌توانید ربات را ببندید. بعد از تأیید، لینک و QR همین‌جا می‌آید.',[support])
    elif action in ('new','existing') or action.startswith('renew:'):
        pid=int(st.get('pid',0)) if step=='pick' else 0
        if action=='new':
            save('name',pid=pid)
            send('یک نام کاربری ۳ تا ۳۲ کاراکتری انتخاب کنید. از حروف انگلیسی، عدد، خط تیره و زیرخط استفاده کنید. شروع با حرف یا عدد باشد.',home)
        elif action=='existing':
            return prompt()
        else:
            uid=int(action.split(':')[1])
            name=next((x for i,x in request('mine')['users'] if i==uid),None)
            if not name:raise Stop('حساب در دسترس نیست.')
            save('ready',uid=uid,name=name,renewal=True)
            return 'list:0'
    elif not cb and step in ('name','old') and not text.startswith('/'):
        if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_-]{2,31}',text):raise Stop('نام کاربری معتبر وارد کن.')
        if step=='old':
            if not inbox.allow(chat,'lookup',5,600,100):raise Stop('تعداد تلاش‌ها زیاد است. ۱۰ دقیقه دیگر تلاش کنید.')
            match=rpc(chat,'lookup',name=text)
            if not match['found']:
                send('این نام کاربری در این فروشگاه پیدا نشد. نام را بررسی و دوباره وارد کنید.',home)
                return
            save('ready',name=match['name'],uid=match['uid'],target=match['target'],renewal=True)
            return 'p:'+str(st['pid']) if st['pid'] else 'list:0'
        if not inbox.allow(chat,'signup',12,300,150):raise Stop('چند دقیقه بعد دوباره تلاش کنید.')
        if not rpc(chat,'available',name=text)['ok']:
            return send('این نام در دسترس نیست. نام دیگری وارد کنید.',home)
        save('ready',name=text)
        return 'p:'+str(st['pid']) if st['pid'] else 'list:0'
    elif action.startswith('buy:'):
        pid=int(action.split(':')[1])
        if step!='ready':
            save('pick',pid=pid)
            send('این بسته برای کدام حساب است؟',[btn('حساب جدید','new'),btn('حساب قبلی','existing')],[btn('سرویس‌های من','mine')])
        else:
            p=next((p for p in bot.catalogue(int(time.monotonic()/20))['plans'] if p['id']==pid),None)
            if not p:raise Stop('بسته غیرفعال شد.')
            if st.get('renewal') and not st.get('uid'):
                send('برای اولین تمدید حساب قبلی، فروشنده باید مالکیت را تأیید کند.',[btn('ارسال درخواست تأیید','ask_link','primary')],[support],home)
                return
            st.update(pid=pid,amount=p['price_toman'],nonce=os.urandom(6).hex())
            st['stars']=p.get('stars',0)
            n=st['nonce']
            warning='زمان، حجم و سقف دستگاه قبلی جایگزین می‌شوند.' if st.get('uid') else 'ساخت حساب جدید'
            rows=[[btn('💳 کارت به کارت','bill:'+n,'primary'),btn('پرداخت از کیف پول','wallet:'+n,'success')]]
            if st['stars']:rows.append([btn(f"پرداخت با {st['stars']} ⭐",'stars:'+n,'primary')])
            methods=getattr(bot,'methods',['card','stars','wallet'])
            rows=[[item for item in row if item['callback_data'].split(':')[0].replace('bill','card') in methods] for row in rows]
            rows=[row for row in rows if row]
            if not rows:raise Stop('پرداخت این بسته فعلاً غیرفعال است.')
            send(f"{escape(st['name'])} · {escape(p['title'])}\n{p['price_toman']:,} تومان · {p['user_count']} دستگاه\n{warning}",*rows,home)
    elif action.startswith(('bill:','wallet:','stars:')):
        mode,nonce=action.split(':')
        if step!='ready' or nonce!=st.get('nonce'):raise Stop('انتخاب بسته را تکرار کنید.')
        bill=request('create',method='card' if mode=='bill' else mode,**{k:st[k] for k in ('name','mobile','uid','pid','amount','stars') if k in st})
        if bill.get('taken'):
            save('name',pid=st['pid'])
            return send('این نام دیگر در دسترس نیست. بسته شما حفظ شد. نام دیگری وارد کنید.',home)
        sessions.pop(chat,None)
        if mode=='wallet':
            send('پرداخت از کیف پول انجام شد.',[btn('سرویس‌های من','mine')])
            return deliver(bot,chat,bill['uid'])
        cancel=[btn('لغو سفارش پرداخت‌نشده',f"cancel:{bill['id']}",'danger')]
        if mode=='stars':
            send('پرداخت با استار • ۳۰ دقیقه مهلت دارید.',cancel,[support])
            invoice=bot.telegram('sendInvoice',chat_id=chat,title='اشتراک',description='سفارش '+str(bill['id']),payload=bill['payload'],provider_token='',currency='XTR',prices=[dict(label='اشتراک',amount=st['stars'])],start_parameter='shop')
            if invoice and invoice.get('message_id'):
                ui.state(f"invoice:{chat}",f"{bill['id']}:{invoice['message_id']}")
            return
        show_card(bill)
    else:
        if action=='home':sessions.pop(chat,None)
        return action
