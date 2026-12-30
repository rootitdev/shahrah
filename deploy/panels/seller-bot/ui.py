import os,sqlite3
from pathlib import Path
from contextlib import closing

def state(k,value=None):
    with closing(sqlite3.connect((state_root or Path(os.environ['STATE_DIRECTORY']))/'menu.db',isolation_level=None)) as c:
        c.execute('create table if not exists menu(k text primary key,v text)')
        if value is not None:c.execute('replace into menu values(?,?)',(k,value))
        return (c.execute('select v from menu where k=?',(k,)).fetchone() or [''])[0]

def display(api,chat,fresh=False,**args):
    key='menu'+str(chat)
    old=state(key)
    if old and not fresh:
        try:
            api('editMessageText',chat_id=chat,message_id=int(old),**args)
            return
        except Exception as e:
            if getattr(e,'code',0)!=400:raise
    result=api('sendMessage',chat_id=chat,**args)
    if result:
        state(key,result['message_id'])
        if old:
            try:api('deleteMessage',chat_id=chat,message_id=int(old))
            except Exception:pass

def start(api,chat):
    logo=state('logo')
    if not logo:return
    key='logo'+str(chat)
    old=state(key)
    result=api('sendPhoto',chat_id=chat,photo=logo)
    state(key,result['message_id'])
    if old:
        try:api('deleteMessage',chat_id=chat,message_id=int(old))
        except Exception:pass

def payments(bot,update):
    q=update.get('pre_checkout_query')
    msg=update.get('message',{})
    p=q or msg.get('successful_payment')
    if not p:return False
    chat=(q or msg)['from']['id']
    data=dict(payload=p['invoice_payload'],currency=p['currency'],amount=p['total_amount'])
    rpc=bot.checkout.rpc
    if q:
        try:rpc(chat,'pre',**data)
        except Exception:
            bot.telegram('answerPreCheckoutQuery',pre_checkout_query_id=q['id'],ok=False,error_message='اطلاعات سفارش معتبر نیست. سفارش را دوباره بررسی کنید.')
        else:bot.telegram('answerPreCheckoutQuery',pre_checkout_query_id=q['id'],ok=True)
    else:
        charge=p['telegram_payment_charge_id']
        state('pending:'+charge,str(chat)+' '+str(data))
        try:
            result=rpc(chat,'paid',charge=charge,**data)
            state('pending:'+charge,'')
            bot.checkout.deliver(bot,chat,result['uid'])
        except Exception:
            bot.telegram('sendMessage',chat_id=bot.manager,text=f'⚠️ تکمیل سفارش پس از پرداخت با استار تأیید نشد.\nشناسهٔ تلگرام مشتری: {chat}\nشناسهٔ تراکنش: {charge}\nپیش از تحویل دستی، وضعیت پرداخت و فعال‌سازی اشتراک را بررسی کنید.')
            bot.telegram('sendMessage',chat_id=chat,text='پرداخت ثبت شده، مجدد پرداخت نکنید. سرویس‌های من را بررسی کنید یا /paysupport را بزنید.')
    return True

state_root=None
