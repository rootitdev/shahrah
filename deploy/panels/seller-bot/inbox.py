"""Private text relay. No forwarded messages or exposed Telegram IDs."""
import os, secrets, sqlite3, time, json
from pathlib import Path
from urllib.request import urlopen, Request
from contextlib import closing

def ticket(chat=None,key=None):
    with closing(sqlite3.connect((state_root or Path(os.environ['STATE_DIRECTORY']))/'inbox.db')) as db:
        db.execute('create table if not exists threads(k text primary key, chat integer unique, ts real)')
        db.execute('delete from threads where ts<?',(time.time()-30*86400,))
        if chat:
            db.execute('insert into threads values(?,?,?) on conflict(chat) do update set ts=excluded.ts',
                       (secrets.token_hex(6),chat,time.time()))
        db.commit()
        row=db.execute('select k,chat from threads where k=? or chat=?',(key,chat)).fetchone()
        return row

def logo(bot,photo):
    path=bot.telegram('getFile',file_id=photo['file_id'])['file_path']
    with urlopen('https://api.telegram.org/file/bot'+bot.token+'/'+path,timeout=10) as r:
        content=r.read(10485761)
    if len(content)>10485760 or not content.startswith(b'\xff\xd8'):raise ValueError()
    boundary=secrets.token_hex(18)
    data=(f'--{boundary}\r\nContent-Disposition: form-data; name="photo"\r\n\r\n'
          f'{{"type":"static","photo":"attach://pic"}}\r\n--{boundary}\r\n'
          'Content-Disposition: form-data; name="pic"; filename="logo.jpg"\r\nContent-Type: image/jpeg\r\n\r\n').encode()
    req=Request('https://api.telegram.org/bot'+bot.token+'/setMyProfilePhoto',
        data+content+f'\r\n--{boundary}--\r\n'.encode(),{'Content-Type':'multipart/form-data; boundary='+boundary})
    with urlopen(req,timeout=15) as result:
        if not json.load(result)['ok']:raise ValueError()


def allow(chat,kind,count,seconds,global_limit):
    now=time.time()
    with closing(sqlite3.connect((state_root or Path(os.environ['STATE_DIRECTORY']))/'inbox.db')) as db:
        db.execute('create table if not exists attempts(chat integer,kind text,ts real)')
        db.execute('delete from attempts where ts<?',(now-86400,))
        total,own=db.execute('select count(*),sum(chat=?) from attempts where kind=? and ts>?',(chat,kind,now-seconds)).fetchone()
        permitted=(own or 0)<count and total<global_limit
        if permitted:db.execute('insert into attempts values(?,?,?)',(chat,kind,now))
        db.commit()
        return permitted

state_root=None
