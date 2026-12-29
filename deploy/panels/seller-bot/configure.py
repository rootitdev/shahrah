#!/usr/bin/python3 -I
"""Run interactively as root on master to provision a new isolated storefront."""
import os, sys, json, getpass, re, subprocess, shutil, socket
from pathlib import Path
from urllib.request import urlopen
sys.path.insert(0,'/usr/local/lib/settle-web')
import app
os.umask(0o077)
app._cfg=app.load_cfg()
aid=int(input('Seller ID: '))
manager=int(input('Telegram numeric ID for receipt approval: '))
support=input('Support username: ').strip().lstrip('@')
if aid<=1 or manager<=0 or not re.fullmatch('[a-zA-Z][a-zA-Z0-9_]{4,31}',support):sys.exit('Invalid input')
key=app.seller_key(aid)
if app.resolve_shop(key)!=aid:sys.exit('Inactive seller')
cfg=Path('/etc/shahrah-seller'+str(aid))
if cfg.exists():sys.exit('Already configured. No changes.')
token=getpass.getpass('New BotFather token: ').strip()
if not re.fullmatch('[0-9]+:[A-Za-z0-9_-]+',token):sys.exit('Invalid token')
resolve=socket.getaddrinfo
socket.getaddrinfo=lambda host,port,*a,**kw:resolve(host,port,socket.AF_INET,socket.SOCK_STREAM)
def api(method):
    try:
        with urlopen('https://api.telegram.org/bot'+token+'/'+method,timeout=10) as r:
            return json.load(r)['result']
    except Exception:sys.exit('Cannot verify bot')
bot=api('getMe')['username']
if api('getWebhookInfo')['url'] or any(p.read_text().strip().lower()==bot.lower() for p in Path('/etc').glob('shahrah-seller*/botname')):sys.exit('Bot already in use')
print('Seller',aid,'Bot',bot,'Manager',manager,'Support',support)
if input('Type ENABLE to provision: ')!='ENABLE':sys.exit()
source=Path('/opt/shahrah-seller12')
dest=Path('/opt/shahrah-seller'+str(aid))
units=Path('/etc/systemd/system')
files=['seller12.service','seller12-bridge.service','seller12-bridge.socket']
if dest.exists() or any((units/n.replace('12',str(aid))).exists() for n in files):sys.exit('Target exists')
def run(*a):subprocess.run(a,check=True)
run('useradd','--system','--user-group','--no-create-home','--shell','/usr/sbin/nologin','shsale'+str(aid))
cfg.mkdir(mode=0o700)
for k,v in dict(manager=manager,token=token,botname=bot,support=support,shop=key).items():(cfg/k).write_text(str(v))
dest.mkdir()
dest.chmod(0o755)
for name in ['bot.py','bridge.py','checkout.py','inbox.py','ui.py','qr.whl','png.whl']:shutil.copy(source/name,dest/name)
for name in files:
    new=units/name.replace('12',str(aid))
    new.write_text((units/name).read_text().replace('seller12','seller'+str(aid)).replace('shsale12','shsale'+str(aid)).replace('SELLER_ID=12','SELLER_ID='+str(aid)))
    new.chmod(0o644)
run('systemctl','daemon-reload')
run('systemctl','enable','--now',f'seller{aid}-bridge.socket',f'seller{aid}.service')
