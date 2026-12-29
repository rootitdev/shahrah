"""Separate module state and ordered updates per store. Shared async supervisor."""
import asyncio, time, sys, os, socket, json, importlib.util
from pathlib import Path
from cryptography.fernet import Fernet
root=Path(__file__).parent
sys.path.insert(0,str(root))
base=Path('/etc/shahrah-stores')
state=Path(os.environ['STATE_DIRECTORY'])
resolve=socket.getaddrinfo
socket.getaddrinfo=lambda host,port,*a,**kw:resolve(host,port,socket.AF_INET,socket.SOCK_STREAM)

def module(name,aid):
    spec=importlib.util.spec_from_file_location(f'{name}_{aid}',root/(name+'.py'))
    obj=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=obj
    spec.loader.exec_module(obj)
    return obj

def storefront(a,config,folder):
    b,c,u,i=[module(n,a) for n in ('bot','checkout','ui','inbox')]
    u.state_root=i.state_root=folder
    c._qr_lock=b.checkout._qr_lock
    b.checkout,b.ui,c.ui,c.inbox=c,u,u,i
    b.OWNER=c.seller_id=a
    b.manager=config['manager']
    b.token=Fernet((Path(os.environ['CREDENTIALS_DIRECTORY'])/'key').read_bytes()).decrypt(config['secret'].encode()).decode()
    b.shop=config['shop']
    b.support=''
    return b

async def serve(a,cfg,stop):
    folder=state/str(a)
    if cfg.get('bot_id'):folder=folder/str(int(cfg['bot_id']))
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    b=storefront(a,cfg,folder)
    cursor=folder/'offset'
    offset=int(cursor.read_text()) if cursor.exists() else 0
    ready=False
    delay=1
    while not stop.is_set():
        try:
            if not ready:
                me=await asyncio.to_thread(b.telegram,'getMe')
                if me['username']!=cfg['bot']:raise ValueError()
                b.home_catalog=await asyncio.to_thread(b.catalogue,0)
                await asyncio.to_thread(b.install_menu)
                ready=True
            b.methods=json.loads((base/f'seller{a}'/'store.json').read_text()).get('methods',['card','stars','wallet'])
            items=await asyncio.to_thread(b.telegram,'getUpdates',offset=offset,timeout=12,allowed_updates=['message','callback_query','pre_checkout_query'])
            if stop.is_set():break
            tmp=state/f'{a}.tmp'
            tmp.write_text(json.dumps({'ok':time.time(),'revision':cfg['revision']}))
            tmp.replace(state/f'{a}.json')
            for item in items:
                if stop.is_set():break
                try:await asyncio.to_thread(b.handle,item)
                except Exception as e:
                    print(a,'event',type(e).__name__,flush=True)
                    if item.get('message',{}).get('successful_payment'):raise
                offset=item['update_id']+1
                cursor.with_suffix('.next').write_text(str(offset))
                cursor.with_suffix('.next').replace(cursor)
            delay=1
        except Exception as e:
            if getattr(e,'code',0)==409:
                detail=e.read(2048)
                print(a,'duplicate getUpdates' if b'other getUpdates' in detail else 'webhook' if b'webhook' in detail else 'conflict',flush=True)
            print(a,'poll',type(e).__name__,getattr(e,'code',0),flush=True)
            await asyncio.sleep(delay)
            delay=min(delay*2,30)

async def main():
    jobs={}
    while True:
        wanted={}
        for path in base.glob('seller*/store.json'):
            cfg=json.loads(path.read_text())
            if cfg.get('allowed') and cfg.get('secret'):
                wanted[int(path.parent.name[6:])]=cfg
        for a,(rev,stop,task) in list(jobs.items()):
            if task.done():
                if task.exception():print(a,'worker error',flush=True)
                del jobs[a]
            elif wanted.get(a,{}).get('revision')!=rev:stop.set()
        for a,cfg in wanted.items():
            if a not in jobs:
                stop=asyncio.Event()
                jobs[a]=(cfg['revision'],stop,asyncio.create_task(serve(a,cfg,stop)))
        await asyncio.sleep(3)

if __name__=='__main__':asyncio.run(main())
