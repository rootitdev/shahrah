from html import escape
"""Read-only standby DNS inventory. No provider writes."""
import json, os, subprocess, tempfile, time, threading
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

ROOT = Path('/var/lib/path-dns')
def load_zones(path):
    import re
    names = tuple(line.strip().lower() for line in path.read_text().splitlines() if line.strip())
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    if (len(names) != 3 or len(set(names)) != 3 or
            any(len(z) > 253 or not re.fullmatch(rf'(?:{label}\.)+{label}', z) for z in names)):
        raise ValueError('Expected three distinct DNS zones')
    return names


ZONES = load_zones(Path('/etc/path-web/zones'))
LOCK = threading.Lock()

def save(path, data):
    with tempfile.NamedTemporaryFile(dir=ROOT,delete=False) as f:
        f.write(data.encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,path)

def fetch(url, auth):
    raw = subprocess.run(['curl','-q','-4','-fsS','--max-time','8','--max-filesize','4194304',
                          '-H','@-',url],input=('Authorization: '+auth+'\n').encode(),
                         capture_output=True,check=True).stdout
    return json.loads(raw)

def read(zone, provider, key):
    if provider=='cf':
        url='https://api.cloudflare.com/client/v4/zones'
        auth='Bearer '+key
        z,=fetch(url+'?name='+zone,auth)['result']
        if z['name']!=zone:raise ValueError()
        res=fetch(url+'/'+z['id']+'/dns_records?per_page=100',auth)
        if not res['success'] or res['result_info'].get('total_pages',1)>1:raise ValueError()
        return res['result']
    res=fetch('https://napi.arvancloud.ir/cdn/4.0/domains/'+zone+'/dns-records?page=1&per_page=100','Apikey '+key)
    rows=res['data']
    if not isinstance(rows,list) or len(rows)>=100 or (res.get('links') or {}).get('next') or (res.get('meta') or {}).get('last_page',1)>1:raise ValueError()
    return rows

def compare(zone,src,dst):
    from dns_mirror import plan
    pending,review=plan(zone,src,dst)
    return escape('نیازمند همگام‌سازی '+str(len(pending))+' · بررسی دستی '+(', '.join(review) or 'ندارد'))

def task(pair):
    zone,provider=pair
    keypath=ROOT/provider
    if provider=='cf' and zone==ZONES[0]:keypath=Path('/etc/path-web/cf')
    if not keypath.exists():return None,'کلید ثبت نشده'
    try:
        rows=read(zone,provider,keypath.read_text().strip())
        if provider=='cf' and (scheduled() or not (ROOT/'daily').exists()):
            path=ROOT/(zone+'-'+time.strftime('%Y%m%d',time.gmtime())+'.json')
            if not path.exists():save(path,json.dumps(rows))
            for old in sorted(ROOT.glob(zone+'-????????.json'))[:-30]:old.unlink()
        return rows,str(len(rows))+' رکورد'
    except Exception:return None,'بررسی ناموفق؛ دسترسی، دامنه و اتصال را بررسی کنید'

def scan():
    with ThreadPoolExecutor(max_workers=6) as pool:
        results=list(pool.map(task,[(z,p) for z in ZONES for p in ('cf','ar')]))
    cards=[]
    for i,z in enumerate(ZONES):
        (src,a),(dst,b)=results[i*2:i*2+2]
        detail='مقایسه ممکن نیست'
        if src is not None and dst is not None:
            try:detail=compare(z,src,dst)
            except Exception:detail='ساختار رکورد نیازمند بررسی است'
        cards.append(f'<section><b>{z}</b><br>Cloudflare · {a}<br>آروان · {b}<br><small>{detail}</small></section>')
    save(ROOT/'report',time.strftime('%Y-%m-%d %H:%M UTC',time.gmtime())+''.join(cards))

def render(panel, data, legacy):
    if data is not None:
        if not LOCK.acquire(False):return panel.page('بررسی در جریان است.')
        try:
            if data.get('action')==['save']:
                if not legacy.verify_password(data.get('password',[''])[0]):return panel.send_error(403)
                for p in ('cf','ar'):
                    key=data.get(p,[''])[0].strip()
                    if key.lower().startswith('apikey '):key=key[7:]
                    if not key:continue
                    if not key.isascii() or not key.isprintable() or ' ' in key or not 12<=len(key)<=512:return panel.send_error(400)
                    try:read(ZONES[0 if p=='ar' else 1],p,key)
                    except Exception:return panel.page('اعتبارسنجی کلید ناموفق بود. دسترسی دامنه را بررسی کنید.')
                    save(ROOT/p,key)
                for option in ('mirror','notify'):
                    save(ROOT/option,'1' if option in data else '0')
                save(ROOT/'daily','1' if 'daily' in data else '0')
            scan()
        finally:LOCK.release()
        panel.send_response(303);panel.send_header('Location','/path/dns');panel.end_headers()
        return
    checked='checked' if scheduled() else ''
    report=(ROOT/'report').read_text() if (ROOT/'report').exists() else 'هنوز بررسی نشده'
    panel.page(f"""<h3>پشتیبان DNS · کلادفلر به آروان</h3>
    <p>هر ۱۵ دقیقه رکوردهای A تک‌آدرسی در آروان بررسی می‌شوند. حذف، خاموش کردن پروکسی و تغییر نیم‌سرور خودکار نیست. کلادفلر فقط خوانده می‌شود.</p>
    <form method=post action="/path/dns"><button name=action value=scan>بررسی و بکاپ امروز</button></form>
    {report}
    <section><h3>تنظیمات پشتیبان</h3>
    <form method=post action="/path/dns" autocomplete=off>
    <label><input style="width:auto" type=checkbox name=daily {checked}> بررسی و بکاپ روزانه روی مستر</label>
    <label><input style="width:auto" type=checkbox name=mirror {'checked' if enabled('mirror') else ''}> همگام‌سازی خودکار در آروان</label><br>
    <label><input style="width:auto" type=checkbox name=notify {'checked' if enabled('notify') else ''}> اعلان مغایرت به مالک در ربات شاهراه</label>
    <p>اولین نسخه موفق هر روز، حداکثر ۳۰ نسخه برای هر دامنه. فیلد خالی کلید قبلی را حفظ می‌کند.</p>
    کلید مدیریت DNS آروان (ابتدا {ZONES[0]})<input type=password name=ar autocomplete=new-password>
    توکن خواندن کلادفلر برای دو دامنه دیگر (ابتدا {ZONES[1]})<input type=password name=cf autocomplete=new-password>
    رمز پنل مسیر<input type=password name=password required>
    <button name=action value=save>اعتبارسنجی و ذخیره</button></form></section>""")

def enabled(key):
    return (ROOT/key).exists() and (ROOT/key).read_text()=='1'

def scheduled():
    return (ROOT/'daily').exists() and (ROOT/'daily').read_text()=='1'

if __name__=='__main__' and scheduled():scan()
