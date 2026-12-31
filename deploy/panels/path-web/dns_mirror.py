"""Mirror single-address A records only. Never delete or change authority."""
import collections, fcntl, ipaddress, json, re, time
from urllib.request import build_opener, HTTPRedirectHandler, Request
import standby_dns as s

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None

def plan(zone, src, dst):
    groups = collections.defaultdict(list)
    existing = collections.defaultdict(list)
    for r in src:
        fq = r['name'].lower().rstrip('.')
        if fq != zone and not fq.endswith('.'+zone):
            raise ValueError()
        groups['@' if fq == zone else fq[:-len(zone)-1]].append(r)
    for r in dst:
        if r['type'].lower() not in ('ns','soa'):
            existing[r['name'].lower()].append(r)
    changes, review = {}, []
    for name, rows in groups.items():
        prev = existing.pop(name, [])
        r = rows[0]
        if (len(rows)!=1 or r['type']!='A' or len(prev)>1 or
                not re.fullmatch(r'@|[a-z0-9_.-]+',name) or
                type(r['proxied']) is not bool):
            review.append(name)
            continue
        ip = str(ipaddress.IPv4Address(r['content']))
        ttl = 300 if r['ttl']==1 else int(r['ttl'])
        data = dict(name=name,type='a',value=[dict(ip=ip,weight=100)],ttl=ttl,cloud=r['proxied'])
        rid = ''
        if prev:
            old = prev[0]
            if old['type'].lower()!='a' or len(old['value'])!=1 or old.get('is_protected'):
                review.append(name)
                continue
            if (old['value'][0]['ip'],old['cloud'],old['ttl'])==(ip,r['proxied'],ttl):
                continue
            if old['cloud'] and not r['proxied']:
                review.append(name)
                continue
            rid = old['id']
            if not re.fullmatch('[a-zA-Z0-9-]+',rid):
                raise ValueError()
        changes[name]=(rid,data)
    return changes,sorted(review+list(existing))

def apply(zone,rid,data):
    if zone not in s.ZONES: raise ValueError()
    url='https://napi.arvancloud.ir/cdn/4.0/domains/'+zone+'/dns-records'
    headers={'Authorization':'Apikey '+(s.ROOT/'ar').read_text().strip(),'Content-Type':'application/json'}
    req=Request(url+('/'+rid if rid else ''), json.dumps(data).encode(),headers,method='PUT' if rid else 'POST')
    with build_opener(NoRedirect).open(req,timeout=12) as res:
        if res.status not in (200,201,204): raise ValueError()

def records(zone, provider):
    rows, _ = s.task((zone, provider))
    if rows is None:
        print(zone, provider, 'read failed, retrying')
        time.sleep(1)
        rows, _ = s.task((zone, provider))
    if rows is None or (provider == 'cf' and not rows):
        raise ValueError('incomplete inventory')
    return rows

def run(zone):
    src=records(zone,'cf')
    dst=records(zone,'ar')
    changes,review=plan(zone,src,dst)
    if changes and s.enabled('mirror'):
        path=s.ROOT/('before-'+zone+'-'+str(time.time_ns())+'.json')
        s.save(path,json.dumps(dict(source=src,backup=dst)))
        for file in sorted(s.ROOT.glob('before-'+zone+'-*.json'))[:-30]: file.unlink()
        for rid,data in changes.values():
            try: apply(zone,rid,data)
            except Exception as exc: print(zone,'write',getattr(exc,'code',type(exc).__name__))
        dst=records(zone,'ar')
    pending,review=plan(zone,src,dst)
    print(zone,'source',len(src),'attempted',len(changes),'pending',len(pending),'review',len(review))
    notes=[]
    if changes.keys()-pending.keys():
        notes.append('اصلاح شد '+', '.join(sorted(changes.keys()-pending.keys())))
    if pending: notes.append('همگام نشد '+', '.join(sorted(pending)))
    if review: notes.append('بررسی دستی '+', '.join(review))
    return ' | '.join(notes)

if __name__=='__main__':
    with (s.ROOT/'sync.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        messages=[]
        for zone in s.ZONES:
            try: note=run(zone)
            except Exception as e:
                print(zone,type(e).__name__)
                note='خطا در خواندن یا بررسی رکوردها'
            if note: messages.append(zone+' · '+note)
        s.save(s.ROOT/'sync-result', '\n'.join(messages)[:3000])
        s.scan()
