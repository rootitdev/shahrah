"""Queue owner-only DNS alerts. A failed read cannot clear a known discrepancy."""
import hashlib
import json
import os
import sqlite3
import stat
import tempfile
import time
from pathlib import Path

RESULT = Path('/var/lib/path-dns/sync-result')
STATE = Path('/var/lib/path-notify/last')
ERROR = 'خطا در خواندن یا بررسی رکوردها'


def changes(previous, msg, now):
    current = {}
    for line in msg.splitlines():
        zone, sep, note = line.partition(' · ')
        if not sep or not zone or not note:
            raise ValueError('Malformed DNS result')
        current[zone] = note
    legacy = bool(previous and not previous.startswith('{'))
    old = json.loads(previous) if previous and not legacy else {}
    if legacy and hashlib.sha256(msg.encode()).hexdigest() == previous:
        old = {z: dict(note=n, sent=now) for z, n in current.items() if n != ERROR}
    alerts, new = [], {}
    for zone in sorted(current.keys() | old.keys()):
        entry = old.get(zone, {})
        note = current.get(zone, '')
        if note == ERROR:
            failures = entry.get('failures', 0) + 1
            if failures == 2 or (failures > 2 and now - entry.get('warned', 0) >= 86400):
                alerts.append(zone + ' · چند بررسی پیاپی ناموفق بود. وضعیت همگام‌سازی نامشخص است.')
                entry['warned'] = now
            new[zone] = dict(entry, failures=failures)
            continue
        prior = entry.get('note', '')
        sent = entry.get('sent', 0)
        manual = note.startswith('بررسی دستی ')
        if note and (note != prior or (not manual and now - sent >= 86400)):
            alerts.append(zone + ' · ' + note)
            sent = now
        elif prior and not note:
            alerts.append(zone + ' · مغایرت قبلی برطرف شد.')
        elif entry.get('warned'):
            alerts.append(zone + ' · خواندن رکوردها دوباره امکان‌پذیر است.' +
                          (' مغایرت قبلی همچنان برقرار است.' if note else ''))
        if note:
            new[zone] = dict(note=note, sent=sent)
    return json.dumps(new, ensure_ascii=False), alerts


def main():
    if RESULT.with_name('notify').read_text() != '1':
        return
    fd = os.open(RESULT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError()
        msg = f.read(3000)
    previous = STATE.read_text() if STATE.exists() else ''
    data, alerts = changes(previous, msg, time.time())
    if alerts:
        with sqlite3.connect('file:/var/lib/settle-web/manager.db?mode=rw', uri=True, timeout=5) as db:
            body = '🔔 پایش DNS شاهراه | کلادفلر به آروان\n' + '\n'.join(alerts)
            q = db.execute("INSERT INTO queue(aid,chat,body) SELECT 0,chat,? FROM bindings "
                           "WHERE aid=0 AND identity='owner' AND chat>0", (body,))
            if q.rowcount != 1:
                raise RuntimeError('owner not linked')
        print('owner alert queued')
    if previous != data:
        with tempfile.NamedTemporaryFile(dir=STATE.parent, delete=False) as tmp:
            tmp.write(data.encode())
        os.replace(tmp.name, STATE)


if __name__ == '__main__':
    main()
