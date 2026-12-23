"""Mirror a single Xray log. Only the local mirror is rotated."""
import hashlib
import json
import os
import shlex
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

LIMIT = 128 * 1024 * 1024
REMOTE = r"""
import hashlib, os, sys
path, fingerprint, length = sys.argv[1:]
length = int(length)
with open(path, 'rb') as f:
    size = os.fstat(f.fileno()).st_size
    start = max(0, size - 16*1024*1024)
    f.seek(start)
    data = f.read(size-start)
    offset = size
    if length:
        # Match only complete line boundaries, newest first.
        end = data.rfind(b'\n')
        while end >= length-1:
            block = data[end+1-length:end+1]
            if hashlib.sha256(block).hexdigest() == fingerprint:
                offset = start + end + 1
                break
            end = data.rfind(b'\n', 0, end)
        else:
            print("mirror gap: no matching position in recovery window", file=sys.stderr)
os.execvp("tail", ["tail","-F","-c","+"+str(offset+1),"--",path])
"""


def fingerprint(path):
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size
        f.seek(max(0, size-512))
        data = f.read()
    return hashlib.sha256(data).hexdigest(), len(data)


def consumed(path):
    try:
        db = sqlite3.connect((path.parent / "watch.db").as_uri()+"?mode=ro", uri=True, timeout=1)
        try:
            row = db.execute("SELECT v FROM meta WHERE k=?", ("tail:"+str(path),)).fetchone()
        finally:
            db.close()
        st = path.stat()
        return row and json.loads(row[0])[:2] == [st.st_ino, st.st_size]
    except (sqlite3.Error, ValueError, OSError):
        return False


def mirror(path, stream):
    archive = path.with_suffix(".log.1")
    buf = b""
    check = 0
    while True:
        chunk = stream.read1(65536)
        if not chunk:
            return
        buf += chunk
        end = buf.rfind(b"\n")+1
        if not end:
            if len(buf) > 1024*1024:
                raise ValueError("Oversized log line")
            continue
        if time.monotonic() >= check:
            if archive.exists() and time.time()-archive.stat().st_mtime > 172800:
                archive.unlink()
            if path.stat().st_size >= LIMIT and consumed(path):
                path.replace(archive)
            check = time.monotonic()+30
        with path.open("ab") as out:
            out.write(buf[:end])
        buf = buf[end:]


if __name__ == "__main__":
    os.umask(0o077)
    dest = Path(sys.argv[1])
    if not dest.exists():
        dest.touch()
    dest.chmod(0o600)
    digest, length = fingerprint(dest)
    command = shlex.join(["python3","-c",REMOTE,sys.argv[2],digest,str(length)])
    with subprocess.Popen([*sys.argv[3:],command], stdout=subprocess.PIPE) as proc:
        try:
            mirror(dest, proc.stdout)
        finally:
            proc.terminate()
