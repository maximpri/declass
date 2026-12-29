#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline custodian check of one sealed DCE1 archive. No extraction or key output."""
import argparse
import json
from pathlib import Path
import sqlite3
import stat
import sys

from broker import AESGCM, ishex, read_secret, require


def frames(stream, session, key):
    require(stream.read(4) == b"DCE1" and ishex(session, 32))
    cipher = AESGCM(key)
    counter = 0
    while True:
        header = stream.read(8)
        require(len(header) == 8)
        size = int.from_bytes(header, "big")
        require(16 <= size <= 129 * 1024 * 1024)
        data = stream.read(size)
        require(len(data) == size)
        plain = cipher.decrypt(counter.to_bytes(12, "big"), data, session.encode())
        if not plain:
            require(stream.read(1) == b"")
            return
        length = int.from_bytes(plain[:4], "big")
        require(0 < length <= len(plain)-4)
        path = plain[4:4+length].decode()
        require(all(p not in ("", ".", "..") for p in path.split("/")))
        counter += 1
        yield plain[4+length:]


def inspect(home, archive):
    require(home.is_absolute() and home.is_dir() and home.lstat().st_mode & 0o077 == 0)
    meta = archive.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_mode & 0o077 == 0)
    session = archive.stem
    require(ishex(session, 32) and archive.suffix == ".dce")
    db = sqlite3.connect((home / "ledger.sqlite").resolve().as_uri() + "?mode=ro", uri=True)
    try:
        record = db.execute("""SELECT wrapped_key FROM sessions
            WHERE id=? AND operation='run' AND closed IS NOT NULL""", (session,)).fetchone()
        require(record is not None and record[0] is not None)
        wrapped = record[0]
        key = AESGCM(read_secret(home / "wrapping.key")).decrypt(
            wrapped[:12], wrapped[12:], session.encode())
        with archive.open("rb") as source:
            return sum(1 for _ in frames(source, session, key))
    finally:
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("home", type=Path)
    parser.add_argument("archive", type=Path, help="restricted offline copy named SESSION.dce")
    opts = parser.parse_args()
    try:
        print(json.dumps({"schema": 1, "frames_verified": inspect(opts.home, opts.archive)}))
    except Exception:
        sys.exit("Archive check failed")
