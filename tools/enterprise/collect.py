#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify and independently retain one device's signed stream. Consume a full
snapshot on stdin and emit a signed checkpoint only after committing it."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys

from broker import (Ed25519PrivateKey, Ed25519PublicKey, ZERO, digest, encode,
                    read_secret, require, sign, validate_event, verify)


def collect(home, lines):
    require(home.is_absolute() and home.lstat().st_mode & 0o077 == 0 and home.is_dir())
    signer = Ed25519PrivateKey.from_private_bytes(read_secret(home / "collector.key"))
    public = Ed25519PublicKey.from_public_bytes((home / "broker.pub").read_bytes())
    require(signer.public_key().public_bytes_raw() != public.public_bytes_raw())
    db = sqlite3.connect(home / "collected.sqlite")
    try:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, head TEXT, record BLOB)")
        with db:
            db.execute("BEGIN IMMEDIATE")
            last, = db.execute("SELECT COUNT(*) FROM events").fetchone()
            head, seq = ZERO, 0
            for line in lines:
                require(len(line) <= 16384)
                raw = line.rstrip(b"\n")
                row = verify(public, json.loads(raw))
                validate_event(row)
                require(row["seq"] == seq + 1 and row["prev"] == head)
                head, seq = digest(raw), seq + 1
                if seq <= last:
                    require(db.execute("SELECT head,record FROM events WHERE seq=?", (seq,)).fetchone()
                            == (head, raw))
                else:
                    db.execute("INSERT INTO events VALUES(?,?,?)", (seq, head, raw))
            require(seq >= last and seq > 0)
        return sign(signer, {"seq": seq, "head": head})
    finally:
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("home", type=Path)
    os.umask(0o077)
    print(encode(collect(parser.parse_args().home, sys.stdin.buffer)).decode())
