#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a collected snapshot against a separately retained signed checkpoint.
Output is a local, count-only report. No transport or hosted endpoint.
"""
import argparse
import json
from pathlib import Path
import sqlite3
import sys
import time

from broker import Ed25519PublicKey, ZERO, digest, require, validate_event, verify

TRACKED = {"run", "scan", "apply", "doctor"}


def monitor(home, checkpoint, now, idle_limit):
    require(type(idle_limit) is int and idle_limit > 0)
    public = Ed25519PublicKey.from_public_bytes((home / "broker.pub").read_bytes())
    collector = Ed25519PublicKey.from_public_bytes((home / "collector.pub").read_bytes())
    require(public.public_bytes_raw() != collector.public_bytes_raw())
    expected = verify(collector, checkpoint)
    db = sqlite3.connect((home / "collected.sqlite").resolve().as_uri() + "?mode=ro", uri=True)
    seq, head, latest = 0, ZERO, 0
    active = {}
    closed = set()
    denied = blocked = failures = 0
    try:
        for index, saved, raw in db.execute("SELECT seq,head,record FROM events ORDER BY seq"):
            event = verify(public, json.loads(raw))
            validate_event(event)
            require(index == seq+1 == event["seq"] and event["prev"] == head)
            require(saved == digest(raw) and latest <= event["time"] <= now)
            seq, head, latest = index, saved, event["time"]
            req = event["request"]
            kind = req["event"]
            if kind == "denied":
                denied += 1
                continue
            op = req["operation"]
            if op not in TRACKED:
                continue
            sid = req["session"]
            identity = (op, req["workspace_sha256"], event["principal"])
            if kind == "open":
                require(sid not in active and sid not in closed)
            else:
                require(sid in active and active[sid][0] == identity)
            if kind == "close":
                del active[sid]
                closed.add(sid)
                if op == "scan" and req["value"] == 2:
                    blocked += 1
                elif op != "apply" and req["value"] != 0:
                    failures += 1
            else:
                active[sid] = identity, latest
        require(seq and expected == {"seq": seq, "head": head})
    finally:
        db.close()
    stalled = sum(now - stamp >= idle_limit for _, stamp in active.values())
    return dict(schema=1, chain_verified=True, events=seq, completed=len(closed),
                open_sessions=len(active), stalled=stalled, denied=denied,
                blocked_scans=blocked, failed_operations=failures)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("home", type=Path)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("--idle-limit", type=int, default=900, help="unfinished operation threshold in seconds")
    opts = parser.parse_args()
    try:
        report = monitor(opts.home, json.loads(opts.checkpoint.read_bytes()),
                         int(time.time()), opts.idle_limit)
        print(json.dumps(report))
        sys.exit(2 if report["stalled"] else 0)
    except Exception:
        sys.exit("Evidence reconciliation failed")
