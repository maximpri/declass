#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a fresh scan against an independently retained event and CI inventory."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys
import time

from broker import BINDINGS, Ed25519PublicKey, digest, ishex, require, validate, verify


def check(home, item, inventory, commit, now):
    require(ishex(commit, 40) or ishex(commit))
    require(item["kind"] == "declass_enterprise_receipt" and item["schema_version"] == 1)
    public = Ed25519PublicKey.from_public_bytes((home / "broker.pub").read_bytes())
    receipt = verify(public, item["receipt"])
    require(receipt["schema"] == 1 and "key" not in receipt)
    data, actor = receipt["data"], receipt["principal"]
    require(data["operation"] == "scan" and data["event"] == "close" and data["result"] == 0)
    require(data["time"] <= now < receipt["expires"] <= data["time"] + 900)
    require(actor == inventory["principal"] and actor["role"] in ("reviewer", "workload"))
    require(all(data[k] == inventory[k] for k in (*BINDINGS, "workspace_sha256")))
    summary = data["summary"]
    require(summary["commit"] == commit and summary["rules_revision"] == inventory["rules_revision"])
    db = sqlite3.connect((home / "collected.sqlite").resolve().as_uri() + "?mode=ro", uri=True)
    try:
        row = db.execute("SELECT head,record FROM events WHERE seq=?", (data["seq"],)).fetchone()
        require(row is not None and row[0] == digest(row[1]) == receipt["head"])
        event = verify(public, json.loads(row[1]))
        req = event["request"]
        validate(req)
        require(event["seq"] == data["seq"] and event["principal"] == actor)
        require(event["time"] == data["time"] and req["value"] == data["result"])
        require(all(req[k] == data[k] for k in (
            *BINDINGS, "operation", "session", "event", "summary", "workspace_sha256")))
        return {"schema": 1, "verified_scan": True, "commit": commit, "head": receipt["head"]}
    finally:
        db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("collector", type=Path)
    parser.add_argument("inventory", type=Path, help="approved scope from protected CI configuration")
    parser.add_argument("commit", help="expected immutable revision from trusted CI")
    args = parser.parse_args()
    try:
        print(json.dumps(check(args.collector, json.loads(sys.stdin.buffer.read(65536)),
                               json.loads(args.inventory.read_bytes()), args.commit, int(time.time()))))
    except Exception:
        sys.exit("Scan receipt rejected")
