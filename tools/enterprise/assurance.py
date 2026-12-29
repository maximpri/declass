#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the integrity and scope of an external assessment packet.
The result concerns signed evidence only. It grants no permission to run Declass.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import time

from broker import Ed25519PublicKey, digest, encode, ishex, require, verify

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / "docs/enterprise-controls.json"


def select(catalog, stage):
    require(catalog["schema"] == 1 and stage in catalog["requires"])
    selected, seen = set(), set()

    def add(name, path):
        require(name not in path)
        for dependency in catalog["requires"][name]:
            add(dependency, path | {name})
        selected.add(name)

    add(stage, set())
    rows = []
    for row in catalog["controls"]:
        code = row["id"]
        require(re.fullmatch("[A-Z_]+", code) and code not in seen)
        seen.add(code)
        require(row["stage"] in catalog["requires"] and row["reviewer"] and row["evidence"])
        if row["stage"] in selected:
            rows.append(row)
    require({r["stage"] for r in rows} == selected)
    return rows


def pins(trust, expected):
    require(trust["catalog_sha256"] == expected)
    require(ishex(trust["scope_sha256"]) and ishex(trust["binary_sha256"]))
    keys = trust["reviewers"]
    require(keys and all(ishex(v) for v in keys.values()))
    require(len(set(keys.values())) == len(keys))
    return {k: trust[k] for k in ("catalog_sha256", "scope_sha256", "binary_sha256")}


def fingerprint(path):
    metadata = path.lstat()
    require(stat.S_ISREG(metadata.st_mode) and metadata.st_size > 0)
    h = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def statement(row, packet, context, issued, expires):
    require(type(issued) is int and type(expires) is int and 0 < issued < expires)
    return dict(context, purpose="declass-evidence-v1", control=row["id"],
                stage=row["stage"], reviewer=row["reviewer"], issued=issued, expires=expires,
                evidence_sha256=fingerprint(packet / (row["id"] + ".bin")), decision="accepted")


def assess(stage, packet=None, trust=None, now=None):
    raw = CATALOG.read_bytes()
    rows = select(json.loads(raw), stage)
    require((packet is None) == (trust is None))
    now = int(time.time()) if now is None else now
    context = pins(trust, digest(raw)) if trust else None
    missing, rejected, verified = [], [], []
    for row in rows:
        code = row["id"]
        if packet is None or not (packet / (code + ".json")).exists():
            missing.append(code)
            continue
        try:
            key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust["reviewers"][row["reviewer"]]))
            path = packet / (code + ".json")
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 8192)
            signed = json.loads(path.read_bytes())
            body = verify(key, signed)
            expected = statement(row, packet, context, body["issued"], body["expires"])
            require(body["issued"] <= now < body["expires"] and encode(expected) == signed["body"].encode())
        except Exception:
            rejected.append(code)
        else:
            verified.append(code)
    return dict(schema=1, stage=stage, catalog_sha256=digest(raw), missing=missing,
                rejected=rejected, verified=verified, evidence_complete=not (missing or rejected),
                scope="packet_integrity_only")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=list(json.loads(CATALOG.read_bytes())["requires"]))
    parser.add_argument("--trust", type=Path, help="independently approved inventory and reviewer keys")
    parser.add_argument("--packet", type=Path, help="external evidence directory")
    parser.add_argument("--statement", help="emit one unsigned canonical statement for offline review")
    parser.add_argument("--expires", type=int, help="Unix seconds for the unsigned statement")
    args = parser.parse_args()
    trust = json.loads(args.trust.read_bytes()) if args.trust else None
    if args.statement:
        raw = CATALOG.read_bytes()
        context = pins(trust, digest(raw))
        row = next(r for r in select(json.loads(raw), args.stage) if r["id"] == args.statement)
        sys.stdout.buffer.write(encode(statement(row, args.packet, context, int(time.time()), args.expires)))
        return 0
    require(args.expires is None)
    report = assess(args.stage, args.packet, trust)
    print(json.dumps(report, indent=2))
    return 0 if report["evidence_complete"] else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit("Invalid catalog, trust inventory or assessment packet")
