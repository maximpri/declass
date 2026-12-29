#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare public enrollment pins or a disabled broker template, offline.
Use only after independent signature and inventory verification.
Writes to stdout only. No key generation, installation or activation.
"""
import argparse
import json
import os
from pathlib import Path
import sys

from assurance import fingerprint
from broker import digest, require


def pins_for(bundle, binary, broker_key):
    require(len(broker_key) == 32)
    result = {k + "_sha256": fingerprint(bundle / name) for k, name in (
        ("policy", "policy.toml"), ("trust", "trust.toml"), ("owner", "owner.toml"),
        ("model_ca", "inference-ca.pem"))}
    return dict(result, binary_sha256=fingerprint(binary), broker_public_key=broker_key.hex())


def enrollment(pins):
    return "schema = 1\n" + "".join(f'{k} = "{v}"\n' for k, v in pins.items())


def device_template(pins, uid, workspace):
    require(uid > 0 and workspace.is_dir())
    workspace_hash = digest(os.fsencode(workspace.resolve(strict=True)))
    grant = dict(role="developer", subject="", actor="", enabled=False, workspaces=[workspace_hash])
    return dict(pins, organization="", device="", enabled=False, encrypted_workspace=False,
                isolated_model=False, runtime_sha256="", model_sha256="", posture_until=0,
                issuer="", audience="", mfa_acr="", workload_acr="", revoked=[], users={str(uid): grant})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", choices=["enrollment", "device"])
    parser.add_argument("bundle", type=Path)
    parser.add_argument("binary", type=Path)
    parser.add_argument("broker_public_key", type=Path, help="raw Ed25519 public key, 32 bytes")
    parser.add_argument("--uid", type=int)
    parser.add_argument("--workspace", type=Path)
    args = parser.parse_args()
    try:
        values = pins_for(args.bundle, args.binary, args.broker_public_key.read_bytes())
        if args.output == "enrollment":
            print(enrollment(values), end="")
        else:
            print(json.dumps(device_template(values, args.uid, args.workspace), indent=2))
    except Exception:
        sys.exit("Invalid staging input")
