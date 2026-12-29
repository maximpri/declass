#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")/../.."
export PYTHONDONTWRITEBYTECODE=1
python3 -m unittest discover -s tools/enterprise -p 'test_*.py'
harness="$(cargo test --locked -p declass-cli --lib --no-run --message-format=json | python3 -c '
import json,sys
programs = [r["executable"] for r in map(json.loads,sys.stdin) if r.get("executable") and r["target"]["name"]=="declass_cli"]
if len(programs)!=1: raise SystemExit("Expected exactly one CLI test binary")
print(programs[0])')"
python3 tools/enterprise/smoke.py "$harness"
