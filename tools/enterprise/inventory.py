#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Inventory enterprise tools and the test interpreter without collecting host identifiers."""
import json
import platform
import sqlite3
import ssl

import cryptography
import jwt

from assurance import ROOT, fingerprint

FILES = (
    "archive.py", "assurance.py", "broker.py", "collect.py", "inventory.py", "monitor.py",
    "receipt.py", "stage.py", "requirements.txt", "check.sh", "smoke.py", "test_assurance.py",
    "test_broker.py",
)


def inventory():
    paths = ["docs/enterprise-controls.json"] + ["tools/enterprise/" + name for name in FILES]
    return {
        "schema": 1,
        "scope": "customer_tools_and_test_environment",
        "sha256": {name: fingerprint(ROOT / name) for name in paths},
        "tested_versions": {
            "python": platform.python_version(),
            "sqlite": sqlite3.sqlite_version,
            "ssl": ssl.OPENSSL_VERSION,
            "PyJWT": jwt.__version__,
            "cryptography": cryptography.__version__,
        },
    }


if __name__ == "__main__":
    print(json.dumps(inventory(), indent=2, sort_keys=True))
