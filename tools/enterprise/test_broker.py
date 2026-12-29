# SPDX-License-Identifier: GPL-3.0-or-later
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
import unittest

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from broker import BINDINGS, Broker, digest, encode, verify
from collect import collect
from monitor import monitor
from receipt import check
from smoke import setup


class Customer(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.home, self.ws, self.destination = (root / n for n in ("broker", "work", "collector"))
        for folder in (self.home, self.ws, self.destination):
            folder.mkdir()
        binary = root / "inference-ca.pem"
        binary.write_bytes(b"fixture")
        self.device, self.public = setup(binary, root, self.home, self.ws, 10001)
        self.uid = os.getuid()
        self.grant = self.device["users"][str(self.uid)]
        signer = Ed25519PrivateKey.generate()
        (self.destination / "collector.key").write_bytes(signer.private_bytes_raw())
        (self.destination / "broker.pub").write_bytes(self.public.public_bytes_raw())
        (self.home / "collector.pub").write_bytes(signer.public_key().public_bytes_raw())
        (self.destination / "collector.pub").write_bytes(signer.public_key().public_bytes_raw())
        self.broker = Broker(self.home)
        self.addCleanup(self.broker.db.close)
        self.sid = secrets.token_hex(16)

    def update(self, role=None):
        if role:
            self.grant["role"] = role
        (self.home / "device.json").write_bytes(encode(self.device))

    def raw(self, op="identity", event="open", **changes):
        req = dict(operation=op, event=event, schema=1, session=self.sid, value=0, summary=None,
                   nonce=secrets.token_hex(16), workspace_sha256=digest(os.fsencode(self.ws)))
        req.update({k: self.device[k] for k in BINDINGS})
        req.update(changes)
        return encode(req)

    def send(self, *args, **changes):
        return verify(self.public, self.broker.handle(self.uid, self.raw(*args, **changes)))

    def records(self):
        return [r for r, in self.broker.db.execute("SELECT record FROM ledger ORDER BY seq")]

    def test_invalid_claims_or_policy_deny_before_session(self):
        for k, value in (("issuer", "other"), ("audience", "other"), ("device", "other"),
                         ("issuer", None), ("audience", None), ("revoked", None),
                         ("mfa_acr", "other"), ("enabled", False), ("encrypted_workspace", False),
                         ("isolated_model", False), ("posture_until", 1), ("revoked", ["synthetic"])):
            original = self.device[k]
            self.device[k] = value
            self.update()
            with self.subTest(k=k), self.assertRaises((ValueError, jwt.InvalidTokenError)):
                self.send("run")
            self.device[k] = original
        self.update("workload")
        with self.assertRaises(ValueError):
            self.send("scan")
        self.grant["subject"] = "another"
        self.update("developer")
        with self.assertRaises(ValueError):
            self.send()
        self.grant["subject"] = "opaque-subject"
        self.update()
        token = self.home / f"{self.uid}.jwt"
        token.chmod(0o644)
        with self.assertRaises(ValueError):
            self.send()
        token.chmod(0o600)
        token.write_bytes(b"invalid")
        with self.assertRaises(jwt.InvalidTokenError):
            self.send()
        self.assertEqual(self.records(), [])

    def test_workspace_drift_role_separation_and_replay(self):
        for field in (*BINDINGS, "workspace_sha256"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.send("run", **{field: "0" * 64})
        for operation in ("expire", "apply", "verify", "evidence", "unknown"):
            with self.assertRaises(ValueError):
                self.send(operation)
        request = self.raw()
        self.broker.handle(self.uid, request)
        with self.assertRaises(sqlite3.IntegrityError):
            self.broker.handle(self.uid, request)
        self.send("run")
        self.device["model_sha256"] = "b" * 64
        self.update()
        with self.assertRaises(ValueError):
            self.send("run", "approval")
        with self.assertRaises(ValueError):
            self.send("run", "approval", body="should-not-be-retained")
        self.assertEqual(len(self.records()), 2)

    def test_retention_preserves_holds_deletes_keys_and_retries_files(self):
        key = self.send("run")["key"]
        self.send("run", "close")
        self.update("records")
        self.send("hold")
        with self.assertRaises(ValueError):
            self.send("expire")
        self.assertEqual(self.send("retention")["data"]["held"], 1)
        self.send("release")
        self.send("expire")
        self.assertEqual(self.send("retention")["data"]["expired"], [self.sid])
        for _ in range(2):
            batch = secrets.token_hex(16)
            self.assertEqual(self.send("apply", session=batch)["data"]["expired"], [self.sid])
        self.send("apply", "close", session=batch, value=1)
        self.assertEqual(self.broker.db.execute("SELECT COUNT(*) FROM pending_delete").fetchone(), (0,))
        self.assertIsNone(self.broker.db.execute(
            "SELECT wrapped_key FROM sessions WHERE id=?", (self.sid,)).fetchone()[0])
        self.assertNotIn(key.encode(), b"".join(self.records()))
        self.assertEqual(self.broker.verify_ledger()[0], len(self.records()))

    def test_independent_collection_detects_reordering_truncation_and_tampering(self):
        self.send()
        self.send()
        rows = self.records()
        now = int(time.time()) + 901
        self.assertEqual(self.broker.check_collection(now), (2, False))
        with self.assertRaises(ValueError):
            collect(self.destination, reversed(rows))
        ack = collect(self.destination, rows)
        (self.home / "collection.json").write_bytes(encode(ack))
        self.assertEqual(self.broker.check_collection(now), (0, True))
        (self.home / "collection.json").unlink()
        with self.assertRaises(ValueError):
            self.broker.check_collection(now)
        (self.home / "collection.json").write_bytes(encode(ack))
        self.assertEqual(ack, collect(self.destination, rows))
        with self.assertRaises(ValueError):
            collect(self.destination, rows[:1])
        tampered = json.loads(rows[0])
        tampered["body"] += " "
        with self.assertRaises(InvalidSignature):
            collect(self.destination, [encode(tampered), rows[1]])
        with self.broker.db:
            self.broker.db.execute("DELETE FROM ledger WHERE seq=2")
        with self.assertRaises(ValueError):
            self.send()
        with self.assertRaises(ValueError):
            self.broker.check_collection(now)

    def test_no_unsigned_or_uncollected_promotion(self):
        self.update("reviewer")
        opened = self.send("scan")
        summary = dict(commit="a"*40, files=2, rules_revision=3, incomplete=False,
                       excluded_directories=0, confirmed_high=0, blocked=False)
        with self.assertRaises(ValueError):
            self.send("scan", "close", summary=summary)
        self.send("scan", "scan_done")
        for invalid in (dict(incomplete=True), dict(files=0), dict(confirmed_high=1),
                        dict(excluded_directories=1), dict(path="forbidden")):
            with self.assertRaises(ValueError):
                self.send("scan", "close", summary=dict(summary, **invalid))
        signed = self.broker.handle(self.uid, self.raw("scan", "close", summary=summary))
        item = dict(schema_version=1, kind="declass_enterprise_receipt", receipt=signed)
        inventory = dict(opened["data"], rules_revision=3, principal=opened["principal"])
        now = int(time.time())
        with self.assertRaises(sqlite3.OperationalError):
            check(self.destination, item, inventory, summary["commit"], now)
        collect(self.destination, self.records())
        self.assertTrue(check(self.destination, item, inventory, summary["commit"], now)["verified_scan"])
        for revision, stamp, cfg in [("b"*40, now, inventory), ("a"*40, now+901, inventory),
                                     ("a"*40, now, dict(inventory, rules_revision=4))]:
            with self.assertRaises(ValueError):
                check(self.destination, item, cfg, revision, stamp)
        signed["body"] += " "
        with self.assertRaises(InvalidSignature):
            check(self.destination, item, inventory, "a"*40, now)

    def test_monitor_alerts_on_stalled_runs_and_inconsistent_checkpoints(self):
        self.send("run")
        self.broker.denied()
        first = collect(self.destination, self.records())
        now = int(time.time())
        report = monitor(self.destination, first, now+901, 900)
        self.assertEqual(report["stalled"], 1)
        self.assertEqual(report["denied"], 1)
        self.assertNotIn(self.sid, str(report))
        self.assertNotIn(self.grant["actor"], str(report))
        self.send("run", "close", value=1)
        latest = collect(self.destination, self.records())
        with self.assertRaises(ValueError):
            monitor(self.destination, first, now+901, 900)
        report = monitor(self.destination, latest, now+901, 900)
        self.assertEqual(report["failed_operations"], 1)
        self.assertEqual(report["stalled"], 0)
