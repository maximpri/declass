# SPDX-License-Identifier: GPL-3.0-or-later
import json
from pathlib import Path
import tempfile
import unittest

from assurance import CATALOG, ROOT, assess, pins, select, statement
from broker import Ed25519PrivateKey, digest, encode, sign
from inventory import inventory


class Assessment(unittest.TestCase):
    def test_release_inventory_covers_all_customer_tools_without_absolute_paths(self):
        files = inventory()["sha256"]
        for path in (ROOT / "tools/enterprise").iterdir():
            if path.suffix in {".py", ".sh", ".txt"}:
                relative = path.relative_to(ROOT).as_posix()
                self.assertEqual(files[relative], digest(path.read_bytes()))
        self.assertEqual(files["docs/enterprise-controls.json"], digest(CATALOG.read_bytes()))
        self.assertTrue(all(not Path(p).is_absolute() for p in files))

    def test_catalog_and_dependencies(self):
        catalog = json.loads(CATALOG.read_bytes())
        self.assertEqual({r["finding"] for r in catalog["controls"]}, {f"F{x}" for x in range(1,8)})
        for row in catalog["controls"]:
            if row["implementation"]:
                self.assertTrue((ROOT / row["implementation"]).is_file())
        for stage in catalog["requires"]:
            report = assess(stage)
            self.assertFalse(report["evidence_complete"])
            self.assertIn("LOCAL_DECISION", report["missing"])
        self.assertIn("FEDERAL_DECISION", assess("high-gap")["missing"])
        self.assertNotIn("CLOUD_DECISION", assess("moderate")["missing"])
        self.assertNotIn("PRIVATE_DECISION", assess("hosted")["missing"])

    def test_external_decisions_expire_and_cannot_move_between_builds(self):
        raw = CATALOG.read_bytes()
        rows = select(json.loads(raw), "local")
        keys = {r["reviewer"]: Ed25519PrivateKey.generate() for r in rows}
        trust = dict(catalog_sha256=digest(raw), scope_sha256="1"*64, binary_sha256="2"*64,
                     reviewers={k: v.public_key().public_bytes_raw().hex() for k,v in keys.items()})
        context = pins(trust, digest(raw))
        with tempfile.TemporaryDirectory() as d:
            packet = Path(d)
            for row in rows:
                (packet / (row["id"] + ".bin")).write_bytes(b"synthetic test only")
                body = statement(row, packet, context, 100, 200)
                signed = sign(keys[row["reviewer"]], body)
                (packet / (row["id"] + ".json")).write_bytes(encode(signed))
            self.assertTrue(assess("local", packet, trust, 150)["evidence_complete"])
            self.assertFalse(assess("hosted", packet, trust, 150)["evidence_complete"])
            for now in (99, 200):
                self.assertEqual(len(assess("local", packet, trust, now)["rejected"]), len(rows))
            for field in ("binary_sha256", "scope_sha256"):
                changed = dict(trust, **{field: "3"*64})
                self.assertEqual(len(assess("local", packet, changed, 150)["rejected"]), len(rows))
            (packet / "DEVICE.bin").write_bytes(b"changed")
            (packet / "BANK.json").unlink()
            (packet / "LOCAL_DECISION.json").write_bytes((packet / "BUILD.json").read_bytes())
            result = assess("local", packet, trust, 150)
            self.assertFalse(result["evidence_complete"])
            self.assertEqual(result["missing"], ["BANK"])
            self.assertEqual(result["rejected"], ["DEVICE", "LOCAL_DECISION"])
