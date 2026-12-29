#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Customer-operated authorization, key custody and signed audit broker.
Run under a dedicated service account. No TCP listener or outbound connections.
The identity agent provisions fresh, device-bound assertions into the private
service directory. The independent collector receives only signed event rows.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import sqlite3
import stat
import struct
import sys
import time

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ZERO = "0" * 64
BINDINGS = ("binary_sha256", "policy_sha256", "trust_sha256", "owner_sha256", "model_ca_sha256")
EVENTS = set("""
machine_policy security_review security_review_aborted plan run_start run_end endpoint_trust
sandbox_denial sensitive_command blocked_send send_withheld protected_edit approval
config_change extension_integrity integrity_summary extension_pinned operator_message
web_request editor_attachment outbound_refused git_commit recovery_decision mcp_server
mcp_call file_write command_run trigger_written toolset_changed language_server subagent_start
subagent_end image local_probe instructions egress compaction output_probe masked_numbers
synthetic_sample explore hook_failed local_judge question_intent injection_suspected
content_sensitive local_review_finding evidence_unverified model_request heartbeat
tool_intent tool_refused tool_authorized tool_failed tool_succeeded
inference_connection other_connection scan_done
""".split())
ACCESS = {
    "developer": {"run", "scan"},
    "reviewer": {"scan", "health", "verify", "evidence"},
    "workload": {"scan"},
    "auditor": {"health", "verify", "evidence"},
    "responder": {"health", "verify", "evidence"},
    "records": {"retention", "apply", "hold", "release", "expire"},
    "administrator": {"health", "verify"},
    "signer": {"verify"},
}
COMMON = {"status", "identity", "doctor"}


def require(ok):
    if not ok:
        raise ValueError("enterprise check failed")


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def ishex(s, n=64):
    return isinstance(s, str) and re.fullmatch("[0-9a-f]{%d}" % n, s)


def read_secret(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_mode & 0o077 == 0)
    return path.read_bytes()


def sign(signer, data):
    body = encode(data)
    return {"body": body.decode(), "signature": signer.sign(body).hex()}


def verify(public, signed):
    require(set(signed) == {"body", "signature"})
    raw = signed["body"].encode()
    public.verify(bytes.fromhex(signed["signature"]), raw)
    return json.loads(raw)


def validate(req):
    require(set(req) == set(BINDINGS) | {"schema", "session", "nonce", "workspace_sha256",
            "event", "operation", "summary", "value"})
    require(type(req["schema"]) is int and req["schema"] == 1)
    require(ishex(req["session"], 32) and ishex(req["nonce"], 32))
    require(all(ishex(req[k]) for k in (*BINDINGS, "workspace_sha256")))
    require(type(req["value"]) is int and 0 <= req["value"] < 2**32)
    event, op, summary = req["event"], req["operation"], req["summary"]
    require(op in COMMON or any(op in ops for ops in ACCESS.values()))
    require(event != "open" or req["value"] == 0)
    require(event != "scan_done" or (op == "scan" and req["value"] in (0, 1)))
    require(event in {"open", "close"} or (event in EVENTS and op in {"run", "scan"}))
    if summary is not None:
        require(op == "scan" and event == "close")
        require(set(summary) == {"commit", "files", "rules_revision", "incomplete",
                    "excluded_directories", "confirmed_high", "blocked"})
        require(ishex(summary["commit"], 40) or ishex(summary["commit"]))
        for k in ("files", "rules_revision", "excluded_directories", "confirmed_high"):
            require(type(summary[k]) is int and 0 <= summary[k] < 2**32)
        require(type(summary["blocked"]) is bool and type(summary["incomplete"]) is bool)
        require(req["value"] == (2 if summary["blocked"] else 0))
        if not summary["blocked"]:
            require(summary["files"] and summary["rules_revision"] and not any(summary[k] for k in
                    ("confirmed_high", "excluded_directories", "incomplete")))
    elif event == "close" and op == "scan":
        require(req["value"] == 1)


def validate_event(event):
    require(set(event) == {"seq", "prev", "time", "principal", "request",
                           "model_sha256", "runtime_sha256"})
    require(type(event["seq"]) is int and type(event["time"]) is int)
    require(all(ishex(event[k]) for k in ("prev", "model_sha256", "runtime_sha256")))
    principal = event["principal"]
    require(set(principal) == {"organization", "device", "actor", "role"})
    require(all(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value) for value in principal.values()))
    request = event["request"]
    if request.get("event") == "denied":
        require(set(request) == {"event", "nonce"} and ishex(request["nonce"], 32))
        require(principal["role"] == "unverified")
    else:
        validate(request)
        require(request["operation"] in ACCESS[principal["role"]] | COMMON)


def peer(sock):
    if sys.platform == "darwin":
        uid, gid = ctypes.c_uint(), ctypes.c_uint()
        require(ctypes.CDLL(None).getpeereid(sock.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0)
        pid = sock.getsockopt(0, 2)  # SOL_LOCAL, LOCAL_PEERPID
        buf = ctypes.create_string_buffer(4096)
        require(ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath(pid, buf, len(buf)) > 0)
        return uid.value, Path(os.fsdecode(buf.value))
    pid, uid, _ = struct.unpack("iII", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    return uid, Path(f"/proc/{pid}/exe")


class Broker:
    def __init__(self, home):
        self.home = home
        require(home.is_absolute() and home.lstat().st_mode & 0o077 == 0 and home.is_dir())
        self.signer = Ed25519PrivateKey.from_private_bytes(read_secret(home / "signing.key"))
        self.collector = Ed25519PublicKey.from_public_bytes((home / "collector.pub").read_bytes())
        require(self.collector.public_bytes_raw() != self.signer.public_key().public_bytes_raw())
        wrap = read_secret(home / "wrapping.key")
        require(len(wrap) == 32 and wrap != self.signer.private_bytes_raw())
        self.wrap = AESGCM(wrap)
        self.db = sqlite3.connect(home / "ledger.sqlite")
        self.image = None
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA secure_delete=ON")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS ledger(
          seq INTEGER PRIMARY KEY, stamp INTEGER NOT NULL, head TEXT NOT NULL UNIQUE,
          record BLOB NOT NULL, nonce TEXT NOT NULL UNIQUE);
        CREATE TABLE IF NOT EXISTS sessions(
          id TEXT PRIMARY KEY, identity BLOB NOT NULL, scope TEXT NOT NULL,
          operation TEXT NOT NULL, opened INTEGER NOT NULL, closed INTEGER,
          wrapped_key BLOB, expires INTEGER, held INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS pending_delete(
          id TEXT PRIMARY KEY, scope TEXT NOT NULL, batch TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, blocked INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS watermark(id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL);
        """)
        self.last = self.verify_ledger()
        with self.db:
            self.check_collection(int(time.time()))

    def from_socket(self, conn, raw):
        uid, path = peer(conn)
        with path.open("rb") as binary:
            info = os.fstat(binary.fileno())
            require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022)
            tag = (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size)
            if self.image is None or self.image[0] != tag:
                h = hashlib.sha256()
                for block in iter(lambda: binary.read(1024 * 1024), b""):
                    h.update(block)
                self.image = tag, h.hexdigest()
        require(json.loads(raw)["binary_sha256"] == self.image[1])
        return self.handle(uid, raw)

    def authorize(self, uid, req, now):
        # This provisioned mapping is the authority for role, subject and workspace.
        # Neither command-line flags nor token-supplied groups can expand access.
        config = json.loads(read_secret(self.home / "device.json"))
        grant = config["users"][str(uid)]
        require(all(isinstance(config[k], str) and config[k].strip()
                    for k in ("issuer", "audience", "mfa_acr", "workload_acr")))
        require(isinstance(config["revoked"], list) and isinstance(grant["workspaces"], list))
        require(isinstance(grant["subject"], str) and grant["subject"].strip())
        require(config["broker_public_key"] == self.signer.public_key().public_bytes_raw().hex())
        require(config["mfa_acr"] != config["workload_acr"])
        for label in ("actor", "subject"):
            values = [user[label] for user in config["users"].values()]
            require(len(values) == len(set(values)))
        require(config["enabled"] is True and grant["enabled"] is True)
        require(req["workspace_sha256"] in grant["workspaces"])
        require(all(config[k] == req[k] for k in BINDINGS))
        role = grant["role"]
        require(req["operation"] in ACCESS[role] | COMMON)
        claims = jwt.decode(read_secret(self.home / f"{uid}.jwt").strip(),
            read_secret(self.home / "issuer.pem"), algorithms=["RS256"],
            issuer=config["issuer"], audience=config["audience"],
            options={"strict_aud": True, "require": [
                "sub", "iss", "aud", "iat", "exp", "jti", "device_id", "acr"]})
        require(claims["sub"] == grant["subject"] and claims["device_id"] == config["device"])
        require(claims["jti"] and claims["jti"] not in config["revoked"])
        require(all(type(claims[k]) is int for k in ("iat", "exp")))
        require(0 <= now - claims["iat"] < 900 and now < claims["exp"] <= claims["iat"] + 900)
        require(claims["acr"] == config["workload_acr" if role == "workload" else "mfa_acr"])
        if role != "workload":
            require(type(claims["auth_time"]) is int and 0 <= now - claims["auth_time"] < 900)
        # The customer endpoint agent renews posture after OS, runtime and backup checks.
        require(type(config["posture_until"]) is int and now < config["posture_until"] <= now + 900)
        require(config["encrypted_workspace"] is True and config["isolated_model"] is True)
        require(ishex(config["model_sha256"]) and ishex(config["runtime_sha256"]))
        principal = {"organization": config["organization"], "device": config["device"],
                     "actor": grant["actor"], "role": role}
        for field in principal.values():
            require(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", field))
        expiry = min(config["posture_until"], claims["exp"])
        if role != "workload":
            expiry = min(expiry, claims["auth_time"] + 900)
        return principal, expiry, config

    def verify_ledger(self):
        last, prev = 0, ZERO
        for seq, stamp, head, raw, nonce in self.db.execute("SELECT * FROM ledger ORDER BY seq"):
            event = verify(self.signer.public_key(), json.loads(raw))
            validate_event(event)
            require(event["seq"] == seq == last + 1 and event["prev"] == prev)
            require(stamp == event["time"] and nonce == event["request"]["nonce"])
            require(head == digest(raw))
            last, prev = seq, head
        return last, prev

    def check_collection(self, now):
        ack = self.home / "collection.json"
        seq = 0
        saved = self.db.execute("SELECT seq FROM watermark WHERE id=1").fetchone()
        if ack.exists():
            checkpoint = verify(self.collector, json.loads(ack.read_bytes()))
            seq = checkpoint["seq"]
            require(type(seq) is int and seq > 0)
            require(self.db.execute("SELECT head FROM ledger WHERE seq=?", (seq,)).fetchone()
                    == (checkpoint["head"],))
        require(not saved or saved[0] <= seq)
        if seq and saved != (seq,):
            self.db.execute("INSERT OR REPLACE INTO watermark VALUES(1,?)", (seq,))
        first, pending = self.db.execute(
            "SELECT MIN(stamp),COUNT(*) FROM ledger WHERE seq>?", (seq,)).fetchone()
        return pending, first is None or 0 <= now - first < 900

    def record(self, request, principal, now, config):
        last = self.db.execute("SELECT seq,head,stamp FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
        seq, prev, stamp = last or (0, ZERO, 0)
        require((seq, prev) == self.last)
        require(now >= stamp)
        event = {"seq": seq + 1, "time": now, "prev": prev, "principal": principal,
                 "request": request, "model_sha256": config["model_sha256"],
                 "runtime_sha256": config["runtime_sha256"]}
        validate_event(event)
        raw = encode(sign(self.signer, event))
        head = digest(raw)
        self.db.execute("INSERT INTO ledger VALUES (?,?,?,?,?)",
                        (seq + 1, now, head, raw, request["nonce"]))
        return seq + 1, head

    def denied(self):
        # An unauthenticated peer cannot supply any field of the denial record.
        config = json.loads(read_secret(self.home / "device.json"))
        principal = dict(organization=config["organization"], device=config["device"],
                         actor="unknown", role="unverified")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            new_head = self.record(dict(event="denied", nonce=secrets.token_hex(16)),
                                   principal, int(time.time()), config)
        self.last = new_head

    def handle(self, uid, raw):
        req = json.loads(raw)
        validate(req)
        now = int(time.time())
        principal, expiry, config = self.authorize(uid, req, now)
        op, sid, event = req["operation"], req["session"], req["event"]
        scope = req["workspace_sha256"]
        data = {"operation": op, "session": sid, "event": event, "time": now,
                "workspace_sha256": scope, **{k: req[k] for k in BINDINGS}}
        identity = encode([principal, scope, op, *[req[k] for k in BINDINGS],
                           config["runtime_sha256"], config["model_sha256"]])
        key = None
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            pending, healthy = self.check_collection(now)
            if op in {"run", "scan", "apply", "doctor", "hold", "release", "expire"}:
                require(healthy)
            if op in {"health", "verify", "status", "evidence"}:
                self.verify_ledger()
                unfinished = self.db.execute(
                    "SELECT COUNT(*) FROM sessions WHERE closed IS NULL AND scope=?", (scope,)
                ).fetchone()[0]
                data.update(chain_verified=True, delivery_current=healthy, pending=pending,
                            collected=self.last[0] - pending,
                            open_sessions=unfinished, assurance="operational_checks_only")
            if event == "open" and op in {"run", "scan", "apply", "doctor"}:
                wrapped = None
                expires = None
                if op == "run":
                    key = secrets.token_bytes(32)
                    nonce = secrets.token_bytes(12)
                    wrapped = nonce + self.wrap.encrypt(nonce, key, sid.encode())
                    expires = now + 7 * 86400
                self.db.execute("""INSERT INTO sessions
                    (id,identity,scope,operation,opened,wrapped_key,expires) VALUES(?,?,?,?,?,?,?)""",
                    (sid, identity, scope, op, now, wrapped, expires))
            elif event != "open":
                row = self.db.execute("SELECT identity FROM sessions WHERE id=? AND closed IS NULL",
                                      (sid,)).fetchone()
                require(row == (identity,))
                if event == "scan_done":
                    self.db.execute("INSERT INTO scans VALUES(?,?)", (sid, req["value"]))
                if event == "close":
                    if op == "scan" and req["summary"] is not None:
                        require(self.db.execute("SELECT blocked FROM scans WHERE id=?", (sid,)
                            ).fetchone() == (int(req["summary"]["blocked"]),))
                    if op == "apply":
                        self.db.execute("DELETE FROM pending_delete WHERE batch=? AND scope=?",
                                        (sid, scope))
                    self.db.execute("""UPDATE sessions SET closed=?,
                        expires=CASE WHEN operation='run' AND ?=0 THEN ? ELSE expires END
                        WHERE id=?""", (now, req["value"], now + 86400, sid))
                    data.update(result=req["value"], summary=req["summary"])
            if op in {"hold", "release", "expire"}:
                require(event == "open")
                row = self.db.execute("""SELECT held FROM sessions WHERE id=? AND scope=?
                    AND wrapped_key IS NOT NULL AND operation='run'""", (sid, scope)).fetchone()
                require(row is not None)
                if op == "expire":
                    require(not row[0])
                    self.db.execute("UPDATE sessions SET expires=? WHERE id=?", (now, sid))
                else:
                    self.db.execute("UPDATE sessions SET held=? WHERE id=?", (op == "hold", sid))
            if op in {"retention", "apply"} and event == "open":
                expired = [row[0] for row in self.db.execute("""SELECT id FROM sessions
                    WHERE scope=? AND expires<=? AND held=0 AND wrapped_key IS NOT NULL
                    AND closed IS NOT NULL LIMIT 256""", (scope, now))]
                data.update(expired=expired, held=self.db.execute(
                    "SELECT COUNT(*) FROM sessions WHERE scope=? AND held=1", (scope,)).fetchone()[0])
                if op == "apply":
                    self.db.executemany("UPDATE sessions SET wrapped_key=NULL WHERE id=?",
                                        [(s,) for s in expired])
                    self.db.executemany("INSERT INTO pending_delete VALUES (?,?,?)",
                                        [(s, scope, sid) for s in expired])
                    retry = [x[0] for x in self.db.execute(
                        "SELECT id FROM pending_delete WHERE scope=? ORDER BY rowid LIMIT 256", (scope,))]
                    self.db.executemany("UPDATE pending_delete SET batch=? WHERE id=?",
                                        [(sid, s) for s in retry])
                    data["expired"] = retry
            seq, head = self.record(req, principal, now, config)
            data["seq"] = seq
        self.last = (seq, head)
        # Never return an archive key in evidence or in a ledger record.
        result = {"schema": 1, "request_sha256": digest(raw), "principal": principal,
                  "expires": expiry, "head": head, "data": data}
        if key is not None:
            result["key"] = key.hex()
        return sign(self.signer, result)


class Handler(socketserver.StreamRequestHandler):
    timeout = 5

    def handle(self):
        try:
            raw = self.rfile.readline(8192)
            require(raw.endswith(b"\n"))
            result = self.server.broker.from_socket(self.request, raw[:-1])
        except Exception:
            # No token, path, request or provider error in service output.
            try:
                self.server.broker.denied()
            except Exception:
                print("enterprise denial ledger unavailable", file=sys.stderr, flush=True)
            print("enterprise request denied", file=sys.stderr, flush=True)
            result = {"denied": True}
        self.wfile.write(encode(result) + b"\n")


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("home", type=Path, help="private broker directory")
    args.add_argument("action", choices=["serve", "verify", "export"])
    args.add_argument("--socket", type=Path, default=Path("/var/run/declass/broker.sock"))
    opts = args.parse_args()
    os.umask(0o077)
    broker = Broker(opts.home)
    if opts.action == "verify":
        seq, head = broker.verify_ledger()
        print(json.dumps({"seq": seq, "head": head}))
    elif opts.action == "export":
        for raw, in broker.db.execute("SELECT record FROM ledger ORDER BY seq"):
            print(raw.decode())
    else:
        # A protected parent directory prevents endpoint substitution.
        with socketserver.UnixStreamServer(str(opts.socket), Handler) as server:
            server.broker = broker
            opts.socket.chmod(0o660)
            try:
                server.serve_forever()
            finally:
                opts.socket.unlink()


if __name__ == "__main__":
    main()
