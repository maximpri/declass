#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline integration fixture. All keys and content are temporary."""
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shlex
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
import jwt

from archive import frames, inspect
from broker import BINDINGS, Broker, digest, encode, require, verify
from collect import collect
from monitor import monitor
from receipt import check
from stage import device_template, enrollment, pins_for

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CANARY = "Synthetic-Enterprise-Canary-81248"


def certificate(server, root):
    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Fixture CA")])
    base = (x509.CertificateBuilder().issuer_name(ca).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1)))
    cert = (base.subject_name(ca).serial_number(1).public_key(key.public_key())
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256()))
    (root / "inference-ca.pem").write_bytes(cert.public_bytes(ser.Encoding.PEM))
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (base.subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")]))
            .serial_number(2).public_key(server_key.public_key())
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    (root / "tls.pem").write_bytes(leaf.public_bytes(ser.Encoding.PEM) + server_key.private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / "tls.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)


class Local(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *_):
        pass

    def do_POST(self):
        self.seen.append(CANARY.encode() in self.rfile.read(int(self.headers["Content-Length"])))
        tool = {"index": 0, "id": "c1", "type": "function", "function": {
            "name": "finish", "arguments": json.dumps({"summary": "Finished."})}}
        parts = [{"choices": [{"delta": {"tool_calls": [tool]}}]},
                 {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
                 {"choices": [], "usage": {"prompt_tokens": 1000, "completion_tokens": 20}}]
        data = ("".join("data: " + json.dumps(x) + "\n\n" for x in parts) + "data: [DONE]\n\n").encode()
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def setup(binary, root, home, ws, port):
    def run(*args):
        subprocess.run(args, cwd=root, capture_output=True, check=True)
    policy = (ROOT / "examples/managed/policy.toml").read_text()
    policy = policy.replace("http://", "https://").replace("11434", str(port))
    policy = policy.replace("REPLACE_START_UTC", "2020-01-01T00:00:00Z").replace(
        "REPLACE_END_UTC", "2100-01-01T00:00:00Z")
    (root / "policy.toml").write_text(policy)
    trust = (ROOT / "examples/managed/trust.toml").read_text()
    for i, label in enumerate(["FIRST", "SECOND"], 1):
        key = f"signer{i}"
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
        pub = " ".join((root / f"{key}.pub").read_text().split()[:2])
        trust = trust.replace(f"REPLACE_{label}_PUBLIC_KEY", pub)
        run("ssh-keygen", "-Y", "sign", "-n", "declass-policy-v1", "-f", key, "policy.toml")
        (root / "policy.toml.sig").rename(root / f"policy.toml.sig.{i}")
    (root / "trust.toml").write_text(trust)
    (root / "owner.toml").write_text(f'[network.local]\nallow=["127.0.0.1:{port}"]\n')
    signing = ed25519.Ed25519PrivateKey.generate()
    (home / "signing.key").write_bytes(signing.private_bytes_raw())
    (home / "collector.pub").write_bytes(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw())
    (home / "wrapping.key").write_bytes(secrets.token_bytes(32))
    pins = pins_for(root, binary, signing.public_key().public_bytes_raw())
    (root / "enterprise.toml").write_text(enrollment(pins))
    require(not device_template(pins, 1, ws)["enabled"])
    identity = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (home / "issuer.pem").write_bytes(identity.public_key().public_bytes(
        ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    now = int(time.time())
    uid = str(os.getuid())
    device = dict(pins, organization="org1", device="d1", enabled=True, encrypted_workspace=True,
        isolated_model=True, runtime_sha256="3"*64, model_sha256="4"*64, posture_until=now+600,
        issuer="https://identity.example.invalid", audience="declass", mfa_acr="test-mfa",
        workload_acr="test-machine", revoked=[], users={uid: dict(role="developer",
        subject="opaque-subject", actor="u1", enabled=True, workspaces=[digest(os.fsencode(ws))])})
    token = dict(sub="opaque-subject", iss=device["issuer"], aud=device["audience"], device_id="d1",
                 iat=now, exp=now+600, auth_time=now, acr="test-mfa", jti="synthetic")
    (home / f"{uid}.jwt").write_text(jwt.encode(token, identity, algorithm="RS256"))
    (home / "device.json").write_bytes(encode(device))
    return device, signing.public_key()


def exercise(binary, root, home, ws, device, public):
    def call(args, expected=0, tty=False, envelope=False):
        print("Checking", args[0], expected, flush=True)
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(root),
               "TMPDIR": str(root.parent), "DECLASS_TEST_ROOT": str(root),
               "DECLASS_TEST_ARGS": json.dumps(args)}
        cmd = [str(binary), "--exact", "enterprise::tests::fixture", "--ignored", "--nocapture"]
        if tty:
            cmd = (["script", "-q", "/dev/null"] + cmd if sys.platform == "darwin"
                   else ["script", "-qec", shlex.join(cmd), "/dev/null"])
        result = subprocess.run(cmd, cwd=ws, env=env, capture_output=True, text=True, timeout=120,
                                stdin=subprocess.DEVNULL)
        if expected is None:
            require(result.returncode != 0 and "FIXTURE_EXIT=" not in result.stdout
                    and "panicked at" in result.stderr and "Err" in result.stderr)
            return
        if f"FIXTURE_EXIT={expected}" not in result.stdout:
            raise RuntimeError(result.stdout[-1800:] + result.stderr[-1200:])
        require(CANARY not in result.stdout + result.stderr)
        if "--human" in args:
            require("DECLASS Enterprise  /  Repository scan" in result.stdout)
            require("Receipt reference" in result.stdout and "signature" not in result.stdout)
            require(str(ws) not in result.stdout and "lib.rs" not in result.stdout)
            return result.stdout
        item = next(json.loads(line) for line in result.stdout.splitlines() if line.startswith("{"))
        if "receipt" in item:
            data = verify(public, item["receipt"])["data"]
            return item if envelope else data
        return item

    def git(*args):
        subprocess.run(["git", *args], cwd=ws, check=True, capture_output=True,
                       env={"HOME": str(root), "PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1"})

    git("init", "-q")
    (ws / "lib.rs").write_text(f"// {CANARY}\npub fn example() {{}}\n")
    git("add", "lib.rs")
    git("-c", "user.email=fixture@example.invalid", "-c", "user.name=Fixture", "commit", "-qm", "test")
    require(call(["policy", "check"])["verified"])
    call(["identity", "status"])
    call(["doctor"])
    summary = call(["scan"])["summary"]
    require(not summary["blocked"] and summary["files"] == 1)
    require("gate passed" in call(["scan", "--human"]))
    git("update-index", "--assume-unchanged", "lib.rs")
    call(["scan"], 1)
    git("update-index", "--no-assume-unchanged", "lib.rs")
    (ws / ".git/info/exclude").write_text("ignored.rs\n")
    (ws / "ignored.rs").write_text("fn hidden() {}")
    require(call(["scan"], 2)["summary"]["incomplete"])
    require("gate blocked" in call(["scan", "--human"], 2))
    (ws / "ignored.rs").unlink()
    (ws / "vendor").mkdir()
    require(call(["scan"], 2)["summary"]["excluded_directories"] == 1)
    (ws / "vendor").rmdir()
    (ws / "dirty.rs").write_text("fn example() {}")
    call(["scan"], 1)
    (ws / "dirty.rs").unlink()
    call(["audit", "verify"], None)
    call(["run", "--objective-file", "lib.rs"], 1)
    require(not Local.seen)
    require(call(["run", "--objective-file", "lib.rs"], tty=True)["result"] == 0)
    require(Local.seen == [True])
    require(not (ws / ".declass/audit").exists())
    sealed, = (ws / ".declass/enterprise/sealed").glob("*.dce")
    for private_file in (ws / ".declass").rglob("*"):
        if private_file.is_file():
            require(CANARY.encode() not in private_file.read_bytes())
    model = Broker(home)
    require(model.verify_ledger()[0] > 10)
    require(any(verify(public, json.loads(raw))["request"]["event"] == "denied"
                for raw, in model.db.execute("SELECT record FROM ledger")))
    require(all(CANARY.encode() not in raw for raw, in model.db.execute("SELECT record FROM ledger")))
    nonce_key, = model.db.execute("SELECT wrapped_key FROM sessions WHERE id=?", (sealed.stem,)).fetchone()
    raw_key = model.wrap.decrypt(nonce_key[:12], nonce_key[12:], sealed.stem.encode())
    archive = sealed.read_bytes()
    require(inspect(home, sealed) > 0)
    require(any(CANARY.encode() in body for body in frames(BytesIO(archive), sealed.stem, raw_key)))
    for damaged in (archive[:-1], archive+b"x", b"nope"+archive[4:]):
        try:
            list(frames(BytesIO(damaged), sealed.stem, raw_key))
        except ValueError:
            continue
        raise AssertionError("invalid archive passed inspection")
    model.db.close()
    uid = str(os.getuid())
    device["users"][uid]["role"] = "records"
    (home / "device.json").write_bytes(encode(device))
    call(["retention", "hold", sealed.stem])
    require(call(["retention", "status"])["held"] == 1)
    call(["retention", "expire", sealed.stem], None)
    call(["retention", "release", sealed.stem])
    call(["retention", "expire", sealed.stem])
    require(call(["retention", "apply"])["result"] == 1 and not sealed.exists())
    device["users"][uid]["role"] = "reviewer"
    (home / "device.json").write_bytes(encode(device))
    require(call(["compliance", "evidence"], 2)["collected"] == 0)
    scan = call(["scan"], envelope=True)
    collector = root.parent / "collector"
    rows = subprocess.check_output([sys.executable, "-B", HERE / "broker.py", home, "export"])
    ack = collect(collector, rows.splitlines())
    (home / "collection.json").write_bytes(encode(ack))
    now = int(time.time())
    report = monitor(collector, ack, now, 900)
    require(report["open_sessions"] == 0 and report["blocked_scans"] >= 2)
    inventory = dict({k: device[k] for k in BINDINGS}, rules_revision=summary["rules_revision"],
                     workspace_sha256=digest(os.fsencode(ws)), principal=dict(
                         role="reviewer", organization="org1", device="d1", actor="u1"))
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ws).decode().strip()
    require(check(collector, scan, inventory, head, now)["verified_scan"])
    require(call(["compliance", "evidence"])["collected"] == report["events"])
    device["users"][uid]["role"] = "auditor"
    (home / "device.json").write_bytes(encode(device))
    require(call(["audit", "verify"])["chain_verified"])
    call(["scan"], None)
    device["revoked"] = ["synthetic"]
    (home / "device.json").write_bytes(encode(device))
    call(["identity", "status"], None)
    device["revoked"] = []
    device["posture_until"] = int(time.time())-1
    (home / "device.json").write_bytes(encode(device))
    call(["identity", "status"], None)
    pins = (root / "enterprise.toml").read_text()
    (root / "enterprise.toml").write_text(pins.replace(device["binary_sha256"], "0"*64))
    call(["policy", "check"], None)
    (root / "enterprise.toml").write_text(pins)
    (root / "owner.toml").write_text("")
    call(["policy", "check"], None)
    print("PASS: enrollment, identity, strict scan, TLS inference, archive decryption, retention, minimized receipts, independent CI verification, roles, revocation and posture")


def main():
    os.umask(0o077)
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as d, HTTPServer(("127.0.0.1", 0), Local) as model:
        root, home, ws = (Path(d).resolve() / x for x in ("config", "broker", "work"))
        for folder in (root, home, ws):
            folder.mkdir()
        certificate(model, root)
        device, public = setup(binary, root, home, ws, model.server_address[1])
        collector = root.parent / "collector"
        collector.mkdir()
        signer = ed25519.Ed25519PrivateKey.generate()
        (collector / "collector.key").write_bytes(signer.private_bytes_raw())
        (collector / "broker.pub").write_bytes(public.public_bytes_raw())
        for folder in (home, collector):
            (folder / "collector.pub").write_bytes(signer.public_key().public_bytes_raw())
        sock = root / "broker.sock"
        thread = threading.Thread(target=model.serve_forever, daemon=True)
        thread.start()
        worker = subprocess.Popen([sys.executable, "-B", str(HERE / "broker.py"),
                                   str(home), "serve", "--socket", str(sock)])
        try:
            for _ in range(100):
                require(worker.poll() is None)
                if sock.exists():
                    break
                time.sleep(.05)
            exercise(binary, root, home, ws, device, public)
        finally:
            worker.terminate()
            worker.wait(timeout=5)
            model.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
