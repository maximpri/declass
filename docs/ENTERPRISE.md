<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Declass Enterprise pilot

**Run only on isolated, managed machines with synthetic repositories.** The first target is customer-operated macOS and Linux, with one on-device inference service. Keep live card data, personal records, ePHI, CUI, classified material and production credentials out of the pilot.

The separate binary is `declass-enterprise`. The ordinary `declass` command, installer and its history remain available for existing users. Block other binaries, interpreters and unmanaged clients from protected workspaces through endpoint and repository policy. Installing this client does not restrict what a user can do outside it.

[Assessment gates](ENTERPRISE_ASSURANCE.md) · [Baseline findings](COMPLIANCE_REVIEW.md) · [Controls](enterprise-controls.json) · [Customer tools](../tools/enterprise) · [Synthetic test record](evidence/reviews/enterprise-pilot-2026-12-26.json)

## What runs where

| Component | Customer controls | What crosses the boundary |
| --- | --- | --- |
| Root-owned client and machine policy | Approved executable, signed restricted-local profile, policy floor, device controls, encrypted workspace | Source and objective can reach the approved on-device model in full. Operators see approvals locally. |
| On-device model | Dedicated TLS CA, numeric loopback IP, one port, one model, separate service identity, deny onward traffic and content logging | No public inference route. The client authenticates the listener through its CA. The endpoint agent must independently attest the process and weights. |
| Authorization and audit broker | Private directory, OS peer identity, customer-issued assertions, roles, workspace grants, wrapping and signing keys | Fixed action names, counters, signed session decisions and digests over a Unix socket. Only an authorized run opening receives a fresh key. |
| Independent collector | Separate credentials and administration, protected transfer, retention, monitoring, immutable storage | Signed metadata stream and a signed return checkpoint. All identifiers and hashes remain potentially linkable. |
| CI and risk management | Protected checkout, release keys, independent review, evidence packet, decision authority | Signed scan receipts and assessment decisions. No customer-hosted management traffic is required. |

This is a reference implementation. The Python services use private files and SQLite. They require customer identity, secret management, endpoint posture, transfer, supervision, backup and evidence custody services. The broker checks the assertions it receives. It cannot prove their underlying measurements or secure a compromised OS. No HSM, validated crypto deployment, production IdP adapter, remote model route or hosted service is included.

## 1. Reproduce the synthetic pilot

Use the project's Rust toolchain, Git, OpenSSH with signature support, the platform sandbox, a supported Python 3 environment with SQLite, and `script` for a disposable terminal. Resolve [Python requirements](../tools/enterprise/requirements.txt) through an approved package source. Freeze the full dependency set with hashes and assess it independently for the target image. The compatibility bounds alone do not establish an approved build.

```sh
cargo build --locked -p declass-cli --bin declass-enterprise
cargo test --locked -p declass-cli --lib enterprise::
tools/enterprise/check.sh
python3 -B tools/enterprise/assurance.py local
```

The last command intentionally exits 2 with a missing-evidence list. The other steps test the client and the broker. The integration harness uses temporary fixture keys, a synthetic RSA issuer, a loopback TLS server returning a scripted finish action, and temporary workspaces. Only a Rust test build can substitute the enrollment directory and socket. No fixture is suitable for production. Qualify both OS images separately, including the real supported model, sandbox, service identities and protected installation.

## 2. Stage a reviewed installation

1. Build from a clean reviewed revision using `tools/release.sh "$VERSION" --enterprise --key "$RELEASE_KEY"`. This runs the project and enterprise checks. For macOS apply the approved Apple identity and distribution process. Verify the exact release using `tools/verify-release.sh "$RELEASE_DIR" --signers "$TRUSTED_SIGNERS"` on an independent machine. Verify that the intended enterprise executable is specifically listed in the signed manifest. Record the digest of the final signed bytes. The ordinary public installer does not install this build.
2. The enterprise release adds `ENTERPRISE.json` to its signed checksums. Compare its customer tool hashes with the corresponding source archive before execution. Reconcile the test environment versions with the deployment. The Rust SBOM and test inventory do not supply a full Python or model dependency inventory. Pin the broker, scripts, interpreter, dependencies, CA, runtime and model independently. Keep protected files and installed packages outside workspaces.
3. Prepare the [signed restricted-local policy](MANAGED_POLICY.md#prepare-and-verify-a-candidate) in a private staging directory. Set the model and use an HTTPS URL such as `https://127.0.0.1:11434/v1`. Set the sole local network grant to `127.0.0.1:11434`. Use a certificate with that IP in its subject alternative names. Require two independent signers. Advance the device's minimum revision on supersession.
4. Place the private CA's **public certificate only** in `inference-ca.pem`. Put the following independent destination grant in `owner.toml`. Keep all configuration free of credentials. Use the same port in the certificate deployment and policy.

```toml
[network.local]
allow = ["127.0.0.1:11434"]
```

5. Provision distinct keys as described below. The staging tool reads the broker's raw public key. It calculates hashes of supplied files and creates a disabled device template. Authenticate every input before pinning it. The following commands run from the source root. Use a private `STAGE` outside the checkout, separate from `BUNDLE`. `OPERATOR_UID` is a non-root user's numeric ID. Use canonical paths on the intended device.

```sh
umask 077
declass policy check --bundle "$BUNDLE" --require-local --json
python3 -B tools/enterprise/stage.py enrollment "$BUNDLE" "$BINARY" "$BROKER_PUB" \
  > "$STAGE/enterprise.toml"
python3 -B tools/enterprise/stage.py device "$BUNDLE" "$BINARY" "$BROKER_PUB" \
  --uid "$OPERATOR_UID" --workspace "$WORKSPACE" > "$STAGE/device.json"
```

6. Use MDM to install the verified executable in a root-controlled directory, root owned with no group or other write access. Deploy `trust.toml`, `policy.toml`, numbered signatures, `owner.toml`, `inference-ca.pem` and `enterprise.toml` to `/etc/declass`. Use mode 0755 for the directory and 0644 for individual root-owned files. Enforce trusted ancestors, no untrusted ACLs, no links and a protected clock. Compare the installed result with the independent inventory using `declass-enterprise policy check`. That command verifies local installation only and requires no workspace or user assertion.
7. Place `device.json` only in the protected broker directory. Complete and enable it only through the customer agent. Never copy private keys, assertions or role mappings to the policy directory.

## 3. Provision customer services

Use one private broker directory and a distinct signing identity per device. Use one private collector directory per device under separate administration. Both paths must be absolute with mode 0700. Use private files with mode 0600, single links and dedicated service accounts. Keep secrets outside the repository and workspace. Run one broker writer per directory. Use a trusted interpreter, immutable script path and sanitized environment. Prevent client users from writing the service directory, process, dependencies and socket parent.

| Private broker directory | Format and source |
| --- | --- |
| `signing.key` | 32 raw bytes of a dedicated Ed25519 signing seed. Export its raw 32-byte public key separately as `broker.pub`. |
| `wrapping.key` | Separate random 32-byte AES key for wrapping per-run keys. Supply from customer key custody. |
| `collector.pub` | Independent collector's raw 32-byte Ed25519 public key. |
| `issuer.pem` | Pinned RSA public key of the customer assertion issuer, PEM format. |
| `device.json` | Customer-authorized device, model, grant and revocation inventory. |
| `<uid>.jwt` | Short-lived, signed customer assertion for that local OS account. Provision through a trusted identity agent. |
| `ledger.sqlite`, `collection.json` | Broker database and most recent independently signed checkpoint. Protect their backups and prevent rollback. |

The collector holds only its own `collector.key` (32 raw private bytes), `collector.pub`, `broker.pub` and the collected records. Never reuse a policy, release, broker, collector or assessment key across roles.

**Device contract.** Retain the five SHA-256 pins and broker key produced by the staging tool. Set `organization`, `device` and each `actor` to opaque 1–64 character identifiers using letters, digits, underscore or hyphen. Set the expected `issuer`, single `audience`, distinct `mfa_acr` and `workload_acr`, and a list of revoked assertion IDs in `revoked`. Each `users` key is a decimal OS UID, mapped to a unique issuer subject, unique actor, single role, explicit boolean enablement and authorized workspace digests. Each digest is SHA-256 over the OS bytes of the canonical absolute workspace path. Do not reuse paths across authorization boundaries. Restrict mounts and checkout replacement independently.

The agent sets `enabled`, `encrypted_workspace` and `isolated_model` true only after verification. It supplies lower-case hex `runtime_sha256` and `model_sha256` plus `posture_until` in Unix seconds, at most 900 seconds ahead. Do not renew posture on an unmeasured device. Deny uploads and cloud sync of active workspaces, model logs, swap, dumps and staging data. Restrict access to loopback inference independently.

**Assertion contract.** Accept only customer-issued RS256 assertions with `iss`, `sub`, `aud`, `iat`, `exp`, `jti`, `device_id` and `acr`. Human assertions additionally require `auth_time`. Lifetime and human authentication age are limited to 900 seconds. An IdP or trusted customer adapter must enforce the agreed authentication strength, protect issuer keys and bind issuance to device and user. Replace files atomically, without weakening permissions. Each broker operation rechecks grants, token, posture and pins. Removing a subject, disabling the device or revoking a token denies later operations. Running agents send a heartbeat every 30 seconds. In-flight activity can continue during detection. Use endpoint isolation for immediate containment.

**Roles.** All authenticated roles can inspect their identity, status and runtime prerequisites. Developers can run and scan. Reviewers scan and inspect audit evidence. Workloads can scan. Auditors and responders inspect health, verification and evidence. Administrators inspect health and verification. Signers can verify. Records operators manage holds and deletion. Use distinct service accounts for development, review and trusted CI. Keep independent promotion authority outside the broker.

Provision `/var/run/declass` so only the service can create or replace the socket. Configure the service's socket group for authorized clients. The socket is mode 0660. Configure service supervision and verified cleanup of abandoned sockets. macOS uses the OS peer UID and process path. Linux requires access to the peer executable via `/proc`. Test peer visibility under the intended isolation policy. A missing measurement denies access. Do not weaken system-wide process protection to make the test pass.

```sh
python3 -B tools/enterprise/broker.py "$BROKER_HOME" serve
```

## 4. Operate the pilot

Use the authorized workspace root or pass `--workspace "$WORKSPACE"`. Standard output is versioned JSON. Protect terminal output and approval screens. Avoid putting sensitive content in filenames or command lines.

```sh
declass-enterprise identity status
declass-enterprise doctor
declass-enterprise scan
declass-enterprise run --objective-file task.rs
declass-enterprise compliance status
declass-enterprise audit health
declass-enterprise audit verify
declass-enterprise compliance evidence
```

Switch to the appropriate authenticated role for each command. Use a synthetic relative workspace file for the objective. Runs require interactive approval for commands and edits. No public provider, saved model credential discovery, extensions, arbitrary checks, managed overrides, ordinary recovery, direct prompt argument or command networking is exposed. An interrupted workflow can still leave edits. Review them before use.

**Operator view.** Add `--human` to a command such as `declass-enterprise doctor --human` or
`declass-enterprise scan --human` for a short result and a recovery step. A verified broker
response includes a reference derived from its signature. A support team with access to the
matching receipt can compare the first 16 hex digits of SHA-256 over the signature string.
Keep references inside the customer environment. An early refusal or a machine-only check
has no broker receipt. If completion is uncertain, inspect local state before retrying.

Automation should use the default JSON output or explicit `--json`. The human view omits the
signed envelope. Choose the output format before running a command that changes state.

**Exit handling.** Require success, the expected JSON kind and independent receipt verification for promotion. A denied operation returns 2 with a generic error. A scan returns 0 for covered work, 2 for a blocker and 1 for operational failure. A run returns its terminal code. Evidence returns 2 for stale delivery, no collected events or an unfinished session. Status and evidence are signed operational snapshots of the previous ledger state. A verified chain can still lack events or represent a deployment that has never completed useful work.

**Coverage.** Scans run bounded rules over a clean Git root. The gate checks the revision before and after review, validates regular Git blobs against scanned content and rejects hidden index flags. Unsupported formats, exclusions, inventory gaps, empty coverage and confirmed high findings prevent a pass. The current rules cover Python, Rust, JS, JSX, TS and TSX up to 256 KiB per file, 16 MiB total and 20,000 entries. Common mixed repositories can be blocked. Preserve all files and obtain independent coverage. Never remove files to manufacture a passing receipt. A successful receipt has no vulnerability-free or compliance meaning.

## 5. Retention, interruptions and key rotation

Active scratch under `.declass/enterprise/active` contains **plaintext** during execution. Require OS-encrypted private storage, deny indexing and exclude scratch from backups. Normal shutdown seals the archive under `.declass/enterprise/sealed/SESSION.dce` with a unique AES-256-GCM key and authenticated terminal frame before removing scratch. The broker retains the wrapped key. Key and archive deletion have separate steps. The ordinary CLI's audit logs and historical runs remain untouched.

A closed successful run becomes eligible after 24 hours. Other closed runs use seven days from opening. These are pilot defaults, subject to customer review. Run the following with a records role and appropriate filesystem access. The workspace remains private to its owner, so provide a supervised records procedure for file removal. The broker can revoke a key even if subsequent filesystem access fails.

```sh
declass-enterprise retention status
declass-enterprise retention hold "$SESSION"
declass-enterprise retention release "$SESSION"
declass-enterprise retention expire "$SESSION"
declass-enterprise retention apply
```

Hold prevents early expiry and cleanup. Release requires a documented records decision. Expire schedules an eligible session immediately. Apply removes eligible wrapped keys, then deletes up to 256 archives and acknowledges completion. Repeat until the queue drains. Schedule the operation under customer supervision. An interrupted batch is retried. Keep separate destruction and hold records for source files, open scratch, evidence, storage snapshots, volume keys, CI, terminals, backups and model infrastructure. Database deletion cannot prove destruction of independent copies.

For a witnessed integrity check use `python3 -B tools/enterprise/archive.py "$BROKER_HOME" "$ARCHIVE"` on an isolated custodian host with a protected offline copy of a closed session. The tool authenticates every frame and returns a count. It does not export contents. Keep the copied material under the same disposition schedule.

If an active directory survives a crash, new runs stop. Isolate the endpoint, preserve evidence, establish hold status, reconcile the open session and review workspace changes. Have the custodian recover or securely dispose of the interrupted data under an approved procedure. Do not reuse a session key to retry encryption. There is no automatic crash repair. For key rotation drain sessions, preserve required historical verification materials, explicitly reconcile retained keys, start a separately identified broker and collector epoch, renew approvals and test restoration. Never replace a wrapping key in place with live archives.

Continue with [collection, CI verification and assessment gates](ENTERPRISE_ASSURANCE.md).
