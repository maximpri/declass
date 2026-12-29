<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Enterprise assurance and operations

**Current decision — synthetic local pilot only.** The [client and broker](ENTERPRISE.md) address parts of the [baseline findings](COMPLIANCE_REVIEW.md). The [27 evidence requirements](enterprise-controls.json) cover selected decisions across those findings. They are a starting point for an assessor's full control matrix. No customer assurance packet is supplied. A passing software test cannot close an operational, legal or independent assessment requirement.

## Keep evidence independent

The broker signs each accepted event and commits it before returning a receipt. It records a generic denial when possible, without trusting the denied party's claimed identity. If logging fails, access is denied and the service reports a generic failure. Monitor service stderr independently. The client latches a receipt failure for the remainder of that session. An already dispatched action may have taken effect. Check the workspace and model service during incident review.

The stream includes pseudonymous actor, organization, device and role, time, model and runtime hashes, operation, policy, executable and workspace digests, action categories, outcome counters and scan summaries. Tool classes are 0 for other, 1 for commands, 2 for selected writes and 3 for finish. Raw command arguments, prompts, responses, paths, access tokens and archive keys do not belong in this stream. Treat it as sensitive metadata. Do not transmit the broker database to the collector.

1. On the broker, export a full snapshot to a protected location. Use fresh filenames and restrictive permissions. The broker verifies its signed sequence before export.
2. Transfer only the signed rows over a customer-protected route to the collector. The collector verifies signatures, order, schema and the previously retained prefix. Store each independent checkpoint and sealed history under a retention lock. SQLite by itself is mutable.
3. Return the checkpoint to the broker using an authenticated channel. Install it atomically as `collection.json` under the private broker directory. A missing or older previously acknowledged checkpoint stops verification. Restoring both database and watermark together can still conceal local rollback until independent reconciliation.
4. Run the monitor against the matching snapshot under collector administration. It reads the retained data and public keys. Never give the client access to the collector or a CI worker access to signing keys. Expose a read-only snapshot and public verification keys to independent checkers.

```sh
umask 077
python3 -B tools/enterprise/broker.py "$BROKER_HOME" verify
python3 -B tools/enterprise/broker.py "$BROKER_HOME" export > "$TRANSFER/events.jsonl"
# On the independent collector, after protected transfer
python3 -B tools/enterprise/collect.py "$COLLECTOR_HOME" \
  < "$TRANSFER/events.jsonl" > "$TRANSFER/checkpoint.json"
python3 -B tools/enterprise/monitor.py "$COLLECTOR_HOME" "$TRANSFER/checkpoint.json"
```

Check every exit code before using output. The monitor returns 1 for failed reconciliation and 2 for stalled sessions. It reports counts only. A cumulative count requires comparison with earlier snapshots to detect new denials or failures. Inactivity alone cannot reveal a disconnected device. Monitor collection schedules and endpoint liveness externally.

**Pilot operating cadence.** Send and acknowledge at least every five minutes. When the oldest undelivered event reaches 900 seconds, the broker blocks new or continuing runs, scans, doctor checks and retention mutations. An initial 15-minute delivery window exists even before first collection. Run a harmless identity operation and collect before any work. Perform collection on demand for CI. Schedule expiry processing and review stalled sessions daily. Investigate ledger gaps, checkpoint regression, untrusted signers or posture failure immediately. Test volume and latency before expanding beyond a single device. The reference collector replays the complete stream.

## Verify a release scan

Use a clean checkout in a protected CI job. Source the expected commit, workspace identity, reviewer or workload principal and inventory from protected configuration independent of the change. Capture the exact JSON from `declass-enterprise scan` and its exit code. Collect its closing event before checking the receipt. Keep the inventory outside the scanned tree. Supply these fields in a JSON object.

| Field | Expected value |
| --- | --- |
| `binary_sha256`, `policy_sha256`, `trust_sha256`, `owner_sha256`, `model_ca_sha256` | Independently approved lower-case SHA-256 digests |
| `workspace_sha256` | Authorized canonical workspace digest |
| `principal` | Exact object with `organization`, `device`, `actor`, and `role` equal to `workload` or `reviewer` |
| `rules_revision` | Approved integer from the [rules implementation](../crates/declass-review/src/lib.rs) |

```sh
python3 -B tools/enterprise/receipt.py "$COLLECTOR_SNAPSHOT" \
  "$CI_INVENTORY" "$EXPECTED_COMMIT" < "$SCAN_RECEIPT"
```

The checker requires a valid broker signature, an unexpired successful close, matching inventory, zero recorded coverage gaps or confirmed high findings, and the matching event in the independent snapshot. Supply `broker.pub` and `collected.sqlite` in that snapshot. The verifier relies on the collector's prior chain verification. Use the monitor separately. Enforce a fresh, single-use receipt per protected job in the CI controller. The checker alone permits rechecking a still-current receipt for the same revision. Require a separate human reviewer, tests and specialized tools for the languages, dependencies, infrastructure, secrets and deployment risks in scope. Do not promote on the agent's own finish message.

## Check the assessment packet

Run the following from a trusted copy of the assessment tools to enumerate gaps. An empty packet returns 2. Use a separate inventory and packet for each assessed deployment and release.

```sh
python3 -B tools/enterprise/assurance.py local
python3 -B tools/enterprise/assurance.py moderate
python3 -B tools/enterprise/assurance.py high-gap
python3 -B tools/enterprise/assurance.py private
python3 -B tools/enterprise/assurance.py hosted
```

| Stage | Required evidence | Decision boundary |
| --- | --- | --- |
| `local` | 17 items covering device, release, identity, model, keys, records, audit, change, response, independent assessments, legal scope and customer approval | Exact deployment and approved datasets only. Keep cardholder data out. |
| `moderate` | Local plus contract/CUI review, tailored baseline assessment, cryptographic module evidence and the relevant agency decision | Moderate is a planning assumption. Agency categorization and contract terms govern. |
| `high-gap` | Moderate packet plus a separately documented High delta | Budget and gap analysis only. No High authorization. |
| `private` | Local plus independent server assessment and explicit customer approval | Future customer inference service. Disabled in this client. |
| `hosted` | Local plus separate privacy boundary, service evaluation and cloud decision | Future policy, device and minimized evidence management only. No inference or code handling. |

For overlapping cases, check every applicable stage against the actual scope. A federal hosted system needs the federal and hosted reviews for the combined boundary, including the agency decision. Prior local evidence needs a fresh applicability review. A role entitled to review a packet does not automatically have authority to approve risk.

**Trust inventory.** Supply an independently protected JSON file with `catalog_sha256` for the exact reviewed register bytes, `binary_sha256` for the measured client, and `scope_sha256` for the approved deployment inventory. Include the customer, OS builds, policy and trust digests, broker and model measurements, data classes, suppliers, system boundary and period in that inventory. Include `reviewers`, an object mapping the register's reviewer roles to distinct 64-character lower-case hex Ed25519 public keys. Keep all keys separate from the product's keys. Remove expired or compromised keys and re-evaluate affected decisions. The packet verifier authenticates the supplied digests. Operations must reconcile them to the actual deployment.

**Evidence procedure.** Each `ID.bin` is a nonempty protected artifact or a signed manifest referencing independently retained evidence. Use a separate private directory outside the checkout. Preserve original auditor reports and authority records. Reviewers must check the actual evidence, current applicability, period, outstanding exceptions, risk owner, expiry and remediation before signing. When a requirement is inapplicable, include the responsible authority's dated rationale. No entry can be silently skipped. Store negative decisions in the risk register and withhold acceptance.

```sh
python3 -B tools/enterprise/assurance.py local --packet "$PACKET" --trust "$TRUST" \
  --statement DEVICE --expires "$EXPIRY_UNIX" > "$REVIEW/DEVICE.statement"
```

The statement is canonical UTF-8 JSON without a trailing newline. It contains an acceptance decision for review, the evidence hash, control, stage, role, deployment pins, issue time and expiry. Have the designated reviewer sign the exact bytes using the independent Ed25519 signing service only after approval. Store `DEVICE.json` with exactly two fields, `body` containing the original statement as a JSON string and `signature` containing the hex signature. Repeat for every applicable control using the target stage. Then check the packet.

```sh
python3 -B tools/enterprise/assurance.py local --packet "$PACKET" --trust "$TRUST"
```

Exit 0 indicates complete, current signatures and matching evidence hashes. Exit 2 lists missing or rejected items. Invalid trust configuration or invocation also fails. The verifier cannot judge the content of reports, check qualifications or grant access. It is an offline input to change management. Enforce independent sign-off and revocation through the customer release and access systems.

## Closure sequence

1. **Scope before enrollment.** Security, privacy and procurement approve the threat model, asset inventory, processing purposes, contract boundaries, suppliers and role separation. Complete the [framework decisions](COMPLIANCE_REVIEW.md#framework-review), including bank-specific obligations. Assess whether CI or source privileges can affect payment security even without card data.
2. **Validate both endpoint images.** Record OS-specific CIS benchmark versions, selected profiles, scans, manual checks, deviations and expiration dates. Verify the signed binary, enrollment, sandbox, network controls, identity and model measurements using actual managed accounts. Demonstrate that an unapproved executable cannot read the test workspace.
3. **Exercise failure and recovery.** Use synthetic markers to test request minimization, holds, restored backups, revocation during work, loss of collector, key rotation, broken signatures and interrupted sealing. Record response owners, times, affected records, containment, notification decisions, recovery targets and evidence of remediation. Never discard records under hold during these tests.
4. **Operate and assess.** Collect dated sample populations over the agreed period. Review access, changes, exceptions, supplier status, vulnerability remediation and evidence delivery. Have independent assessors evaluate design and operation. Track gaps to owners and deadlines, independently retest and secure the appropriate decision for each data class. Include relevant service organization examinations, scoped payment determinations, privacy records, healthcare safeguards and agreements.
5. **Federal workstream.** Confirm contract-authorized CUI categories and required revisions. Map all applicable controls and parameters to implementations and inherited controls. Produce the customer system security plan, assessment plan and report, remediation plan, monitoring deliverables and authority decision. Match required cryptography to validated modules and approved environments. Cost High enhancements separately. Reassess any cloud component under the agency's applicable FedRAMP path.
6. **Expand only after local qualification.** For a private server require separate service authentication, mutual TLS, network segregation, tenant and data isolation, logging and deletion tests, and no public fallback. For hosted management, design a new boundary with explicit schema rejection of prompts, code, inference, paths and user free text. Obtain separate operational, independent and agency assessments as applicable. Neither path is enabled by completing a packet.

Repeat affected checks after changes to builds, policy, device images, identities, keys, infrastructure, model, data classification or legal obligations. Preserve the signed scope and original evidence for each past decision.
