<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Declass compliance review

**26 December 2026 · Declass 0.5.0 · source `10edbe385a564ac5a04c3397c24e79c1289e561a`**

This review records the baseline at the revision above. The subsequent
[enterprise pilot](ENTERPRISE.md) adds a separate enforced command surface.
The [control register](enterprise-controls.json) maps the original findings
to implementation work and outstanding evidence. No finding is closed by this note.

**Limit evaluation to isolated, managed workstations with synthetic repositories.** Keep production payment systems, electronic protected health information (ePHI), real customer records and sensitive government workloads out of the pilot. The strongest configuration narrows where code can go. It still leaves a readable copy of requests on the endpoint and relies on the operator to secure the model, identities and evidence.

**Separate the security record from the request body first.** In a local test, deleting the run left the original prompt in a healthy five-record audit log. Extending the retention of that log to satisfy an audit requirement could also extend the retention of regulated content.

[Findings and owners](#findings-and-owners) · [Framework review](#framework-review) · [Banking considerations](#banking-considerations) · [Verification record](#verification-record) · [Recorded observations](evidence/reviews/compliance-2026-12-26.json)

| Framework | Decision before production |
| --- | --- |
| [SOC 2](#soc-2) | Define the service boundary and obtain evidence of control operation for the relevant period. |
| [FedRAMP](#fedramp) | Have the agency scope each cloud service and document its authorization decision. |
| [PCI DSS](#pci-dss-v401) | Determine whether the agent can affect payment systems through source, builds or privileged access. |
| [NIST](#nist) | Select the system baseline and test inherited as well as application controls. |
| [GDPR](#eu-gdpr) | Establish lawful use, limit collection and demonstrate deletion or justified retention across all copies. |
| [HIPAA](#hipaa) | Determine ePHI flows, validate safeguards and secure required business associate agreements. |
| [CIS Benchmarks](#cis-benchmarks) | Obtain a versioned hardening report for each host and runtime in scope. |

## Scope and deployment decision

This is a technical readiness review of the standalone CLI, its configuration, storage, release path, tests and operating guidance. It samples relevant controls. It provides no legal determination, audit opinion, certification or agency authorization. Applicability depends on the customer, jurisdiction, data, contracts and exact deployment. The term SOC here means SOC 2. The healthcare review covers US HIPAA.

| Deployment | What the source enforces | Decision for this review |
| --- | --- | --- |
| Unmanaged CLI | Hybrid by default. Destination grants and filtering apply. Explicit passthrough with `--no-privacy` is available by default. Routine action approval and finish review default to off. | Keep out of regulated workflows. A user selecting top clearance alone does not establish the managed controls. |
| Signed `bounded` policy | Requires valid signatures, disables passthrough and limits all six network channels. Additional restrictions depend on signed settings. | Assess each endpoint, integration and allowed data flow separately. Filtering can miss values or disclose meaning. |
| Signed `restricted-local` policy | Requires two distinct signing keys at minimum, top clearance, one loopback model destination, approvals and blocking review. Disables agent commits, command networking, web, MCP, plugins, skills, language servers, subagents and external scanners. | Preferred pilot once the binary, enrollment, host and model are independently controlled. No machine enrollment was exercised in this review. |
| Hosted model, managed service or embedded client | An external service has its own storage, administration and data flows. An embedder selects its policy source. | Reassess the actual service or integration. No provider control or customer contract was verified. |

See the [profile checks](../crates/declass-cli/src/managed.rs#L156-L268), [unmanaged settings](../crates/declass-config/src/lib.rs#L261-L268), [review defaults](../crates/declass-config/src/lib.rs#L816-L841), [approval default](../crates/declass-config/src/lib.rs#L1270-L1277) and [security design](SECURE_BY_DESIGN.md).

**Data boundary.** A review must follow the task, source, attachments and tool output through the agent into the model service, generated files and development pipeline. Include hidden workspace state, owner state, credentials, endpoint backups, exported evidence and provider diagnostics. A local listener can forward requests. Declass cannot establish downstream use from an address or model name.

## Findings and owners

P0 findings block the proposed use of real regulated data or access to regulated systems. P1 findings require closure or an approved, tested alternative before production rollout. These are review priorities. Each owner below is a proposed assignment. A missing operating record means the control remains unverified.

### F1 · P0 · Prompt content survives raw-run deletion

**Observed and confirmed in source.** A synthetic marker from a top-clearance prompt appeared in `run.json`, `transcript.jsonl` and the audit file. After `purge RUN_ID`, the first two files were gone. The audit bytes were identical and the marker remained. Verified metadata export omitted it. This is the [documented purge scope](OPERATIONS.md#storage-and-retention).

- [Audit requests](../crates/declass-boundary/src/audit.rs#L38-L51) contain the post-gate body with image data replaced by digests. Top clearance can include raw text. The [placeholder vault](../crates/declass-boundary/src/vault.rs#L141-L146) persists a reversible mapping as JSON. [Owner-only permissions](../crates/declass-fs/src/private.rs#L1-L44) limit access. These writes do not encrypt the content at the application layer.
- [Defaults](../crates/declass-config/src/lib.rs#L1252-L1268) set 14 days for raw-run eligibility and 90 days for audit review. [Retention reporting](../crates/declass-cli/src/operations.rs#L556-L598) deletes nothing. [Purge](../crates/declass-agent/src/purge.rs#L113-L122) removes the selected run directory. Audit logs, anchors, generated files, derived classifications and backups have independent lifecycles.

**Product security and records management** should make a content-free audit mode enforceable at capture. Keep identity, decision, action, time, target reference, policy and outcome. Separate any justified forensic content with restricted access, encryption, key custody and short expiry. Define deletion, hold and restore procedures per store. Demonstrate with a synthetic marker that prohibited content never reaches retained evidence, expired copies stay gone after restore and required audit events remain verifiable. Preserve existing records subject to investigation or hold.

### F2 · P0 · Enrollment and software provenance need external enforcement

**Observed and confirmed in source.** The signed example validated as a candidate. The installed-policy check returned 2 and an unmanaged run still completed. A [missing policy directory](../crates/declass-cli/src/managed.rs#L47-L68) permits unmanaged startup. A present invalid enrollment stops configuration loading. [Reloads pin the original identity](../crates/declass-cli/src/managed.rs#L271-L304). The administrator advances the minimum revision. Policy expiry denies new network decisions but does not terminate active work.

The [release workflow](../.github/workflows/release.yml#L2-L8) builds unsigned candidates. The [installer](../install.sh#L78-L91) permits unsigned previews when no signer file is configured. [Signed builds](../tools/release.sh#L3-L21) and offline verification exist separately. A signed policy alone cannot establish which executable interpreted it.

**Endpoint and release engineering** should allow only an approved binary, verify the release signer independently and gate access to protected workspaces on machine enrollment. Match both trust and policy digests against a protected inventory using the [machine check](MANAGED_POLICY.md#enroll-through-device-management). Prove that access is denied for an unsigned build, absent enrollment, stale version, wrong digest or expired policy. Exercise emergency session termination and restart. Record separate signer custodians and key rotation.

### F3 · P0 · Privileged approvals lack reliable individual attribution

**Source evidence.** The [approval path](../crates/declass-agent/src/oversight.rs#L502-L532) distinguishes `operator` from `no_terminal`. The two signing keys authorize policy bytes. Neither record identifies the person approving a particular write. [Provider credentials](../SECURITY.md#trust-assumptions) belong to the owner environment and have a separate revocation lifecycle.

**Identity and access management** should bind every run and approval to a unique authenticated user, managed device, authorized repository and policy revision. Enforce least privilege and applicable multifactor authentication through the workstation, repository and service controls. Demonstrate two distinguishable operators, removal of a departed user's access and credentials, and an independent reviewer for release promotion. Keep the identity mapping access-controlled.

### F4 · P0 · The local model and downstream recipients need their own controls

**Source evidence with external dependencies.** [Network policy](../crates/declass-network/src/lib.rs#L142-L186) requires exact destination grants and records the decision before proceeding. Outside the restricted profile, the [local role](../crates/declass-provider/src/endpoint.rs#L117-L157) can use approved remote hosts, including plaintext HTTP with an explicit opt-in. Hybrid [filtering](SECURE_BY_DESIGN.md#1-outbound-requests-have-one-checked-path) reduces disclosure. An allowed request does not prove the recipient's identity, retention practices or onward transfers.

**Infrastructure, procurement and privacy** should identify the listener, service account, runtime, model artifact and administrators. Verify their provenance and restrict the service's own outbound access and logs. Prohibit off-host plaintext. Test expected traffic from both client and model with synthetic tasks. For each recipient document purpose, data classes, region, subprocessors, training limits, incident notice and deletion terms. Obtain the applicable approvals and contracts before opening a route.

### F5 · P0 · A valid audit chain can omit important events

**Source evidence.** The [request gate](../crates/declass-boundary/src/gate.rs#L328-L337), [managed-policy event](../crates/declass-cli/src/managed.rs#L305-L324) and network decision require successful recording. Other paths, including [approval](../crates/declass-agent/src/oversight.rs#L511-L530), [review](../crates/declass-agent/src/review.rs#L833-L852) and [run completion](../crates/declass-agent/src/run.rs#L468-L473), call [`record`](../crates/declass-boundary/src/audit.rs#L1379-L1389), which warns on write failure. An intact chain verifies the entries present. It cannot establish completeness or independent custody.

| Evidence source | Useful for | Limitation |
| --- | --- | --- |
| [`audit check` and `audit export`](../crates/declass-cli/src/operations.rs#L202-L310) | Checking a snapshot against the chain and owner anchor, exporting event types and numeric or Boolean metrics | The minimized export omits string fields such as policy digests and actor identity. A privileged party with both stores can replace local evidence. |
| [`audit events`](../crates/declass-cli/src/operations.rs#L457-L527) and [Sigma rules](../detections/sigma/README.md) | Investigating security decisions and correlating selected pseudonymous fields | Events are read separately from verification. Review remaining fields before forwarding. A prior check does not bind a later read to the same snapshot. |
| [Network decisions](../crates/declass-network/src/lib.rs#L158-L181) and [configuration changes](../crates/declass-config/src/lib.rs#L1872-L1875) | Reconstructing policy and endpoint activity | Separate owner logs sit outside the run chain. A decision to allow a destination establishes neither delivery nor what the service retained. |

**Product engineering and security operations** should require durable recording before sensitive actions, alert on missing terminal events and send minimized, verified records to independently administered storage. Correlate actor, device, binary, run, policy, decision, resource, result and synchronized time. Demonstrate a denied action when its required audit write fails, a detectable collection gap, successful recovery and an investigator retrieving a complete sample without prompt bodies.

### F6 · P1 · Strict review can pass while directories remain unexamined

**Observed and confirmed in source.** A rules-only scan with both failure flags passed with one excluded `vendor/` directory. An unsupported text file outside it caused exit 2. The [built-in rules](../crates/declass-review/src/lib.rs#L107-L109) cover six extensions (`py`, `rs`, `js`, `jsx`, `ts`, `tsx`). The [inventory](../crates/declass-agent/src/review.rs#L83-L163) has [limits](../crates/declass-agent/src/review.rs#L14-L18) of 20,000 entries, 256 KiB per file and 16 MiB total. It counts selected excluded directories separately. Finish review compares against a run baseline. A repository scan starts with an [empty baseline](../crates/declass-agent/src/review.rs#L899-L915).

**Application security and CI owners** should bind each [scan summary](../crates/declass-cli/src/scan.rs#L298-L309) to the reviewed revision and expected policy digest. The summary omits commit and dirty state, so record these independently. Reject missing results, unexpected exclusions and incomplete coverage. Account for every excluded path against a separate inventory. Require independent review and appropriate checks for unsupported languages, dependencies, deployment configuration and generated artifacts. Run these outside the restricted agent. Retain the approvals, test results, software bill of materials, signed release manifest and remediation decisions.

### F7 · P1 · Operating effectiveness still needs evidence

**Evidence gap.** The repository contains [build checks](../tools/gate.sh#L22-L47), [reporting and response targets](../SECURITY.md#reporting-a-vulnerability), [audit monitoring guidance](OPERATIONS.md#check-integrity-for-an-external-alert) and a [security review brief](SECURITY_REVIEW_BRIEF.md). No customer evidence of sustained operation was examined.

**Service owners and risk management** should provide asset and supplier inventories, risk decisions, patch and exception records, access reviews, incident exercises, restore results, independent assessment findings and retests. Demonstrate revoking a model service, accounting for affected runs, preserving evidence and recovering within approved time and data-loss objectives. Recheck after changes to the client, policy, model, host, provider or data scope.

## Framework review

### SOC 2

**Partial technical support.** Define the service organization, service commitments, system boundary, subcontracted services and customer responsibilities first. For customer-operated software, request reports for relevant service providers and assess the customer's own controls. A CPA evaluates design at a specified date for Type 1 and operating effectiveness over a period for Type 2. The repository supports neither opinion on its own. [AICPA description criteria](https://www.aicpa-cima.com/resources/download/get-description-criteria-for-your-organizations-soc-2-r-report) and [SOC 2 examination guide](https://www.aicpa-cima.com/cpe-learning/publication/soc-2-reporting-on-an-examination-of-controls-at-a-service-organization-relevant-to-security-availability-processing-integrity-confidentiality-or-privacy).

| Criteria | Declass contribution | Evidence to obtain |
| --- | --- | --- |
| CC1–CC5, CC9 | Threat model, policy and response guidance | Named owners, oversight, risk assessment, supplier monitoring and tested continuity plans (F4, F7) |
| CC6 | Restricted policy, sandbox and destination grants | Joiner, mover and leaver samples, privilege reviews, device and approval attribution (F2–F4) |
| CC7, CC8 | Chained logs, review gates, change tests and signing tools | Incident follow-through, alert reviews, approved changes and deployed artifact reconciliation (F2, F5–F7) |
| C1, A1, PI1 and privacy criteria where selected | Classification, minimized export and recovery features | Disposal evidence, restore tests, complete and accurate processing checks and privacy request records (F1, F5–F7) |

This mapping uses the [2017 Trust Services Criteria with revised 2022 points of focus](https://www.aicpa-cima.com/resources/article/2017-trust-services-criteria-with-revised-points-of-focus-2022). The [October 2026 update](https://www.aicpa-cima.com/news/article/aicpa-proposes-update-of-soc-2-r-trust-services-criteria-to-enhance-the-relevance-usability-and-value-of-cpas-reports) is a proposal. Consider [SOC 1](https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-1) separately if a service bears on customers' internal control over financial reporting.

### FedRAMP

**Decide scope per agency use case.** Separately delivered client software operated solely by the agency generally falls outside the cloud offering. The agency still evaluates the workstation and its use within the information system. An external model API, managed agent, telemetry or support service handling federal information on the agency's behalf requires its own scope determination. See [FedRAMP scope](https://www.fedramp.gov/2026/scope/) and [minimum assessment scope](https://www.fedramp.gov/2026/reference/minimum-assessment-scope/).

For an in-scope cloud service, obtain the actual offering, features, regions, dependencies, applicable impact level or class, [Marketplace status](https://www.fedramp.gov/2026/reference/marketplace-listing/), package, shared responsibilities, assessment results, remediation plan and ongoing monitoring evidence. Confirm the applicable Rev5 or 20x transition dates. The hosting platform's status alone does not establish coverage of the model API. Record the [agency risk decision](https://www.fedramp.gov/2026/agencies/use/). None of that service evidence was reviewed here (F2–F5, F7).

Where validated cryptography is required, identify the exact modules, versions, operational environments and approved modes protecting data and keys. Match these to [NIST CMVP records](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules). Algorithm names, SSH signatures and HTTPS settings alone cannot establish module validation.

### PCI DSS v4.0.1

**Keep the pilot outside the cardholder data environment (CDE) and its deployment path.** Trace access to source, build systems, credentials and release privileges. A service can [affect payment security without receiving card data](https://www.pcisecuritystandards.org/faqs/1579/). Confirm segmentation, responsibilities and validation scope with the entity's PCI lead or assessor using the [PCI SSC standard](https://www.pcisecuritystandards.org/document_library/?class=pcidss&doc=pci_dss).

| Requirements | Assessment and evidence required |
| --- | --- |
| 3.2, 3.3.1, 3.5.1, 4.2.1 | Prohibit live account data in prompts, fixtures, snapshots and logs. For an ordinary merchant, [sensitive authentication data](https://www.pcisecuritystandards.org/faqs/1154/) such as card verification codes cannot be stored after authorization even when encrypted. [Stored PAN](https://www.pcisecuritystandards.org/faqs/1222/) must be unreadable. Require strong cryptography for PAN over open public networks. Placeholder substitution cannot protect all stored copies (F1, F4). |
| 6, 7, 8 | Keep a change approval and independent secure-code review record. Demonstrate least privilege, unique identities and required MFA for CDE access. Verify separately who can merge or deploy the output (F2, F3, F6). |
| 10.2–10.5 | For required in-scope audit history, prove user attribution, protection, timely review, **at least 12 months of retention with the latest three immediately available** and a retrieval test. The 90-day reminder proves none of these. Retain compliant events without payloads (F1, F3, F5). |
| 11, 12 | Obtain applicable security testing, scope confirmation, supplier oversight and incident response records. A Declass code review cannot satisfy infrastructure testing or provider validation (F4, F6, F7). |

### NIST

**Partial alignment with selected outcomes.** Establish the system owner, categorization, applicable baseline, control inheritance and assessment plan. The following maps the [Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework) to selected [SP 800-53 Rev. 5 controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final). Use [SP 800-53A Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final) to examine artifacts, interview operators and test controls.

| CSF function | Selected controls | What remains to demonstrate |
| --- | --- | --- |
| Govern | PM-9, SR-3 | Risk acceptance, supplier obligations and reassessment triggers (F4, F7) |
| Identify | CM-8, RA-3 | Inventory models, extensions, data stores and affected pipelines, then assess their risk (F1, F4, F6) |
| Protect | AC-2/6, IA-2/5, CM-6/7, SC-7/8/13/28 | Verify enrollment, identity lifecycle, boundaries, transport, keys and protection at rest across the deployed system (F1–F4) |
| Detect | AU-2/3/6/9/11/12, SI-4 | Demonstrate attributable, complete, independently protected logs and monitored alerts (F3, F5) |
| Respond | IR-4/6 | Rehearse containment, impact analysis and contractual or regulatory escalation (F7) |
| Recover | CP-9/10 | Restore approved state, reconcile evidence and ensure expired data stays out of service (F1, F7) |

For [SSDF v1.1](https://csrc.nist.gov/pubs/sp/800/218/final), map check criteria (PO.4), release integrity (PS.2), code review and executable testing (PW.7–8) and remediation (RV.1–3) to dated evidence for **both Declass and the software it changes**. Keep tests and exception dispositions with the specific build. For controlled unclassified information on nonfederal systems, check the contract and applicable [SP 800-171 revision](https://csrc.nist.gov/pubs/sp/800/171/r3/final) separately.

### EU GDPR

**Personal data may enter through developer identities, file paths, tickets, test records and logs even in a code-only project.** Treat linkable placeholders and stable hashes as potentially personal. The [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/) applies according to the processing and territorial scope. Running locally does not remove those questions.

| Articles | Required decision or exercise |
| --- | --- |
| 3, 5, 6, 9, 25, 30 | Determine scope, purposes, lawful basis and any special-category condition. Keep processing records where required. Minimize capture by default and justify each retention period (F1, F3). |
| 12–22 | Exercise notice, access, correction, restriction and erasure workflows as applicable. Trace a synthetic subject across generated files, vault, logs, provider and restores. Document exceptions and preservation obligations. Run deletion alone is insufficient (F1). |
| 28, 44–49 | Determine [controller and processor roles](https://www.edpb.europa.eu/sme/learn-the-basics/data-controller-or-data-processor_en) by activity. Obtain required processing terms and subprocessor approvals. Assess international transfers, including remote support, and document a valid mechanism and supplementary measures where needed (F4). |
| 32, 35 | Test security and recovery against the assessed risk. Document screening and complete a data protection impact assessment before processing likely to create high risk (F1–F5, F7). |
| 33–34 | Rehearse [breach handling](https://www.edpb.europa.eu/sme/assess-the-risks/data-breaches_en). A processor informs the controller without undue delay. Unless risk to people is unlikely, the controller notifies the supervisory authority without undue delay and, where feasible, within 72 hours of awareness. Assess prompt individual notice for high risk and document exceptions (F7). |

### HIPAA

**Keep ePHI out pending a covered entity or business associate review.** Identify who creates, receives, maintains or transmits ePHI and for whom. Review permitted uses, minimum necessary where applicable and [business associate agreements for cloud services](https://www.hhs.gov/hipaa/for-professionals/special-topics/cloud-computing/index.html). Even a provider storing encrypted ePHI without the key can be a business associate. A software license alone does not decide these roles.

- **45 CFR §§164.308, 164.310, 164.314.** Obtain the risk analysis, workforce access and termination records, workstation and media controls, contingency test and required agreements. Include model hosts, support access, endpoint backups and exports (F1–F4, F7).
- **§164.312.** Test unique user identification, emergency access, audit controls, integrity, authentication and transmission safeguards. Document the encryption assessment and any justified alternative for addressable specifications. Terminal approval alone cannot evidence these controls (F1, F3–F5).
- **§164.316.** Retain required Security Rule documentation for six years from creation or the date last in effect, whichever is later. This does not create a six-year requirement for every prompt or audit payload (F1, F7).
- **§§164.400–414, 164.502 and 164.504.** Rehearse incident classification, assessment of unsecured PHI, business associate escalation and required notifications. Coordinate with the organization's privacy officer (F4, F7).

See HHS guidance on the [Security Rule](https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html), [Privacy Rule](https://www.hhs.gov/hipaa/for-professionals/privacy/laws-regulations/index.html) and [Breach Notification Rule](https://www.hhs.gov/hipaa/for-professionals/breach-notification/index.html). This review treats the [Security Rule proposal](https://www.hhs.gov/hipaa/for-professionals/security/hipaa-security-rule-nprm/index.html) as proposed. Track the separate [2026 Privacy Final Rule](https://www.hhs.gov/hipaa/for-professionals/privacy/2026-privacy-final-rule/index.html) against its effective and compliance dates.

### CIS Benchmarks

**Host conformance unassessed.** The test host reported macOS 27.2.1 arm64. The matching catalog entry was [Apple macOS 27 Golden Gate v1.0.0](https://www.cisecurity.org/benchmark/apple_os). No workstation settings scan was performed. For Linux, select the deployed distribution and version, for example [Ubuntu Linux 24.04 LTS v2.0.0](https://www.cisecurity.org/benchmark/ubuntu_linux) only on that release. If a model service runs under Docker, separately evaluate the [Docker Benchmark](https://www.cisecurity.org/benchmark/docker) and host.

1. Record asset identity, OS build, benchmark version, applicable [profile](https://www.cisecurity.org/cis-benchmarks/cis-benchmarks-faq) and rationale. Start with Level 1 where appropriate and evaluate Level 2 against sensitivity and compatibility.
2. Collect a dated per-recommendation report using CIS-CAT or an equivalent assessment. Resolve manual checks. Prioritize storage encryption, updates, local accounts, locking, firewall, sharing, audit configuration and time synchronization.
3. Separately test Declass on the hardened image. Verify policy ownership and permissions, session isolation, sandbox availability, loopback service ownership, egress rules, log collection and backup exclusions. Treat these as product checks. They do not substitute for benchmark recommendations.
4. Record exceptions with compensating measures, owners and expiry dates. Retest after remediation and image changes (F1–F5, F7).

## Banking considerations

These are additional procurement questions. Apply them only where the institution and relationship fall within scope.

- **Canada.** For federally regulated financial institutions, align the development and recovery evidence with [OSFI B-13](https://www.osfi-bsif.gc.ca/en/guidance/guidance-library/technology-cyber-risk-management). Include model and hosting arrangements in [B-10](https://www.osfi-bsif.gc.ca/en/guidance/guidance-library/third-party-risk-management-guideline) risk assessments, monitoring and exit planning.
- **United States.** Under the [interagency third-party risk guidance](https://www.occ.gov/news-issuances/news-releases/2023/nr-ia-2023-53a.pdf), document which parties operate the agent or model, the bank's due diligence, contract controls, monitoring and termination plan.
- **European Union.** For in-scope financial entities, assess the provider arrangements under [DORA Articles 28–30](https://eur-lex.europa.eu/eli/reg/2022/2554/oj?uri=CELEX%3A32022R2554). Identify critical or important functions, maintain the applicable ICT contract register and evaluate concentration, audit rights and exit provisions.

## Verification record

The [sanitized observations](evidence/reviews/compliance-2026-12-26.json) record the source revision, local debug binary digest, platform, exit codes and measured results. The following checks were repeated in disposable Git workspaces with isolated owner configuration and synthetic content. Only a scripted loopback listener handled model requests. No live provider, customer data, protected network, signed production build or managed fleet was used.

| Check | Result on this build |
| --- | --- |
| Verify the [two-key fixture](../crates/declass-cli/tests/managed_policy.rs#L13-L28) with `policy check --bundle DIR --require-local --json`, then check the machine without `--bundle` | Candidate verified, exit 0. Machine unenrolled, exit 2. No policy was installed. |
| Run `--mode top-clearance` using a unique nonsecret task marker and a [loopback model](../crates/declass-cli/tests/top_clearance.rs#L26-L130) that answers with a single `finish` call | Completed. The request, transcript, run manifest and original audit contained the marker. |
| Compare `audit check RUN_ID`, `audit export RUN_ID` and the original audit bytes before and after `purge RUN_ID` **only in the disposable fixture** | Purge exited 0. Run directory removed. Audit identical, five entries intact and zero unanchored. Both exports identical and marker-free. |
| Run `scan --rules-only --summary --fail-on-high --fail-on-incomplete` on a harmless Rust file, then add `vendor/dep.rs`, then `readme.txt` | Exits 0, 0, 2 respectively. Exclusions rose from zero to one. The text file produced `unsupported_format`. All three summaries reported a null policy digest. |

The runtime checks establish behavior in these cases only. The restricted profile was reviewed in source and through candidate verification. Reproduce on an approved enrolled image before relying on it. Use a monitored synthetic workflow with the actual identity, endpoint, model, logging and backup controls.

**Production decision record.** For each applicable finding, record the owner, scope, configured control, evidence date and location, test outcome, any compensating measure, reviewer and next review date. Require the accountable customer to approve residual risk and confirm applicable legal and contractual requirements. An exception cannot waive a statutory obligation.
