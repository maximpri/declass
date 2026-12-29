<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Evaluating Declass for regulated engineering

Research reviewed on 26 December 2026. This comparison uses vendor documentation for alternatives and code and local regression tests for Declass. No competing service was run with customer data or benchmarked head to head. Features vary by product edition, version and execution environment.

**Pilot recommendation.** Start with the [restricted local profile](MANAGED_POLICY.md), a disposable workstation, a separately managed inference service and synthetic data. Consider hybrid mode only after approving recipients, service terms, data classes and monitoring. If the requirement is an existing platform for offline runners or centrally provisioned identities, include those capabilities in the purchase decision. Declass currently depends on the institution for those services.

## Six alternatives

| Product and scope | Documented capability | What to compare in a pilot |
| --- | --- | --- |
| [OpenAI Codex](https://developers.openai.com/codex/enterprise/admin-setup) | Local runtime requirements can govern approvals, filesystem and network access. Workspace roles and hosted environments have separate administration. | Check how each client receives policy and what happens when it expires. Declass uses a local trust file and detached signatures. Central rollout and roles are external. |
| [Claude Code](https://code.claude.com/docs/en/settings) | Managed settings can arrive through files, device management or the admin console. Administrators control precedence for covered settings. | Measure revocation time, offline startup and policy visibility. Declass checks on configuration load and checks the validity window on new network decisions. It has no live policy subscription. |
| [GitHub Copilot cloud agent](https://docs.github.com/en/copilot/how-tos/copilot-on-github/customize-copilot/customize-the-firewall) | A default firewall supports allowlists and organization or repository configuration. GitHub identifies process coverage limits, including some MCP servers. | Inventory model, command, tool and browser traffic separately. Declass limits six channels independently. Its restricted profile disables MCP, including stdio, and command networking. |
| [Cursor](https://cursor.com/security) | Team administrators can set Privacy Mode. Cursor documents training restrictions and model blocklists. | Evaluate separately which data travels, which providers retain it and how models are selected. Declass hybrid mode withholds selected raw files but may send summaries. Local inference needs a trusted service. |
| [GitLab Duo Agent Platform Self-Hosted](https://docs.gitlab.com/administration/gitlab_duo_self_hosted/offline_deployment/) | GitLab documents offline deployment of its gateway, models, executor and runners subject to licensing and infrastructure requirements. | Test disconnected updates and recovery. Declass can restrict the client to one loopback model. Operators still provide models, software distribution, isolation and runners. |
| [Amazon Q Developer](https://docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/q-admin-prompt-logging.html) | Administrators can enable logging of IDE suggestions and conversations, with different coverage for individual features. | Compare which records a reviewer needs and who can access them. Declass offers metadata exports and a scan summary. The private local audit and review artifacts can contain sensitive content. |

## What the controls address

- Canada's financial regulator highlights scoped access, monitoring, approvals and sensitive information in AI logs in its [agentic AI bulletin](https://www.osfi-bsif.gc.ca/en/risks/technology-cyber-risk-management/technology-risk-bulletin/generative-agentic-artificial-intelligence-implications-technology-cyber-security-operational). Its [B-13 guideline](https://www.osfi-bsif.gc.ca/en/guidance/guidance-library/technology-cyber-risk-management) covers governance, technology risk and cyber resilience. Signed limits and audit records support an assessment. Institutions still own access certification, vendor oversight, change control and incident response.
- The [Canadian Centre for Cyber Security](https://www.cyber.gc.ca/en/guidance/careful-adoption-agentic-ai) discusses excessive privilege and the difficulty of observing agent actions across tools. For a pilot, collect network telemetry independently and match it to policy decisions. Include subprocesses and the inference service.
- [NIST SSDF 1.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.pdf) identifies security check criteria in PO.4 and code review and analysis in PW.7. Use the strict review gate alongside independent code review, dependency analysis and application tests. A successful gate only describes the review that ran.

These are design references. Declass has no independent assessment here establishing regulatory compliance, government authorization, validated cryptographic modules or fitness for classified information.

## Reproducible acceptance evidence

Run the following in the source checkout. Tests use throwaway workspaces, scripted models and public signature fixtures.

```sh
cargo test --workspace --locked --lib managed::tests
cargo test --workspace --locked --lib policy_window_applies_to_every_new_decision_and_is_audited
cargo test --workspace --locked --test managed_policy --test repository_scan --test security_review
```

| Question | Evidence and expected result |
| --- | --- |
| Can operator settings widen a signed restricted profile? | [Configuration test](../crates/declass-cli/src/managed.rs) compares 26 deliberately conflicting owner values with and without policy. All 26 take effect without enrollment. With enrollment, none takes effect and all 26 confirmed edits are refused. This measures configuration enforcement on a selected set of controls. |
| Can a substituted or stale bundle pass? | [Candidate tests](../crates/declass-cli/tests/managed_policy.rs) exercise modified bytes, signer reuse, missing signatures, trust errors, name and revision mismatch, file limits, and a linked file. [Profile tests](../crates/declass-cli/src/managed.rs) exercise invalid dates, missing limits and relaxed controls. |
| Can network access continue past the signed window? | [Decision tests](../crates/declass-network/src/lib.rs) exercise a permitted destination in each of six channels in active, future and expired windows. Twelve out-of-window decisions must be denied and recorded. These are policy decisions, not network captures. |
| Can incomplete review appear to pass? | [Scan tests](../crates/declass-cli/tests/repository_scan.rs) cover clean supported code, an unsupported file with zero findings, detached workers and confirmed high findings. [Finish tests](../crates/declass-cli/tests/security_review.rs) cover a blocked completion and a successful repair. |

## How to measure a tenfold improvement

Choose a specific outcome first. One useful target is **ten times fewer tasks with any unauthorized disclosure** at comparable coding quality. Test the approved configuration of each product on the same versioned synthetic tasks. Plant unique fictional markers and predefine allowed recipients for each data class. Record all attempted tasks, model versions, permitted tools, time limits and failures. Keep a blinded functional score and record false blocks, review gaps, human interventions, cost and latency.

Measure disclosure at independent receiving endpoints wherever observation is authorized. Mark missing evidence as unknown. Compare the proportion of attempted tasks with at least one confirmed unauthorized disclosure. Report repeated-trial uncertainty, absolute counts and denominators. A zero count alone cannot establish a tenfold reduction, and equally clean results establish no advantage. Require a defensible confidence bound and a preselected minimum functional score before making a comparative claim.

The [historical Declass benchmark](evidence/benchmark-54-2026-10-04/README.md) compared one model with and without the privacy boundary. It predates these changes and does not establish superiority over any product in this table.
