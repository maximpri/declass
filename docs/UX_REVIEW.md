<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Declass UX review · 26 December 2026

**Verdict.** The standard terminal workspace has a distinctive privacy inspector and useful keyboard controls. I would hold a best-in-class claim for both editions. The weakest moments are deciding whether to authorize an edit, verifying where data went and recovering from an Enterprise refusal.

## What I tested

I used local 0.5.0 development binaries on macOS arm64 with disposable workspaces and a clean configuration. I inspected terminal layouts at 64×18, 80×24, 100×30 and 120×36, including resize during approval. A scripted loopback model requested a one-line replacement of a synthetic Rust file. I checked the resulting file and audit records. I also measured the JSON output from the [signed Enterprise fixture](../tools/enterprise/smoke.py) and ran the Enterprise binary without enrollment.

I compared those observations with published product documentation. I did not run other agents, test a production enrollment or conduct a user study or assistive technology assessment. The findings support a design review. They cannot establish a market ranking, compliance or a tenfold advantage.

## Findings in priority order

### 1. Show the consequence before asking for consent

At 80×24 the proposed code was hidden when approval was required. These lines were visible together, with spacing condensed.

```text
approval needed (oversight.approve = all)
  write_file: writes a file
  path: ledger.rs (45 bytes)
› 1  No, deny
  2  Yes, allow

1 request · running write_file ledger.rs
! APPROVE  │ BUILD · turn 0 · 0 of 1500 requests
```

At 100×30 a proposed addition was visible behind the dialog. At 80×24 it appeared after I denied the operation. The transcript labeled it failed and displayed instructions intended for the agent. The file was unchanged. Enter on the default choice and Escape both denied the edit in separate trials.

Keep default denial. Show **Awaiting approval** everywhere until a decision. Put a scrollable before/after diff, operation, destination and applicable rule in the decision view. Give protected content an authorized local review path without copying raw content into retained evidence. After a denial say **Denied · file unchanged** when verified. Keep single-turn and cumulative counters visibly distinct. See the [dialog](../crates/declass-tui/src/workspace/view.rs#L797), [keyboard handling](../crates/declass-tui/src/workspace/mod.rs#L1001) and [approval description](../crates/declass-cli/src/approve.rs#L45).

### 2. Use one vocabulary for data destinations

The local-only session header said no frontier. Leaving the session reported two frontier requests. Both audited requests targeted the loopback test endpoint. This is a labeling defect. The observation gives no indication of a cloud transfer. The [exit messages](../crates/declass-cli/src/chat.rs#L1468) should draw from the same destination classification as the privacy inspector.

At 80 columns the security banner ended mid-phrase. At 64 columns it cut off part of the cloud status. Prefer a compact first line such as **On-device · Cloud off · Approval required** when true. Distinguish a customer server from an on-device model. Use separate counters for local and cloud requests, with unknown states labeled explicitly. Preserve the existing distinction between permission to transmit and confirmed receipt.

### 3. Give Enterprise users an answer they can act on

On an unenrolled machine, `policy check`, `identity status`, `doctor`, `compliance status` and `scan` returned identical JSON. Five of eight product commands had no description in top-level help. A successful synthetic scan returned 1,385 characters in a single JSON line, roughly 18 rows at 80 columns. The signed body is a string inside the receipt. See [command definitions](../crates/declass-cli/src/enterprise.rs#L51) and [receipt output](../crates/declass-cli/src/enterprise.rs#L609).

Preserve the signed bytes and current automation contract. Add an explicit human view with the verdict, what ran, the affected scope, the next permitted action and an opaque support reference. Give administrators separately authorized details. Avoid exposing identity claims, paths, policy secrets or customer content. A safe preflight refusal could read **Workspace access blocked. No scan ran. Contact endpoint support with this reference.** Only state that no scan ran when the client knows that.

### 4. Let people choose the data boundary first

On a fresh standard setup, local-only was the 15th choice under cloud providers. At 80×24 I needed 14 Down presses to reach it. At 64×18 the opening page omitted the network-grant explanation. The larger view said no server existed while also explaining that discovery required a grant. See the [setup screen](../crates/declass-tui/src/setup.rs#L1241) and [discovery logic](../crates/declass-cli/src/setup_screen.rs#L101).

**Follow-up, 27 December.** The [new first-run screen](assets/setup.png) puts Local only one Down press away. I checked the CLI in isolated macOS terminals from 44×14 through 275×78. A loopback test server on a custom port saw zero requests before authorization. Enter left the owner config alone. After an explicit permission review and a fresh launch, setup offered the two distinct chat models in the test listing. With the service stopped, a synthetic Ollama manifest appeared as an on-disk hint. The Enterprise row opens enrollment instructions for the separate build. Linux and assistive technology still need interactive validation.

### 5. Preserve the privacy inspector and reduce repeated notices

The [recorded Privacy view](assets/demo/privacy.png) connects a file action to the permitted outbound representation and explains what stayed local. That is the strongest part of the product. Its summary and full record are worth preserving. Two consecutive multi-line notices about unchanged filtering results compete visually with the actual edit and tests. Collapse unchanged repeats into a count, keep new disclosures prominent and retain all underlying events. The [panel](../crates/declass-tui/src/workspace/panel.rs#L81) opens automatically at 110 columns. Make the same information easy to discover below that width.

## Workspace follow-up · 27 December

I retested the [session start](assets/workspace.png) and [edit review](assets/approval.png)
with a synthetic loopback service on macOS. On an 80×24 terminal the review displayed the
old and new expressions together. I verified that Esc left the file unchanged, selecting
Allow once and confirming changed it, and resizing to 64×18 before pressing Enter denied
the request. The Privacy panel showed the local approval record. The
exit line identified local model requests. The process used synthetic repository data.

The [terminal regression](../crates/declass-cli/tests/chat_session.rs) exercises the real
transcript reader. It checks for the proposed write before the file exists and confirms
that execution follows the decision. The Ratatui tests cover long previews, ambiguous call
identifiers, hidden content, preserving a draft through the Privacy panel, and selection
in filtered settings. When a tool identifier is ambiguous, the dialog omits the preview.
The protected-file flow continues to withhold content.

The Enterprise fixture exercises both successful and blocked scans with `--human`. It
independently verifies JSON receipts in the default mode. An early refusal has no signed
reference and does not establish whether a command reached the execution phase.

Linux terminal behavior, assistive technology testing, production enrollment and a
controlled comparison still need independent validation.

## External benchmarks

| Reference | Relevant interaction | Implication for Declass |
| --- | --- | --- |
| [Codex CLI](https://developers.openai.com/codex/cli/features/) | Session status, permissions and review are available in the session. | Make the effective policy and the next review action easy to reach in either edition. |
| [Claude Code checkpoints](https://code.claude.com/docs/en/checkpointing) | Users can choose whether to restore code, conversation or both where supported. | Preview the precise rollback scope. [Declass undo](USAGE.md#coding-with-declass-the-workspace) excludes changes made by commands. |
| [GitHub Copilot CLI](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference) | Dedicated diff navigation and a screen-reader mode. | Test approval, interruption and recovery with speech output as well as keyboard input. |
| [VS Code agent change review](https://code.visualstudio.com/docs/agents/run/review-code-edits) | Supported editor sessions allow decisions per change, file or set of edits. | Make the unit of review explicit, particularly for a whole-file overwrite. This is an editor comparison. |

The [Command Line Interface Guidelines](https://clig.dev/) support offering clear recovery steps alongside machine output. [Microsoft's human–AI interaction research](https://www.microsoft.com/en-us/research/blog/guidelines-for-human-ai-interaction-design/) emphasizes understandable behavior and efficient correction. For federal evaluation, scope the applicable [Revised Section 508 standards](https://www.access-board.gov/ict/) with the customer. Keyboard shortcuts and color controls alone cannot establish accessibility.

## Proposed acceptance tests

- Repeat allowed, denied, interrupted and expired actions at each width above. A user must be able to inspect the full permitted change and reach Deny without resizing. No pending action may appear executed.
- Reconcile the header, session history, exit summary and audit against known destinations for on-device, private server and hybrid fixtures where supported. Require zero discrepancies.
- Compare the exact signed output before and after introducing a human view. Verify that support references reveal no customer content and a developer cannot retrieve restricted administrative details.
- Test with developers, security reviewers and endpoint administrators using matched tasks. Include VoiceOver and a supported Linux screen reader. Record time to the first safe task, wrong approvals, wrong destination answers, successful recovery and requests for help.
- Hold a comparative claim until a controlled head-to-head trial measures a defined outcome. A tenfold claim would need an explicit denominator, comparable tasks and evidence that safety and task completion did not regress.
