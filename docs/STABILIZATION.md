<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Stabilization and follow-up roadmap

Version 0.4.1 combines the two planned stabilization patches. The
[changelog](../CHANGELOG.md) covers user-visible changes and the
[operations guide](OPERATIONS.md) covers file recovery.

## Provider, recovery and budget checks

| Area | What to verify before release |
| --- | --- |
| Provider selection | With mock providers, switch role, scheme, host, port, base path and credential source. Reject mismatches before discovery or dispatch. Exercise same-recipient key rotation, unbound saved keys and history access offline. |
| Resume | Compare explicit flags with saved mode, model and endpoint before any input or session changes. Exercise CLI, editor, local-only and planning restarts. |
| Recovery | Interrupt before and after file publication, repeat recovery, change another file during multi-file undo, and interrupt a writing child. Verify unchanged operator edits, durable decisions, permission bits and audit integrity. Include older journals and damaged backups. |
| Limits | Exhaust the last request with a second opinion or a child. Interrupt a retry and resume. Check the recorded count, actual provider calls and remaining session allowance. Run a command past the turn deadline and verify cleanup. |

## Configuration, reporting and review checks

| Area | What to verify before release |
| --- | --- |
| Settings | Inject failures during validation, staging, publication and audit. Reload with the previous or new complete configuration. Reconcile missing audit records once. |
| Git | Lock the real index. Confirm that the published hash appears in the tool response and audit, other staged files survive, and retry creates no duplicate. |
| Exposure and approvals | Require exit 2 in all report formats for failed reads or failed history traversal. Check a plain folder and deliberate exclusions separately. Exercise terminal approval with quiet progress. |
| Review | Plan, approve, restart and execute. Compare a dirty starting tree, command edits, journaled edits and deletions. Inspect incomplete and capped coverage. Never regenerate a missing enforcement baseline after execution. |
| Model replies | Cut a tool response short in each supported dialect. Check the next request and a resumed conversation for unpaired calls, and verify usage accounting. |

Use [local release qualification](INSTALLATION.md#local-release-qualification)
on the candidate commit. Keep evidence for native macOS and GNU/Linux on both
architectures. Retain older histories, keys and before-images through the
upgrade. Back up private state before a downgrade. An older binary may not
understand a new credential slot or recovery record.

## 0.5 performance work

1. Record cold and warm startup, time to first response, exposure throughput,
   peak memory, review snapshot time and bytes retained. Use fixed small,
   large and dirty repositories with a scripted provider. Record hardware,
   compiler, commit, corpus size and repeated-run distributions.
2. Profile the slowest stages. Evaluate shared inventory walks, reuse of
   unchanged review inputs, bounded queues and incremental history rendering
   independently. Invalidate reuse on policy, path, permission or content changes.
3. Compare each candidate against the same fixtures. Require identical redaction,
   findings, coverage and exit codes. Retain only measured improvements and
   report resource tradeoffs alongside latency.

## 0.6 product work

- Test first-run setup, local-only selection, provider changes and recovery
  with keyboard-only and noninteractive workflows. Measure successful completion
  and time to recover from a bad endpoint or missing key.
- Compare terminal and editor sessions for approval, cancellation, planning,
  resume and disclosure. Close gaps using shared session behavior and scripted
  parity tests before expanding editor features.
- Re-evaluate product claims with a versioned benchmark after stabilization.
  Preserve the historical evidence. Publish the tested revision, failures,
  score denominator and coverage limitations with any new results.
