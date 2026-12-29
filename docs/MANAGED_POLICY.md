<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Signed machine policy

Use this to pilot Declass on managed macOS and Linux workstations with synthetic repositories. An endpoint administrator enrolls the machine. Security reviewers sign the limits. Developers can work within them, including when they choose another owner configuration directory.

**Start with a candidate.** No enrollment is required to check a bundle. Checking one leaves the workstation configuration unchanged. These features are in the source tree and may be newer than the published binary.

## Choose a profile

| Control | `bounded` | `restricted-local` |
| --- | --- | --- |
| Independent signing keys | At least one, subject to the configured quorum | At least two, subject to the configured quorum |
| Policy identity | Enrolled name, minimum revision and signed validity period | Same |
| Passthrough | Prohibited | Prohibited |
| Network | Explicit ceilings on all six channels, intersected with owner grants | One numeric loopback model destination. All five other channels closed |
| Models | Set endpoints and model names in policy to pin them | Local model name and URL pinned. Top clearance mandatory |
| Agent actions | Select approval and commit rules | Ask for commands, writes and execution triggers. Agent Git commits off |
| Extensibility | Select whether to allow each service | MCP, plugins, skills, subagents, language servers and external scanners off |
| Security review | Choose review settings | Require the built-in review. Block confirmed high findings and incomplete coverage. Require secret, entropy and PII detectors |

The policy signature covers the exact bytes of `policy.toml`. The administrator controls `trust.toml` independently. Two keys demonstrate two cryptographic approvals. Enforce separate custodians through your key-management process. Endpoint administrators can replace the trust file. Protect it and monitor its digest separately.

## Prepare and verify a candidate

1. Copy [policy.toml](../examples/managed/policy.toml) and [trust.toml](../examples/managed/trust.toml) to an empty staging directory outside the repository. Keep private keys off the workstation.
2. Set the same policy name in both files. Use 1–64 ASCII letters, digits, underscores, dots or hyphens. In the policy, use a quoted positive decimal version without leading zeros. In the trust file, set an integer minimum version. Increase the minimum for every superseded release. The minimum is the rollback control. There is no automatic high-water mark.
3. Set quoted RFC 3339 dates in whole seconds. For example, a window from `"2027-01-01T00:00:00Z"` through the end of January expires at `"2027-02-01T00:00:00Z"`. Choose a window that includes the verification time. The start is inclusive and expiry is exclusive. Protect the host clock.
4. Select a model your organization has vetted. For the restricted profile, match the URL to the sole local grant using `127.0.0.1` or `[::1]` and an exact port. Verify who owns the listening process, its storage and its own outbound access. The address and model string cannot authenticate the weights or prevent a local service from forwarding data.
5. Place up to 16 distinct public keys in `signers`, using the two OpenSSH fields `ssh-ed25519 BASE64` without trailing comments. Set `quorum` to the required number of signatures. Confirm key fingerprints independently. Never use keys from test fixtures.
6. Each custodian reviews the same policy and signs it separately with their own key. Run the following on each signing host with the approved private key path in `POLICY_KEY`.

```sh
ssh-keygen -Y sign -f "$POLICY_KEY" -n declass-policy-v1 policy.toml
```

Collect the resulting detached files as `policy.toml.sig.1`, `policy.toml.sig.2`, and so on through the quorum. The numbering must be continuous. Declass reads exactly those slots and counts a key once. Keep the original file bytes, including line endings. In the staging directory, run the offline check.

```sh
declass policy check --bundle . --require-local --json
```

Exit 0 indicates a valid candidate under the trust file in that directory. Exit 2 indicates verification failed. The result uses `scope = "candidate"` even when the path points at the installed directory. It skips system ownership checks. An untrusted party could supply both files, so independently compare `trust_sha256` and `policy_sha256` against your approved inventory. The report includes Unix times and SHA-256 digests of raw 32-byte public keys in hex. These differ in representation and input from OpenSSH's default key fingerprints.

For a hybrid deployment, select `bounded` in the trust file, remove the top-clearance requirement, set the desired restrictions and omit `--require-local`. Independently restrict model URLs, models, credentials, secondary reviews, tools and outbound channels. The profile name alone guarantees only the common controls in the table. Every managed policy must set `frontier.allow_passthrough = false` and all six destination lists. Keep these lists out of `policy.required` so a signature can only limit existing owner grants.

## Enroll through device management

Deploy the reviewed directory as `/etc/declass` using your endpoint management system. Stage it elsewhere first. Use root ownership, mode 0755 for the directory and 0644 for its files. Remove untrusted ACL grants. The directory and files must deny group and other writes. Files must be regular, single-link files. The loader opens the directory and its children without following their final symlinks. Maximum sizes are 16 KiB for trust, 256 KiB for policy and 4 KiB per signature. Use no secret values in these files.

- **An absent directory means unmanaged.** A present but empty, unsafe, unreadable, expired or invalid enrollment stops configuration loading. Independent commands such as help and history can still run. Monitor missing enrollment separately. Restrict executable versions and alternate binaries through device management.
- **Update without a gap.** Keep the directory in place. Replace individual files atomically while agent processes are stopped. A partial set can temporarily prevent startup. Restart Declass after changing policy. A process that reloads a changed policy or trust digest refuses it. Existing sessions do not watch the directory continuously.
- **Verify from the installed binary.** Set `POLICY_SHA256` and `TRUST_SHA256` to the approved hex digests of the policy and trust files. Keep both outside the workspace. Run the following for the example profile.

```sh
declass policy check --require-local --expect-sha256 "$POLICY_SHA256" --expect-trust-sha256 "$TRUST_SHA256" --json
declass config set network.local.allow '["127.0.0.1:11434"]' --confirm
declass doctor
declass privacy
```

The check requires `scope = "machine"` when run without `--bundle`. It returns 2 on an unenrolled machine. It verifies enrollment independently of owner and repository settings. Check effective settings and missing grants with doctor and privacy. The example grant replaces the owner's existing local list. Change it to match the signed endpoint. The restricted profile requires an interactive approval channel for agent actions. Use `scan --rules-only` for unattended review.

## Check the evidence

Use the summary's `scan_id` as `RUN_ID` for the audit commands.

```sh
declass scan --rules-only --summary --fail-on-high --fail-on-incomplete
declass audit check RUN_ID
declass audit events RUN_ID
```

The [scan gate](USAGE.md#security-review-and-repository-scans) emits counts, coverage reasons, enabled failure conditions and the policy digest to standard output. Keep diagnostic output private. A completed scan that blocks returns 2. Treat any other nonzero exit or missing result as a failed check. A run's finish review covers changes since its execution baseline. A repository scan includes existing files and can report unsupported formats even for documentation. Use a suitably scoped test workspace and independent review for excluded directories and unsupported languages. Never remove files to turn a failed review into a pass.

For managed agent runs and scans, the host requires a `machine_policy` audit entry with the policy digest, signer digests and validity window. Use `audit check` to verify integrity before relying on events. The separate owner network log records the governing policy digest and whether its time window was active. New network decisions outside the window are denied, including during an open session. An expired policy does not terminate in-flight requests, running commands or established tunnels. For immediate revocation stop sessions and apply endpoint network controls.

Keep raw reports, local snapshots and logs access-controlled. Ship the verified evidence through an independently protected collection system. Declass supplies no central directory service, attested device identity, remote revocation service or immutable log store. See the [comparison and pilot criteria](SECURITY_COMPARISON.md) before assessing production use.
