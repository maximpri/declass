<div align="center">

<img src="site/public/icon.svg" alt="Declass logo" width="80">

# Declass

**Frontier AI coding. Private context stays local.**

Declass is a coding agent for your terminal or editor. In hybrid mode, a cloud model edits code and runs tests. A local model reads files you mark sensitive, such as customer records, logs, or a `.env` file.

The cloud model can ask questions about those files. Declass checks the answers and outgoing requests for known private values, replaces matches with placeholders, and records what went out for you to inspect.

[![Latest release](https://img.shields.io/github/v/release/maximpri/declass?include_prereleases&label=release&color=2ea043)](https://github.com/maximpri/declass/releases/latest)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)
[![macOS and Linux](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)](docs/INSTALLATION.md)

<img src="docs/assets/demo/declass-demo.gif" alt="A real Declass session: the task is typed, the agent reads the code while the customer file stays local, fixes the bug and passes the tests; the Privacy panel then shows the customer file was classified sensitive and a password was replaced with a placeholder before the request went out." width="900">

<sub>A real session on fictional customer data. The bug is fixed, the tests pass, and none of the 13 planted secrets appear in the 5 requests sent to the cloud. Agent work plays at 6× speed. <a href="docs/evidence/recorder-billing-2026-10-06/README.md">Recording and evidence</a></sub>

</div>

For example, the cloud model can fix a billing export using column names and a count of inactive customers. The raw customer rows stay with the local model. Summaries can still reveal information, and detectors can miss unfamiliar formats. [Understand the privacy limits](docs/SECURE_BY_DESIGN.md) before using real data.

## Evaluate a managed deployment

The development branch supports [signed machine policies](docs/MANAGED_POLICY.md).
The restricted local profile requires two distinct signing keys, pins one loopback model,
requires operator approval for commands and writes, and blocks completion when the built-in
review finds a confirmed high-severity issue or has incomplete coverage.

For a pilot with synthetic data, [compare six alternatives and review the acceptance tests](docs/SECURITY_COMPARISON.md).
Device management, model hosting and independent log retention remain the operator's responsibility.

The separate [Declass Enterprise pilot](docs/ENTERPRISE.md) requires enrollment,
customer identity and signed audit receipts. It supports on-device inference and
commit-bound scans. Use synthetic data only. See the [assessment gates](docs/ENTERPRISE_ASSURANCE.md)
before considering regulated use.

## Install

On macOS or Linux with ARM64 or x86-64, run the installer in a terminal.

```sh
curl -fsSL https://raw.githubusercontent.com/maximpri/declass/main/install.sh | bash
```

The installer puts `declass` in `~/.local/bin` and adds it to your `PATH` unless you pass `--no-modify-path`. It checks downloads against their checksums. To verify the publisher, [configure the Declass release key](docs/INSTALLATION.md#signed-releases) before installing. The [installation guide](docs/INSTALLATION.md) also covers disk images and source builds.

## Upgrading to 0.4.1

- **Check providers.** Run `declass doctor`. If Declass cannot verify a saved key’s destination, use `declass setup` to select the provider and save the key again. Old key files and session history stay in place. [Credential and session upgrades](docs/USAGE.md#upgrade-existing-credentials-and-sessions)
- **Resume work.** Use `declass --resume` with the original provider settings. If you need a different model or endpoint, start a new session. You can read earlier conversations with `declass history`.
- **Resolve interrupted edits.** If a file changed after Declass wrote it, use `/recover` in the session or `declass recover RUN_ID` from the terminal to inspect conflicts. Keep the current file with `--keep-current N` or restore its previous state with `--restore N`. Restoring a newly created file removes it. [Recovery guide](docs/OPERATIONS.md#resolve-interrupted-writes)

See the [changelog](CHANGELOG.md) for changes to request limits, review coverage, Git commits and CI reports.

## See what your agent can read

Before you configure anything, run this in a repository you work on:

```sh
declass exposure
```

```text
Exposure · 6 files read on this machine · nothing was sent

Without a privacy boundary, a coding agent could send 4 secrets, 301 email addresses, 240 phone numbers, 60 IP addresses in 5 files to a cloud model.
With Declass in hybrid mode: 3 read only by your local model, 2 with values replaced by placeholders.

  data/customers.csv
    found:   240 email addresses, 240 phone numbers
    declass: read by your local model, not sent to the cloud model (sensitivity.globs: data/**)
  .env
    found:   3 secrets
    declass: read by your local model, not sent to the cloud model (sensitivity.globs: .env*)
  src/payments.py
    found:   1 secret
    declass: values replaced with placeholders before any request (runtime content checks apply)
  ...
```

It reads your files on your machine with Declass's pattern detectors for secrets and personal data, shows counts and never values, and says what Declass would do with each file. It needs no API key or model and sends nothing. It doesn't run Declass's local-model checks, and pattern detectors only find known formats, so a clean report doesn't prove a repository holds nothing private. (Output above is from a small fictional project.)

For [CI and GitHub code scanning](docs/OPERATIONS.md#sarif-for-code-scanning), use `declass exposure --sarif --fail-on error`. Add `--history` to include earlier versions in Git. With this threshold, exit code 1 signals a secret in a file the cloud model could read. Exit code 2 means the scan was incomplete, even if it found nothing. Check for unreadable files or Git errors before accepting the report.

## Quick start

Declass denies outbound connections until you grant exact destinations. This also applies to existing installations and loopback servers. Interactive setup can grant one exact destination at a time for a local server or a built-in cloud API key provider. Review the host and port, press **y** to save the permission and continue in the same screen. The permission persists even if you cancel setup. You can also grant endpoints before setup. For example, for Ollama on this machine and an OpenAI API key, run the following in your project directory. Each command replaces the corresponding list.

```sh
declass config set network.local.allow '["127.0.0.1:11434"]' --confirm
declass config set network.frontier.allow '["api.openai.com:443"]' --confirm
```

Skip the second command for local-only use. See [outbound network policy](docs/USAGE.md#outbound-network-policy) for other providers, web access, package installs and audit records.

Start a session in your project directory.

```sh
declass
```

Choose **Protected hybrid** for a cloud coding model with local file review, or **Local only** to skip cloud setup. **Managed enterprise** shows how to check a separately enrolled device. Press **↑↓** to move, **Enter** to choose and **r** to rescan or refresh the current model list. If the cloud catalog is unavailable, setup marks the preset as unverified. For API key providers you can also enter an exact model ID from your plan. Run `declass setup` to return later.

Setup lists models automatically on authorized loopback ports. A detected runtime may need permission before it can list models. Verify the service and port, then press **y** on the separate permission review to add that destination. Setup immediately checks the authorized port. Model choices are saved only after their own review.

If you need a local server, install [Ollama](https://ollama.com) and pull a model such as `ollama pull qwen3:8b`. After setup, run `declass doctor --online` to check its context window.

You can also sign in with a ChatGPT Plus or Pro plan. Run these commands in a terminal before starting your session.

```sh
declass config set network.frontier.allow '["api.openai.com:443","auth.openai.com:443"]' --confirm
declass login chatgpt                     # sign in with your browser and allow Declass to use your plan
declass config preset chatgpt --confirm   # send the cloud model's requests through your plan
```

Requests go to OpenAI's public API and count against your plan's usage, which you can limit in [ChatGPT settings](https://chatgpt.com/settings/usage). `declass logout chatgpt` signs out.

In the session, describe your task in plain language.

```text
the billing export counts inactive customers in active_total, fix it
```

To have Declass keep working until a check passes or a budget runs out, start a goal from the terminal.

```sh
declass --goal "fix the failing export tests" --check 'npm test'
```

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/infographics/declass-flow-dark.svg">
  <img src="docs/assets/infographics/declass-flow-light.svg" alt="How Declass handles a task: code goes to Declass as written; sensitive files are read only by the local model, which answers the frontier's questions; Declass checks and logs every request to the frontier model." width="900">
</picture>

- Ordinary code is sent to the cloud model as it is. Files that match your sensitive patterns (by default `.env*`, keys, `data/**`, CSVs, databases and logs) are not. The cloud model gets their structure (column names, value types, synthetic example rows) and can ask your local model specific questions about them.
- Everything that goes out, including the local model's answers, is checked against the private values Declass has seen. Secrets and personal data are replaced with placeholders such as `⟨secret:URL_PASSWORD#1⟩`. The local model can't approve its own answers.
- Commands run in an OS sandbox (Seatbelt on macOS, bubblewrap on Linux) with outbound networking off until the owner grants destinations through the proxy.
- The Changes panel shows the diff. The Privacy panel shows each request and what was filtered from it. `declass audit show <run>` prints the full log, which is hash-chained so you can check it hasn't been altered.

This doesn't make leaks impossible. Declass blocks known private values, and the local model also checks its answers for paraphrased details, but that check is a model's judgement, and an answer like "3 customers are overdue" still goes out by design. [What is and isn't covered](docs/SECURE_BY_DESIGN.md)

## Modes

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/infographics/declass-modes-dark.svg">
  <img src="docs/assets/infographics/declass-modes-light.svg" alt="Hybrid versus local-only: in hybrid the frontier model writes the code and requests are checked and logged; in local-only the local model does everything, with no cloud requests, web tools or command network." width="900">
</picture>

Hybrid is the default. Use `declass --mode local-only` to work without a cloud model. For data to stay on your machine, choose a local model endpoint on that machine. An approved server elsewhere on your network receives the files it reads.

Within a session, the badge in the header shows what Declass will do with your next message:

- **BUILD**: edits files and runs commands. This is the normal mode.
- **PLAN**: `/plan <task>` investigates with read-only tools and saves a plan you can review, edit and approve. `/plan implement rN` carries it out.
- **GOAL**: `/goal <outcome>` keeps working across turns until the goal is met or its turn limit runs out.

## Benchmark

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/infographics/declass-results-dark.svg">
  <img src="docs/assets/infographics/declass-results-light.svg" alt="Benchmark: Declass scored 89.3% on hidden tests versus 96.5% for the same model with no protection; planted secrets were found 0 times in 1,124 Declass requests and 35,809 times in 1,328 unprotected requests." width="900">
</picture>

I ran nine coding tasks, each containing planted private data (customer records, credentials, logs, proprietary pricing), three times with Declass and three times with the same cloud model and no protection. The chart shows the mean hidden-test score across 27 cases per mode, with equal weight for each case. The [October 4 benchmark](docs/evidence/benchmark-54-2026-10-04/provenance.json) predates this release.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/infographics/declass-results-by-task-dark.svg">
  <img src="docs/assets/infographics/declass-results-by-task-light.svg" alt="Every run of every task: Declass matches the unprotected model on most tasks; two Declass runs scored zero (a build that did not compile and a run stopped at its deadline); planted secrets were never found in Declass's requests." width="900">
</picture>

Most of the gap between the two averages comes from two Declass runs that scored zero: one produced code that didn't compile, and one was stopped at its time limit. Both are counted.

The privacy check looks for complete planted values (also base64, hex and URL-encoded) in the recorded requests. It can't detect a secret leaked in pieces or paraphrased. The tasks are mine, it's one cloud model, and three runs per task is a small sample. [Method and full evidence](docs/evidence/benchmark-54-2026-10-04/README.md) · [Results as a table](docs/DECLASS_VISUAL_GUIDE.md#results-by-task) · [Raw data](docs/evidence/benchmark-54-2026-10-04/report.json)

## Usage

```sh
declass                                 # start a session
declass "fix the failing export"        # start with a task
declass --goal "fix it" --check 'cargo test'  # keep working within budgets
declass --mode local-only               # use only your local model
declass --resume                        # continue the last session
declass run "fix the export"            # run once without a conversation
declass acp                             # be an editor's agent over ACP (experimental)
declass exposure                        # show what an agent could send from this repo (offline)
declass privacy                         # show what's sensitive and where requests go
declass policy check --json             # verify signed machine policy offline
declass scan --rules-only --summary --fail-on-high --fail-on-incomplete
declass audit show RUN_ID               # inspect requests sent to the cloud
declass recover RUN_ID                  # list file conflicts before deciding what to keep
declass doctor                          # check your setup
```

To give private code less exposure, list it in `.declass/config.toml`:

```toml
[sensitivity]
protected_paths = ["src/billing/**"]   # read only by the local model

[ip]
interface_only = ["src/pricing/**"]    # the cloud model sees signatures, not bodies
sealed = ["src/risk_model/**"]         # the cloud model only knows the files exist
```

Press **F7** to inspect privacy decisions. **F2** opens settings, where **/** filters the current table. [See the workspace](docs/assets/workspace.png) and [review an edit](docs/assets/approval.png).

Each session has a request budget. Declass works with MCP servers, language servers, web search and `SKILL.md` skills, all behind the same checks. [Usage guide](docs/USAGE.md)

## Models

Cloud: Anthropic, OpenAI, Google Gemini, OpenRouter, z.ai, DeepSeek, xAI, Mistral, Groq, Cerebras, Together, Fireworks and Qwen, or any OpenAI-compatible endpoint. With a ChatGPT Plus or Pro plan you can skip the API key: `declass login chatgpt` ([details](docs/USAGE.md#chatgpt-plan)).

Local: Ollama, LM Studio, llama.cpp, vLLM, SGLang, oMLX, MLX, mlx-serve, Jan, GPT4All, KoboldCpp, LocalAI, LMDeploy, Docker Model Runner, Lemonade, exo, TabbyAPI and LiteLLM. Setup also finds them on ports of their own choosing, from the processes running. The local model needs a context window of about 40K tokens. In hybrid mode it only reads and answers questions, so it doesn't need to be good at coding.

## Why not…

**…a redaction proxy in front of another agent?** A proxy sees a file after the cloud agent has already decided to read it, and has to catch every private value in it. In Declass the cloud model doesn't get files classified as sensitive: the local model reads them and answers questions about them. The outbound check is a second layer, not the only one. Ordinary commands run in a sandbox that can't read those files, so the agent can't `cat` its way around the boundary; commands that need the data run without network and their output stays local. Answers can still carry meaning, as [the limits](docs/SECURE_BY_DESIGN.md) explain.

**…a fully local agent?** That's `declass --mode local-only`. Local models still trail the best cloud models at writing code. In the benchmark above, hybrid mode scored 89.3% to the unprotected model's 96.5%, and no complete planted value appeared in its recorded requests.

**…just `.gitignore` or an ignore file?** Ignore files decide what gets committed, or what one tool opens. They don't cover a customer CSV the agent needs to understand, a secret hard-coded in source, or what a command prints. `declass exposure` shows how much of that is in your repository.

## Status

Declass is an early release. It has over 1,600 tests and fuzzing, and its Rust code forbids `unsafe`, but it hasn't had an outside security review. Read [the security design](docs/SECURE_BY_DESIGN.md) before using it with real regulated data.

Bug reports and "it didn't work on my setup" reports help the most right now: [open an issue](https://github.com/maximpri/declass/issues). I'll accept code contributions once the contributor agreement is published ([details](CONTRIBUTING.md)). Report vulnerabilities privately through a [security advisory](https://github.com/maximpri/declass/security/advisories/new) ([policy](SECURITY.md)).

## License

Copyright (C) 2026 Maxim Priezjev. Licensed under [GPL-3.0-or-later](LICENSE). Release archives include the corresponding source and third-party notices ([licensing](LICENSES.md)).
