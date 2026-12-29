# Using Declass

How to run Declass, code with it in sessions, and configure its tools, models and settings. Why Declass
exists and how it keeps sensitive information local: [README](../README.md). The threat model and
every security rule in detail: [SECURITY.md](../SECURITY.md). For a shorter control
overview and evaluation procedure, see [the security guide](SECURE_BY_DESIGN.md).

[Commands](#commands) · [Goals](#goals-and-history) · [Modes](#modes-and-acceptance-checks) ·
[Workspace](#coding-with-declass-the-workspace) · [Editors](#use-declass-from-an-editor) ·
[Tools and privacy](#tools-and-privacy-controls) · [Models](#models) · [Configuration](#configuration)

## Commands

During setup or before running a model, [grant the destinations you trust](#outbound-network-policy).
Connections are denied by default, including after an upgrade.

```sh
declass                            # the workspace: code in a conversation (hybrid mode by default)
declass "fix the failing export"   # the same, with the first message given
declass --mode top-clearance       # configured local model only; no frontier
declass --resume                   # continue the most recent open session (or --resume <id>)
declass --goal "fix and verify the export" --check 'cargo test'  # keep working within budgets
declass acp                        # experimental: an editor's agent over ACP (the editor starts it)
declass history                    # recent sessions and runs, with resume commands
declass history --search export    # search saved titles and conversations
declass history <id>               # read a conversation; --json for scripts
declass skills list                # discover portable SKILL.md workflows and diagnostics
declass skills show code-review    # read a skill locally, without calling a model
declass plugins inspect examples/plugins/quality-kit  # inspect a native package; runs no code
declass plugins install examples/plugins/quality-kit  # enable a private snapshot for the next session
declass plugins list               # installed packages, capabilities and content digests
declass extensions lock --project  # pin this repository's skills (commit .declass/extensions.lock)
declass extensions verify          # compare skills, plugins and MCP servers with their pins (CI: --project-only --strict)
declass extensions diff mcp:files  # how a server's tool definitions changed since they were pinned
declass extensions advisories update   # fetch advisory feeds about extensions (--online: also osv.dev)
declass triggers                   # files another tool runs later (editor tasks, .envrc, agent settings, hooks) that runs changed
declass audit events               # security events as JSON lines for a SIEM (Sigma rules in detections/sigma)
declass run "fix the failing billing export"      # one-shot: work to a terminal state, no conversation
declass run --check 'cargo test --offline' "fix the export"  # require a passing check at finish
declass --check 'npm test' "build the page"  # the same contract for a session
declass run --quiet "..."          # hide progress while keeping approvals and the summary
declass recover RUN_ID             # inspect unresolved file conflicts without calling a model
declass run --image shot.png "fix this layout bug"  # attach an image (repeatable; --image-public: see Images)
declass audit show <run>           # see exactly what was sent to the frontier, and the security events
declass audit verify <run>         # check the hash chain and its anchor
declass audit export <run>         # verified metadata-only JSON; no request or event text
declass audit check [run]          # nonzero exit for missing, altered or unanchored logs
declass audit retention            # review raw-data expiry and audit archival thresholds
declass purge --dry-run            # preview expired raw runs without deleting them
declass privacy                    # offline file rules, model destinations and exceptions
declass exposure                   # what an agent could send from this repo: counts, never values; offline
declass exposure --sarif --output exposure.sarif  # the same as SARIF for code scanning
declass exposure --fail-on error   # exit 1 only for a secret in a file the cloud model reads
declass exposure --history         # also values only earlier versions in git history hold
declass audit disclosure <run>     # what was withheld from the frontier, by class (counts only)
declass audit disclosure <run> --narrative  # the local model's account of what the frontier could have learned
declass resume <run>               # continue an interrupted one-shot run
declass config list                # every setting, its value and where it came from
declass config set --project ip.interface_only '["src/pricing/**"]'
declass setup                      # discover credentials and served models; review and save settings
declass setup --provider openai --yes   # explicit cloud recipient; apply without a prompt
declass setup --local-url http://127.0.0.1:9000/v1  # custom local server
declass config preset              # show all local and frontier presets
declass config preset ollama --model qwen3:8b --confirm   # point the local role at one (audited)
declass config preset anthropic --confirm                 # frontier endpoint, model, key variable, dialect
declass login chatgpt              # pay for the frontier with a ChatGPT Plus or Pro plan (opens the browser)
declass login --status             # who is signed in and whether the frontier uses it; no network
declass logout chatgpt             # revoke the sign-in at OpenAI and delete its tokens (--forget: switch accounts)
declass doctor                     # pass/warn/fail with a fix per check; no network (--online, --json)
declass local-eval                 # measure the configured local model in its reading roles
declass local-eval --suite all     # also in its checking roles (judge, intent, injection, classify, review)
declass scan --rules-only          # scan existing code without model opinions
declass scan --background          # return a scan id; inspect with declass scan --status <id>
declass purge                      # delete raw run data older than the retention period
```

[Privacy preview](OPERATIONS.md#preview-privacy-before-starting) explains the offline report and its exit codes.
[Exposure report](OPERATIONS.md#see-what-an-agent-could-send) explains `declass exposure`.
[Operations](OPERATIONS.md) covers audit export, monitoring and retention.

## Plan before implementing

Use `/plan <task>` to inspect the repository, clarify decisions, and save an
implementation plan before changing project files. Declass saves revisions with the
objective, assumptions, decisions, affected files, ordered steps, and checks.

```text
/plan Review the billing export and propose a migration
/plan review
/plan edit
/plan approve r1
/plan implement r1
```

Use the revision shown in your session; saving an edit creates a new revision.
**Approve only** records your decision and stays in planning. **Implement** approves
that exact revision and starts all its steps within your existing session budgets.
You can choose Implement directly, without approving twice. Saving an edited
revision clears its approval. Ordinary messages such as “looks good” never start
implementation.

In the terminal UI, **F5** opens the plan review. It shows changes from the previous
revision, questions, progress, and recorded check results. Use Tab to select an
action and Enter to activate it. Edit works section by section: Tab selects fields,
F7 adds a step, F8 adds a check, F9 removes the selected step or check, and
Ctrl-Up/Down reorders steps. Enter inserts a newline; Ctrl-S saves. Canceling keeps
the last saved revision. A failed save keeps your draft available to correct.

| Command | What it does |
|---|---|
| `/plan`, `/plan on` | Enter planning without sending a task. |
| `/plan <task>` | Enter planning and investigate the task. |
| `/plan task <text>` | Send a task that begins with a reserved command word. |
| `/plan review [rN]` | Review the current plan or a saved revision; no model call. |
| `/plan edit` | Open the built-in editor; plain interactive terminals use section names and step numbers. |
| `/plan revise <feedback>` | Ask for a new revision through the session privacy boundary. |
| `/plan approve rN` | Approve the exact revision without executing it. |
| `/plan implement rN` | Approve the exact revision and run its steps. |
| `/plan pause` | Pause after the current safe step. Ctrl-C interrupts immediately. |
| `/plan resume rN` | Explicitly continue the approved plan with its remaining allowance. |
| `/plan status` | Show mode, revision, approval, progress, and remaining turns. |
| `/plan off` | Leave planning without starting or resuming work. |

Structured questions show choices and allow a custom answer when available. Select
an option explicitly, or use the question ID printed in your session:

```text
/answer QUESTION_ID 1
/answer QUESTION_ID --text Keep the current public API.
```

Use arrows or a number to select a choice, then Enter to submit it. Press F for a
custom answer and Ctrl-S to submit; Esc defers the question. F6 reopens a deferred
question in the terminal UI. Answering a question never approves implementation.
Input queued before a new question is held until you answer it. If a revision
supersedes that question, Declass shows the held text for you to send again.

Implementation continues after progress replies. It stops for your answer, an
error, an interruption, or a limit. A plan receives 20 turns by default; set
`declass --plan-turns 40` for a larger allowance for new plan executions. Revisions and
resume retain the allowance already used. Session request and time limits apply
across planning and implementation. An earlier goal stays paused; completing a
plan does not complete or resume that goal.

A step can be **Completed — unverified** when it has no automated check. **Checks
passed** means Declass actually ran the saved checks and recorded their outcomes.
Before completing a plan, Declass reruns required plan checks and the session's
configured acceptance checks, then applies its configured security-review gate.
Failed, timed-out, or interrupted checks do not pass; a verification the session's
time or an interrupt stops before its first check starts records that check as not
run. Check history records when results were observed; later work can make earlier
results stale.

Planning survives `declass --resume`. Restarting an unfinished plan restores it for
review without automatically continuing. Use `/plan resume rN` when ready.
During active work, mode changes wait for the current safe step and preserve
subsequent input and attachments.

The `PLAN` indicator remains visible in the workspace and `/status`. Planning
allows repository inspection, local analysis, questions, and saving private plan
state. It blocks project edits, shell commands, checks, undo, browser/web tools,
MCP/LSP services, and delegated agents. Approval does not widen tool permissions,
network access, or privacy policy. Proposed check commands use ordinary command
permissions; owner-configured acceptance checks retain their existing access.

Plans and their check evidence stay in the private session directory under
`.declass/runs/`. `plan.json` holds authoritative state; `plan.md` is a generated view.
Edit through Declass rather than changing these files. Model-facing plan context,
answers, and resumed work pass through the selected privacy boundary. Model calls
still consume the session's budgets. Planning pauses automatic goals; leaving
planning does not resume them. Use `/goal resume` separately to return to an
unfinished goal, which pauses any active plan execution.

## Goals and history

Start an ongoing goal with `declass --goal "what you want accomplished"`, or type
`/goal <objective>` in the workspace. Declass continues after progress replies without needing
another “go”. It stops for a question, failure, stop request, or budget limit. Completion means
the agent called `finish` and every configured acceptance check passed; choose meaningful
checks with `--check` or `checks.commands` for the quality you need.

| In the workspace | What it does |
|---|---|
| `/goal` | Show the objective, state, progress and remaining turns |
| `/goal pause` or `/stop` | Pause after the current step; Ctrl-C interrupts immediately |
| `/goal resume` | Explicitly continue a paused goal using its remaining allowance |
| A reply to Declass's question | Answer and continue the waiting goal |
| `/goal cancel` | End the goal without claiming success; a new goal can then start |
| `/history` | List recent work with its status, model requests and resume command |
| `/history <id>` | Read a saved conversation without calling a model |

Goals allow **20 turns by default**, configurable for new goals with `--goal-turns N`
(1–1000). Each turn also obeys the existing request and time limits. Cumulative
`session.frontier_requests` and `session.wall_clock_minutes` limits still apply across goals and
process restarts. Reserving a goal turn happens before its work starts, so interruption does
not refund that turn. A used-up allowance cannot be reset by resuming.

`/quit` leaves the session resumable and pauses active goal work. After reopening it with
`declass --resume <id>`, inspect `/goal` and explicitly use `/goal resume`. Reopening never starts
goal requests by itself. `/close` closes the session and cancels any unfinished goal. A crash
also recovers to a paused goal. Declass must remain running for automatic work to continue.

History is local to the workspace. `declass history --search TEXT --limit 50` searches saved
objectives and messages; `--json` provides structured records. Large histories are read with
limits, and partial records are labelled. History browsing never repairs or truncates a log
that may still be receiving writes. Goal state and progress are private files beside the
session transcript in `.declass/runs/<id>/`; `declass purge` retention applies to both. Goals enter
the same privacy boundary as ordinary messages.

## Modes and acceptance checks

`declass run --mode passthrough --no-privacy` runs the frontier alone with the boundary off (the
evaluation baseline). A repository can forbid it, for new and resumed runs and sessions alike:
`declass config set --project frontier.allow_passthrough false` (turning it back on is the owner's,
with `--confirm`).

### Acceptance checks

**Acceptance checks.** Repeat `--check COMMAND` to add task-specific checks to the project's
`checks.commands`. Declass runs them in its command sandbox when the agent calls `finish`; a failing
check returns its filtered output to the agent for repair, and the task cannot finish while a check
fails. Checks are saved with the run or session, so resume uses the same commands even if project
settings change. Use executable tests of the requested behavior: for a browser game, a project
script can check item counts, progression and victory conditions and exercise the first screen in a
headless browser. A parse check alone does not establish that the game meets its brief. Passing
checks use local command time and the run's finish-attempt budget without a separate model reviewer;
failures can add frontier repair turns.

### Top clearance

**Top clearance.** For work whose content may not reach a frontier provider, `--mode
top-clearance` (in a session, `/mode top-clearance`) has the local model do everything: it reads,
decides and writes the code. Requests go to the configured local endpoint, which may be a
self-hosted server. Use an approved loopback endpoint for same-device inference; a remote endpoint
adds that server and its transport to the trusted environment.
There is no frontier; the web tools are not offered; commands get no network whatever
`sandbox.network` says (no egress proxy, no package registries: dependencies must already be on
disk); MCP servers reached over HTTP or with `network = true` are not started; sub-agents use the
local model. The header shows TOP CLEARANCE, and the audit log records every request to the local
model, so what left can be checked (`declass audit show`). The work is only as good as the local
model. Evaluate the configured model on your tasks. In a session, `/mode top-clearance` leaves the
current session open (`declass --resume` continues it) and starts a new one in top clearance, fresh:
nothing said in it ever reaches the frontier. It cannot be left again within that session, because
its conversation holds what only the local model may see; `/close` it and start another session.
`/mode` alone shows the session's mode. A repository can require it for every run and session:
`declass config set --project clearance.required '"top"'`; `declass` and `declass run` then start in top
clearance without `--mode`, and every other mode is refused (lifting it is the owner's, confirmed).
`--mode local-only` is the same mode under its old name. Details: [SECURITY.md](../SECURITY.md)
(Top clearance).

## Repository instructions and extensions

**Project instructions.** Declass reads `AGENTS.md` (or `AGENTS.override.md`), `CLAUDE.md`,
`GEMINI.md`, root `.github/copilot-instructions.md`, then `DECLASS.md`. More specific directories
take precedence. The current user request outranks owner instructions, which outrank
repository guidance; all remain within Declass's host rules. Owner equivalents beside
`~/.config/declass/config.toml` are loaded first;
`DECLASS_CONFIG_HOME` changes that directory. Root instructions enter the opening message once
and are replayed on resume. Relevant descendant instructions load for the path named by
`read_file`, `edit_file`, `write_file`, `edit_protected` or `rename`; a newly discovered block
defers that operation until the model has seen it. The model is instructed to read files before
shell changes; shell paths and additional rename targets are not automatically enumerated.
Each file contributes at
most 16 KiB, combined root instructions at most 64 KiB and scoped blocks at most 32 KiB.
Project text passes the privacy boundary and cannot change policy or the sandbox.
[Ordering, scope, refresh and limits](EXTENSIONS.md#repository-instructions).

**Skills and plugins.** Put a workflow in `.agents/skills/<name>/SKILL.md`, with YAML
`name` and `description` fields followed by Markdown instructions. Declass also discovers familiar
owner and project skill locations. It sends short metadata first and loads full instructions
and referenced text only when needed. Install a native package with `declass plugins install PATH`;
inspect it first with `declass plugins inspect PATH`. Installation takes a private content snapshot
and executes no scripts. Enabled packages can contribute MCP servers at the next session start.
`declass extensions lock` pins skills and plugins by the content of every file, and `declass
extensions verify` reports any that changed, in text, JSON or SARIF; a repository can commit
its pins and check them in CI. [Pin and verify extensions](EXTENSIONS.md#pin-and-verify-extensions).

| In the workspace | What it does |
|---|---|
| `/skills` | List skills and discovery diagnostics |
| `/skill <name> [task]` | Select a workflow, including one requiring explicit invocation |
| `/plugins` | Show installed packages and their capabilities |
| `/command plugin:name [arguments]` | Use a packaged Markdown prompt command |

Plugin skill names are qualified, for example `quality-kit:code-review`. Use `declass skills show
quality-kit:code-review` to inspect one locally. Restart the session after installing or updating
extensions to refresh its catalog and tool servers. Repository settings can disable discovery
with `extensions.skills_enabled = false` or packages with `extensions.plugins_enabled = false`.
Each run checks skills and plugins against their pins first: `extensions.integrity = "warn"` (the
default) says what changed, `"enforce"` leaves a changed one out, and a repository may only raise
it; `extensions.integrity_first_use` (on by default) pins your own the first time they load.
Skill instructions grant no tools or permissions. [Example, lifecycle, privacy and compatibility](EXTENSIONS.md).

**Without git.** Declass works in any folder. Outside a git repository, files are listed and searched
by a walk that honours `.gitignore` and `.ignore` files and skips `.git`, `.declass` and dependency and
build-output directories (`node_modules`, `target`, `dist`, `__pycache__`, `.venv`, ...); `diff`
and `/diff` compare the files declass wrote with their content before the run (changes made only by
commands are not shown); `/undo`, resume and the audit work as in a repository; the git tools are
not offered (`git init` adds them).

## Security review and repository scans

```sh
declass scan                          # existing code, rules and eligible local opinions
declass scan --rules-only --json       # no model or language-server requests
declass scan --fail-on-high            # exit 2 for rule-confirmed high findings
declass scan --rules-only --summary --fail-on-high --fail-on-incomplete
declass scan --background              # detached worker; prints the scan id
declass scan --status scan-...         # state, commit, dirty flag and private report location
declass config set review.enabled true
declass config set review.block_high true  # optional finish enforcement; requires review.enabled
declass config set review.block_incomplete true  # also turns on finish review
```

Scanning does not require `review.enabled`; that setting adds review to `finish` after ordinary
checks pass. The private snapshot is taken before the first execution turn, including when a
session starts in read-only planning. It captures pre-existing dirty files. Resume reuses the
snapshot. If it is missing after execution started, start a new run for enforced review. A rule-confirmed high finding can enter the normal repair
loop when enforcement is enabled. Model verdicts cannot create or dismiss a rule finding.

With `review.block_incomplete`, incomplete rule review also blocks finish, including when there
are zero findings. Both `review.block_high` and `review.block_incomplete` apply to repository scans.
The corresponding scan flags can strengthen those settings for one invocation. The foreground
scan and a completed worker's `--status` return 2 on a block. A failed worker's status returns 1.
Check the worker's `state` before
using its result. A successful background launch only means the worker started.

`--summary` emits a JSON decision on standard output without source, filenames or model prose.
Keep stderr and the full `--json` report private. The summary includes `scan_id`, `confirmed_high`,
`blocked`, `incomplete`, `coverage_gaps`, `excluded_directories` and the policy digest if present.
Reasons include incomplete inventory, unsupported formats, rule analysis, context or report
limits, unavailable configured scanners and unavailable requested opinions. Intentional build
and dependency directory exclusions are counted separately. The built-in rules cover Python,
Rust, JavaScript, JSX, TypeScript and TSX. Repository scans count other formats, including
documentation, as incomplete. Finish review checks changed files against the baseline.
`--rules-only` omits model opinions and language servers. Set `review.external = false` to
disable operator-installed scanners as well.

Reports live at `.declass/runs/<id>/security-review.json`. Repository scans also write
`scan-status.json`, recording the starting commit (or null outside git), dirty state, timing and
model usage. `scan-usage.json` preserves metering even if a started review fails. A captured
source or commit changing during review prevents completion. Incomplete
coverage is explicit; an empty report is not a security certificate. A background process killed
without cleanup can leave a running status; inspect its PID and start a new scan.

In hybrid mode with a local model, `review.local_diff` separately compares the workspace
before execution and at finish. This includes command edits, new files and deletions, including
outside git. The inventory covers up to 20,000 entries, 256 KiB per file and 16 MiB total.
Build and dependency directories are excluded. The private snapshot can contain raw source.
Purge the run to remove it. For older sessions without a baseline the journal can supply
partial coverage. The summary distinguishes reviewed files, exclusions, unavailable files
and skipped reviews. These findings are advisory.

For the rule-based review, local opinions default to protected code and privacy flows. `review.local_open = true` also asks
the local model about ordinary open-code candidates; measurements have not shown an accuracy
gain there. `review.max_candidates` limits local opinions (default 16). Configured sandboxed
language servers supply bounded context when `review.references` is true. They are not installed
automatically. Pass-through and top-clearance finish auditing currently use rules and installed
scanners without a separate local reviewer; a manual scan uses the configured local reader.

An optional fresh-context frontier opinion has no working conversation or tools. It is offered
only for high or locally uncertain findings on eligible open code. Protected paths, private
values, recognized privacy flows and external-scanner candidates are excluded. Enable it with
`declass config set review.frontier true --confirm` (owner only). The extra send requires the
configuration command's existing privacy-loosening confirmation. At most four opinions are
asked per finish or repository scan (`review.max_frontier_candidates`), and each counts against the
run's frontier requests. Usage and failed attempts survive resume. Top clearance never uses this
frontier role.

Optional scanners must already be installed outside the repository. Configure their absolute
executable, argument array, output format and timeout in owner configuration:

```toml
[review.scanners.example]
command = "/absolute/path/to/installed/scanner"
args = ["--format", "sarif", "."] # replace with that scanner's actual arguments
format = "sarif"
timeout_seconds = 60
```

Formats: SARIF, Bandit, gosec, cargo-audit, npm-audit and pip-audit JSON. At most four tools run,
with no network or source writes, on a bounded UTF-8 snapshot. `{workspace}` in an argument is
replaced with that snapshot's directory. Offline databases and configuration must already be
available; tools requiring network access report unavailable. `--rules-only` still runs these
configured tools. Declass bundles no third-party scanner rules and does not execute reviewed source.
Scanner failures and explicit analysis errors mark coverage incomplete. Exit 1 is accepted
only with validated findings; other nonzero exits are failures. New cross-file findings are
retained even when the scanner reports them in an unchanged file.
Raw tool JSON is private at `security-scanners/<index>-{before,after}.json`; untrusted descriptions
do not enter model prompts. Only locations inside the snapshot become advisory findings.

Defaults remain off for finish review, blocking and frontier opinions. The
[auditor report](evidence/reviews/security-auditor-2026-09-30.md) records coverage, measurements and known limits.

## Coding with declass: the workspace

`declass` opens the workspace: one session (one conversation in one workspace) in full screen. You
give a task, declass works on it with its tools (each step shows as a progress line), and the turn ends
with declass's reply, a question for you, or a finished task; your next message continues with
everything said and done so far.

![Declass workspace with the configured model endpoint, network settings and shortcuts](assets/workspace.png)

Before sending the first message, check the destination and policy exceptions. **F7** opens
the offline policy preview. Use `/privacy` for the complete file list and rules. The preview
classifies paths from metadata. Content checks happen when Declass uses a file.
A loopback label describes the configured address. A proxy or tunnel can forward traffic.

- **The screen.** The header: the workspace, the mode, the frontier and local models, and whether
  the privacy boundary is active (in passthrough, a red warning says it is off). The conversation,
  as cells: your messages (`› you`), declass's replies as the frontier writes them (`◆ declass`, formatted
  lightly: headings, lists, quotes, code blocks, inline code and bold), each tool call (`● read`,
  `● run`, `✗` when it failed) with an explicit running/done/failed/stopped status and its prepared
  result (placeholders kept), folded to its first lines (Ctrl-O expands; a failure is shown longer).
  Local questions show the handle, source path when available, every question and the filtered
  answer, with a redaction count. Reads show requested line ranges; long commands remain visible
  in full. The journal also shows every
  edit with its diff (a sensitive or protected file is named, never shown, however the path is
  spelled), what the boundary withheld (`◦`), and
  how each turn ended (`✓ done`, a question, a stop). While declass works a line under the conversation
  shows elapsed time, requests in the current turn and the active operation. It follows new output; PgUp/PgDn or the
  mouse wheel scroll back (it stays put and shows how many rows are below; Ctrl-End on empty input returns).
  The status line's badge says READY, WORKING, DONE, YOUR ANSWER, STOPPED or FAILED, beside the
  turn, cumulative model requests against the session limit and token usage. The side panel (Tab / Shift-Tab cycle
  its tabs; Ctrl-T also cycles through closed; it opens by itself on a window 110 columns or wider):
  **Changes** lists the files the session changed with added/removed line counts above the selected
  file's diff (Ctrl-↑ ↓ pick a file, Ctrl-PgUp/PgDn scroll the diff); files that are sensitive, or
  were produced by a command that read sensitive data, are named and never shown. **Privacy** shows
  individual reads, local questions, commands and filtering decisions, newest first. Its default
  view explains what Declass did, whether a matching cloud send passed its checks, and how the result
  was handled. Ctrl-↑/↓ selects an action; Ctrl-O opens or closes its full record, including the
  exact outbound text, audit number, time and model. Ctrl-PgUp/PgDn scrolls the selected view.
  Prepared results are distinct from records that passed the outbound checks; those records do
  not confirm provider receipt. Failed and pending calls are labeled separately. Outbound
  filtering records identify the history item/call, tool, file and argument field, changed line
  numbers, replacement placeholders and where each value was first detected. They do not log
  the matched secret. The journal groups repeated descriptions from history rechecks; Privacy
  retains the details for each request. Older count-only records are labeled incomplete because
  they did not record the affected fields. Resuming reloads the recorded privacy events.
  Local-model endpoint decisions show the host and trust decision. The latest 500 activities are retained
  in this view; `/audit` opens the full record. Metadata and filtered views are shown without
  opening raw handles or restoring their secret values. **Session** shows turns, requests,
  tool calls, tokens, the frontier requests and working time against the session's limits, and
  the requests each turn may send. Ctrl-PgUp/PgDn scrolls Session details too.
  Colour unless `NO_COLOR` is set.
- **Talking to declass.** Every message is a turn. declass ends it with `declass:` (a reply), `declass asks:`
  (a clarifying question: your next message is the answer) or `declass finished:` (it called `finish`
  and `checks.commands` passed). `//text` sends a message that starts with `/`. `@path` names a
  file of the workspace (Tab completes it). The input box stays editable the whole time:

  | Keys | |
  |---|---|
  | Enter | send (a line ending with `\` continues instead) |
  | Alt-Enter, Shift-Enter, Ctrl-J | a new line in the message (Shift-Enter where the terminal reports it: kitty, WezTerm, Ghostty, foot, recent iTerm2) |
  | ← →, Home / End, Ctrl-Home / Ctrl-End | move by grapheme, line or message; Alt-B / Alt-F and Ctrl-← / Ctrl-→ move by word |
  | Shift + arrows / Home / End | select text; add Ctrl or Alt for word selection |
  | Ctrl-A | select the whole message |
  | Ctrl-C / Ctrl-X | copy / cut selected input; Ctrl-C copies a conversation selection before considering interruption |
  | Ctrl-V, Shift-Insert, `/paste` | explicitly read the local clipboard: insert text or queue an image for the next message |
  | Ctrl-Insert / Shift-Delete | copy / cut selected input |
  | Ctrl-Z / Ctrl-Y, Ctrl-Shift-Z | undo / redo message edits; each paste is one edit |
  | Backspace, Delete, Ctrl-W, Alt-Backspace, Alt-D, Ctrl-K, Ctrl-U, Alt-Y | delete; cut a word or to line end/start; restore the last internal cut |
  | ↑ ↓, Ctrl-N | move between lines, then through earlier messages in this session |
  | Ctrl-R | search message history (type to narrow, Ctrl-R for an older match, Enter takes it into input, Esc cancels) |
  | `/`, F4, Ctrl-Shift-P | command palette; type to filter, ↑↓ / wheel selects, PgUp/PgDn pages, Home/End jumps to first/last, Enter runs, Tab inserts; F4 preserves the draft and Esc restores it |
  | `@`, Ctrl-P | choose a workspace file reference; Ctrl-P appends a picker to the draft |
  | Ctrl-F, `/find` | search rendered conversation text; Enter / Shift-Enter moves between matching rows; Esc returns to the draft |
  | F3 / Shift-F3 | next / previous search result after closing Find |
  | Ctrl-Shift-C, `/copy` | copy the latest reply when nothing is selected |
  | Tab / Shift-Tab | next / previous panel; Tab accepts an active completion or completes `/image` and `/attach` paths |
  | PgUp / PgDn, mouse wheel | scroll conversation; the wheel over panel details scrolls that panel |
  | Ctrl-End with empty input | return to the latest conversation output |
  | Ctrl-O | unfold tool results; in Privacy, show summary / full record |
  | Ctrl-T | cycle Changes, Privacy, Session, closed |
  | F7 | toggle Privacy in the conversation. Below 88 columns, Esc closes the full-width panel and keeps your draft. |
  | Ctrl-↑ / Ctrl-↓, Ctrl-PgUp / Ctrl-PgDn | select a changed file or privacy event; scroll its details |
  | F2 / F1 | settings / scrollable shortcut help |
  | Mouse click / drag | position the input cursor / select text in the input or conversation; Ctrl-C copies |
  | Ctrl-Alt-Z / Ctrl-D | suspend (`fg` resumes) / leave on empty input |

  The command menu uses the available terminal height. When commands do not all fit, it shows
  the visible range, how many remain above/below, and a scrollbar. Click a command to select it;
  Enter runs it. Mouse scrolling over the menu browses commands; outside it, scrolling remains
  with the conversation or side panel. Help, goals, history, status, models and settings come first.

  Text selection supports combining marks, CJK and emoji sequences. Pasted text never submits
  itself. The message editor holds up to 256 KiB and keeps bounded undo history. Ctrl-C with no
  selection clears the draft and follows the interruption rules below. To use the terminal's own
  selection instead, use its mouse modifier (often Option on macOS or Shift on Linux).

  **Clipboard images.** On macOS, copy an image or screenshot, then press **Ctrl-V** or type
  **`/paste`**. Native **Cmd-V** is handled by the terminal and ordinarily pastes text; Declass cannot
  force a terminal to forward an intercepted shortcut. Linux image paste uses system-installed
  `wl-clipboard` on Wayland or `xclip` on X11; `xsel` supports text only. Clipboard actions run in
  a worker with bounded input/output and a three-second helper deadline. There is no clipboard
  polling or clipboard read through OSC 52. Under SSH, use terminal text paste or `/image PATH`
  for an image already on the remote host. Copy can fall back to an OSC 52 write request; the
  terminal decides whether to accept it, and Declass reports that as a request rather than a confirmed
  clipboard change. Clipboard behavior on Linux is covered by mock helpers, not a live desktop test.

  Pasted images are validated and re-encoded as PNG, stored in a private temporary directory
  outside the repository, and removed when the chat ends normally. They are **not marked public**:
  existing image privacy and model-vision settings determine their destination. Clipboard input
  is limited to 16 MiB encoded, 40 million pixels and 16,384 pixels per side; normal image preparation
  applies its additional limits. The temporary store allows up to 64 captures / 256 MiB per chat.
  A crash may leave private temporary files; run-image copies follow normal run retention.

  Queued attachments appear above the message. **`/attachments`** lists their current IDs;
  **`/detach i1`**, **`/detach t1`**, or **`/detach all`** removes them from the queue without deleting
  their source files. Dropped PNG/JPEG/GIF/WebP paths are recognized as images, including quoted
  paths with spaces. Relative attachment paths use the displayed workspace, including with
  `--workspace`. Enter waits while a clipboard image is being prepared. An image queued
  during a running turn is paired with the following message after that turn. If it fails to
  attach, its message is kept unsent for review. File references chosen with `@` are references
  in the prompt; `/attach` snapshots file content.

  Find searches rendered rows (unfold tool details with Ctrl-O to include their contents).
  Settings fields accept bracketed text paste without submitting or approving a change.
  Warnings and setup output appear in the conversation, never over the input.
- **Steering while it works.** Type while declass is working: the message is delivered after the
  current step (its tool results are recorded first; a running command is never cut short), and
  declass takes it into account from its next step. Several messages typed meanwhile arrive together,
  in order. `/stop` ends the turn after the current step; **Ctrl-C** ends it at once and kills a
  running command. Either way the session stays open and declass is told what happened.
- **Commands** (never sent to the model): `/status` (turns, tokens, frontier requests and working
  time against the limits), `/diff` (the workspace against the last commit, or outside a repository the files
  declass wrote against their earlier content; sensitive files are named, not shown), `/undo` (reverts
  the files the last turn wrote through its tools; repeat to go back further; changes made by
  commands are not reverted), `/image <path>` and `/image --public <path>` (attach an image to your
  next message; see Images below), `/mode` (the session's mode) and `/mode top-clearance`
  (continue in top clearance, above), `/quit` (leave; the session stays open), `/close` (end it for
  good), `/help`; and the settings screens: `/settings`, `/models`, `/sensitivity`, `/ip`,
  `/limits`, `/data`, `/audit`, `/runs`.
- **Resuming.** `/quit`, Ctrl-D or Ctrl-C twice at the prompt leaves the session open; `declass
  --resume` continues the latest open one (with a recap of its last turns), `--resume <id>` a given
  one, also after a crash. A normal exit records `open` in the summary and audit end event.
  History also recognizes older normal exits without rewriting their saved logs; actual failures
  and interrupted turns retain their own status. Omit mode, model and endpoint overrides when
  resuming or supply matching values. Start a new session to use a different provider.
- **Recovery.** Use `/recover` to list conflicts or run `declass recover RUN_ID` outside the
  session. Choose `--keep-current N` or `--restore N` for each operation. See the
  [recovery guide](OPERATIONS.md#resolve-interrupted-writes) before restoring.
- **Text attachments.** Drag a Markdown or other UTF-8 text file into the input, or enter
  `/attach /path/to/spec.md`, then send your instruction. Declass confirms the filename and size;
  quoted paths and shell-escaped spaces/parentheses work. The file is snapshotted when attached,
  including files outside the workspace, and included with the next message or steering message.
  Sensitive files use local handles; detected private values are filtered. Large files use the
  normal bounded file view. Each file is limited to 512 KiB, with at most 16 files / 2 MiB pending.
  Attachments delivered in a session remain in its private transcript/handles when resumed.
- **Privacy.** You see real values in your terminal; the frontier gets your messages the way it
  gets task text: detected secrets and personal data become placeholders, and values it has seen
  as placeholders stay placeholders. declass's replies show the real values back to you. See
  [SECURITY.md](../SECURITY.md) (Operator messages).
- **Limits.** Each turn is held to `limits.frontier_requests` (300) and
  `limits.wall_clock_minutes`; the session to `session.frontier_requests` (1500) and
  `session.wall_clock_minutes` (time declass works; time waiting for you does not count). The
  request limits bound how much a runaway or steered agent can send to the frontier; they count
  the agent's own requests, its sub-agents' and security second opinions (a retried attempt is not
  another request). A request is charged before dispatch. Interruption or a restart cannot
  refund it. Local work and retries share the turn deadline. A turn stopped by a limit
  leaves the session open. A used-up session limit
  ends it until the limit is raised.
- **Review an action.** The dialog shows the tool, the applicable rule and the target.
  A proposed edit shows the old and new fragments. A whole-file write shows the proposed
  contents. Protected content stays hidden. Use PgUp/PgDn, Home/End or the mouse wheel
  to inspect the proposal. **Enter defaults to denial**. Select with ↑↓ or y/n, then press
  Enter to confirm. Esc denies the action. Approval applies once. F7 shows recorded decisions.
  Approval requires a terminal.

  ![Reviewing a proposed replacement with Deny selected](assets/approval.png)

- **Memory.** Every command, MCP server and language server Declass starts is held to
  `limits.process_memory_mb` per process and `limits.command_memory_mb` for all of a command's
  processes together (defaults: an eighth and a quarter of this machine's memory, counting
  compressed and swapped memory too). A process above them is stopped and the command's output
  says which and why; when the whole machine is critically short of memory, the command's largest
  process is stopped. Declass never stops a process it did not start.
- **Commits.** In a git repository, a session at a terminal offers `git_commit` with the defaults
  (`git.commit = "ask"`, approval off): before each commit it shows the files and the message and
  waits for your `y`. Nothing else is asked unless `oversight.approve` is on.
- **Without a terminal** (a pipe, a script) `declass` is the same session line by line: your lines
  are read from standard input and declass's output is plain lines.

`declass run` stays the one-shot path (scripts, evaluation): no conversation, and its requests are
unchanged. Its progress goes to standard error so it never looks stalled: on a terminal the steps,
the frontier's text as it streams and a status line (time, frontier requests, output received so far,
what runs now); otherwise one plain line per step with placeholders kept as the frontier saw them, and
a line every 30 seconds while nothing else happens. Standard output holds only the summary, as
before; `--quiet` turns the progress off.

### Workspace settings

**Settings, inside the workspace.** Press F2 or run `/settings`. Use Tab and Shift-Tab to
switch screens or press a number from 1 to 7. The minimum size is 64 columns by 16 rows.
The conversation and draft stay open behind Settings. Press Esc or `q` to return.

On Models, Sensitivity, Limits and Data, press **/** and type part of a key or description.
Select with ↑↓. Press Enter to keep the results, then Enter again to edit the selected value.
Esc cancels editing or clears the filter. Scroll the selected setting with ←→.
In a confirmation dialog, use ↑↓ or PgUp/PgDn to review the full policy difference or
every run listed for deletion before confirming.

![The Limits tab filtered by approval with the effective owner rule selected](assets/settings.png)

**Models** starts with offline checks. Scroll the report with J/K. Press `o` to send online
diagnostics, including short cache and vision prompts. Press `l` to list models anonymously
on configured, authorized loopback ports. Use `[` and `]` to pick a model and `u` to propose
it for the local role. Use `declass setup` to review additional port permissions.
Press `c` to send two short identical prompts for a cache check.

**Other screens.** Open a tab directly with `/models`, `/sensitivity`, `/ip`, `/limits`,
`/data`, `/audit` or `/runs`. The remaining screens cover Sensitivity
(globs, detectors, custom detector patterns, raw-output commands, secret sinks, bulky thresholds;
`t` tests a path — sensitive or not and which pattern matched — and `s` tests sample text, showing
what the detectors and your patterns would replace), IP levels (the workspace tree as git sees it,
so `.gitignore` applies; `i` / `s` mark a file or directory interface-only / sealed, with a preview
of the skeleton the frontier would see), Limits, Data (retention; `x` purges the raw data of runs
older than `data.retention_days`, `X` of every run, after listing them and asking; audit logs are
kept), Audit (each run's records and outbound request summaries as stored, and `v` to verify the
hash chain and its anchor) and Runs (the workspace's runs and sessions, read-only: each as it was
written, beside the files it changed and their diffs; `[` `]` pick one, `←` `→` switch panels,
`J` `K` scroll the diff). The settings screens are generated from the registry and show where each
value comes from (default, owner or project). Edits take the same path as `declass config set`: a
change that loosens privacy shows its diff and needs `y`, `p` switches edits to the project file
(which only tightens and never takes owner-only keys), and every applied change is recorded in the
owner's config audit log. Changes apply from the next session.

## Use Declass from an editor

Experimental. `declass acp` makes Declass the agent of an editor that hosts agents over the
[Agent Client Protocol](https://agentclientprotocol.com) (ACP): Zed, JetBrains IDEs, and Neovim and
Emacs through their ACP plugins. The editor's agent panel is then your terminal: each thread is a
session in the thread's directory, with the same privacy boundary, sandbox, approvals, limits and
audit as `declass` there.

Set Declass up in a terminal first, with `declass setup`; the editor does not show the setup
screen. If something is missing, the editor shows what when it starts the agent.

In Zed, add Declass to `settings.json`, then choose it for a new agent thread:

```json
{
  "agent_servers": {
    "Declass": {
      "command": "declass",
      "args": ["acp"],
      "env": {}
    }
  }
}
```

If the editor does not find `declass`, give its full path with your home directory written out
(the installer puts it in `~/.local/bin`). An editor started from the desktop may not have your
shell's environment: if your cloud model's key is in an environment variable, add it to `env`, or
save the key with `declass setup` instead. `"args": ["acp", "--mode", "top-clearance"]` keeps
everything on your machine. Other ACP clients need the same two things: the command `declass` and
the argument `acp`. Declass speaks protocol version 1 on standard input and output; its log is
standard error, which editors show among their logs.

- **Your messages.** What you type is your message, sanitized as a typed message is. A file or
  folder you @-mention becomes its path in the message, never its content, even when the editor
  sends the content along: the frontier reads the file with Declass's tools, through the boundary,
  so a `.env` or a customer CSV is read only by the local model. Declass reads the file as saved,
  not unsaved changes in the editor. A page the editor fetched for you (an `http` or `https`
  address) is not your words: Declass checks it as it checks a web page its own tools fetch
  (scanned, screened for prompt injection, held locally when large) and gives it to the frontier
  marked as data, not instructions. A page whose address names a file Declass keeps from the cloud
  model (`…/.env`, `…/data/customers.csv`) is not used. Nothing else the editor attaches is used:
  rules, other threads, unsaved buffers, files on a remote host, files outside the thread's
  directory or missing from it, links, images and audio. The agent says what it did not use, and
  nothing of it is sent.
- **What you see.** Replies stream in with placeholders restored, as in the workspace. Each tool
  call shows its arguments and its result as the frontier saw it; an edit shows its diff. A file
  Declass keeps from the cloud model (sensitive by policy or derived from sensitive data, or
  protected source) is named, never shown, however the path is spelled, and the editor is not
  given its place to open. What the boundary withheld from a request shows as a "privacy
  filtering" entry. What a terminal session tells you on its log is in the thread too: files
  Declass could not index or found to hold real data, extensions that differ from their pins, and
  after a turn the files it changed that another tool runs later (a command's are not asked
  about), to review before that tool runs.
- **Approvals.** What `declass` asks at a terminal (`oversight.approve`, commits under
  `git.commit = "ask"`, files another tool runs later) the editor asks in its permission dialog,
  with Allow once and Reject. Anything else denies: rejecting, closing the dialog, stopping the
  turn (an Allow that arrives after you stopped it denies too). Declass remembers no answer.
- **Stopping.** The editor's stop button stops the turn at once, as Ctrl-C does at a terminal;
  the session stays open and Declass is told with your next message.
- **Threads.** Each thread keeps its session. One session runs at a time, as in a terminal: a
  message in another thread leaves the running session open and starts or resumes that thread's
  (resuming takes a moment). While a turn works, or waits for your answer to a permission
  question, a message in another thread is refused at once with a note to send it again when the
  turn ends, or to stop the turn first.
- **Continuing.** A thread's session id is its run id: `declass --resume <id>` continues it in a
  terminal, and `declass audit show <id>` shows what it sent. Closing the editor leaves the
  sessions open. From a thread's first message until you close the editor, or send a message in
  a thread of another directory, Declass holds the thread's directory's workspace lock:
  `declass --resume <id>` there is refused meanwhile, for any of the editor's sessions, and works
  once the editor has closed.

Not yet: reopening a session from an earlier editor run; two threads working at once; slash
commands such as `/plan`, `/goal` and `/undo` (typed in the editor they are a message; use them at
a terminal); session modes; images. Declass does not use the editor's own file and terminal
methods: it works with its own sandboxed tools, write journal and undo. MCP servers the editor
offers are not started: Declass starts only the servers in its own configuration, where they are
pinned, checked and approved.

## Tools and privacy controls

### Sensitive-content detection

**What the detectors find.** Declass's own secret and personal-data detectors, the gitleaks rule set
(221 rules for specific services' credentials, used as data: pinned in
`crates/declass-boundary/rules/`, updated with `tools/update-rules.sh <version>`), international
phone numbers, IBANs, the main EU/UK national IDs with their check digits, IPv6 and labelled postal
addresses. `declass doctor` shows the rule set in use; [SECURITY.md](../SECURITY.md) (Detection) lists
everything with measured recall, false positives and limits. A person's name in free text has no
shape to detect: with `sensitivity.local_pii_pass = true` (off by default; it costs local model
time on every public result with prose) the local model marks names and postal addresses in the
prose of public content, and they become placeholders like detected values.

**Custom detector patterns.** `sensitivity.custom_patterns` takes regular expressions for values
only you know are sensitive (customer ids, internal host names): every match becomes a `data`
placeholder, in sensitive and public text alike. A project may add patterns; removing one loosens
privacy and needs confirmation.

### Operator approval

**Operator approval** (`oversight.approve`, owner config only; default `off`): with `risky`, Declass
asks y/N on the terminal before a `sensitive_data` command, a protected edit, or a write to anything
other than an ordinary source or test file; with `all`, before every command and write. A refusal
is returned to the model as a tool error, and every decision is in the run's audit log. A run with
approval on and no terminal refuses to start. Details: [SECURITY.md](../SECURITY.md) (Oversight).

### Outbound network policy

A [signed machine policy](MANAGED_POLICY.md) can impose ceilings on all six grant lists.
Only destinations common to the applicable ceiling and owner list can be used.
`mcp.enabled = false` disables both owner and plugin MCP servers, including local stdio
servers, in sessions, diagnostic probes and live extension checks.

**Upgrade step.** Every channel starts with an empty list, including on existing installations.
Grant each destination in interactive setup or the owner config before connecting. The CLI needs
`--confirm` to add grants. Each list replaces its previous value. A repository cannot grant
access. Review the settings with `declass privacy`.

On unmanaged devices, the next outbound policy check reads the current owner lists.
Removing a grant blocks new decisions for that destination. Existing streams and requests
already in progress can continue. Invalid owner configuration blocks new connections.
Other restrictions, including server trust and tool availability, still apply. Managed
sessions keep their startup policy and require a restart to pick up policy changes.

For built-in API key providers, setup shows the provider's exact host and port before
requesting a missing grant. Press **y** to save it and continue to key entry or model
discovery. Setup retries a transient cloud connection or server failure once. Press **Esc**
to cancel a pending retry or **r** to refresh the model list after a request finishes.
Press **r** in the provider or server list to pick up external grant changes.

For example, this owner config grants just a local Ollama server and the OpenAI API.
ChatGPT sign-in and token refresh also require `auth.openai.com:443` in the frontier list.
Replace the example hosts with the ones you use.

```toml
[network]
default = "deny"
audit = true
frontier.allow = ["api.openai.com:443"]
local.allow = ["127.0.0.1:11434"]
commands.allow = []
web.allow = []
mcp.allow = []
advisories.allow = []
```

Use exact `host:port` entries, including default ports, with brackets for IPv6 such as
`[::1]:8080`. Wildcards, URL paths and credentials are invalid. For a LAN model, grant its
numeric address in both `network.local.allow` and `local.allowlist`. Prefer HTTPS or an SSH
tunnel. Model endpoint trust checks still apply. A grant covers every path on that host and
port, so only grant endpoints you trust. Top clearance further restricts runs to the local model.

Optional grants each have a separate purpose.

| Owner list | Applies to |
|---|---|
| `network.commands.allow` | Proxy hostnames and ports. The default registry filter also applies. |
| `network.web.allow` | Fetches, redirect hops, web search sources and backends, including search over MCP. Private web addresses still need `web.allowlist_private`. |
| `network.mcp.allow` | HTTP tool servers, including plugin servers. Stdio servers run offline. |
| `network.advisories.allow` | Explicit advisory updates, including `api.osv.dev:443` for online package queries. |

For example, allow Cargo registry downloads, then revoke them.

```sh
declass config set network.commands.allow '["index.crates.io:443","static.crates.io:443"]' --confirm
declass config set network.commands.allow '[]'
```

Policy decisions are appended to the owner's `network-audit.jsonl` in the state directory
(default `~/.local/state/declass`, or `$DECLASS_CONFIG_HOME/state` when overridden). Each
entry records time, process, channel, stage, port, decision, policy digest and validity, and the approved destination or
a digest of a denied destination. A request can have separate lookup and send decisions.
Permission to attempt a connection does not establish that a transfer succeeded. See the
run audit for further checks and proxy outcomes. Audit write failures block transmission.

### Command networking and troubleshooting

**Network for commands** is off with no grants. With `sandbox.network = "registries"`,
the egress proxy permits only the intersection of `network.commands.allow` and
`sandbox.registries`. The legacy `"all"` setting drops the registry filter and keeps the
exact grants and proxy. The `"off"` setting always disables networking. With a proxy,
commands can also use their own loopback test servers on supported development ports.
Whatever the mode, a `sensitive_data`
command has no network, nor does a check that can read protected source. Add a registry (owner
config only; adding asks for `--confirm`, removing does not):
`declass config set sandbox.registries '["registry.npmjs.org", "npm.pkg.github.com"]' --confirm`
(host names, `*.domain`, optionally `:port`; without a port 443 and 80). The proxy refuses registries on private addresses in every mode. Package caches are kept per run in its
scratch directory (npm, pip and the others download again in a new run; cargo reuses the crates
your own `~/.cargo` holds, which commands can read but never write). Commands cannot read the
credential stores in your home directory (`~/.npmrc`, `~/.cargo/credentials.toml`, `~/.ssh`,
`~/.aws`, shell histories and startup files, browser profiles; the list is `HOME_SECRETS` in
`crates/declass-sandbox`), so a token in `~/.npmrc` is not available to them. Each connection is an
`egress` event in the run's audit log (host, port, bytes each way, allowed or refused; never a
path). `cargo new` makes no `.git` in commands (they may not create one). An owner config from an
earlier version with `sandbox.network = true` or `false` still works: it reads as `"all"` or
`"off"` and Declass prints a note. Details: [SECURITY.md](../SECURITY.md) (Command network).

**Command troubleshooting.** Temporary files belong in the command's private `$TMPDIR` or the
workspace. A hard-coded `/tmp/file` or home-directory write can be denied. Use `list_files`,
`search` and `read_file` for file discovery and reads; commands cannot inspect `.declass` or `.git`
(nor the repository's history in a linked worktree, a subdirectory of a repository, or a clone
that borrows another repository's objects). A command cannot rename or remove a file it may not
read (sensitive data, protected source, `.git`), rename or remove a folder that holds one, or move
the workspace or its scratch directory (on macOS it cannot change their mode either); it can
still create and write files there. So these now fail part-way: `rm -rf config` removes the files
it may read and stops at the folder; `mv dir other` fails when `dir` holds such a file; rotating
`*.log` files, `rm -rf logs` and `rm -rf data` (under the default `data/**` rule) fail. On Linux
such a folder is a mount point while the command runs, so moving a file into or out of it is a
copy: `mv` does it, a program that renames directly gets "Invalid cross-device link". Remove or
move those files with the file tools, or run the command yourself outside Declass. A server a command
starts in the background (`npm run dev &`) is stopped when that command ends: see below. The
file tools take a path in any letter case or Unicode form macOS would open (`Src/Main.rs` for
`src/main.rs`) and use the name as it is on disk.
Skills cannot grant access to a browser daemon, its saved profile or host sockets.

Start a preview server and run its client check inside the **same command**. Declass stops all
child processes when that command ends, including background processes started with `nohup`.
On macOS with the default network policy, choose an unused loopback port such as 8000 or 5173;
an arbitrary port may be blocked. Keep an occupied host service running and choose another port.
Connection errors and permission denials now include recovery guidance without changing policy.
Check the actual test's exit status: a trailing `cat`, `head` or `tail` can hide a pipeline failure.

**Visual verification.** Screenshots and visual claims require the actual application or browser
renderer. A canvas mock can test logic, but its output does not prove that the real interface
renders correctly. If the configured tools cannot launch a browser or inspect an image, Declass
should report that limit. A refused image read creates no content handle: `ask_local` cannot
inspect a filename or an invented ID. Configure a local vision model, or explicitly attach a
non-sensitive image with `/image --public PATH` when the frontier supports vision. Sensitive
and protected paths keep their existing restrictions. See Images below.

### Web tools and search

**Web tools** require `web.enabled` and at least one grant in `network.web.allow`. When enabled, the frontier gets `web_fetch` (a public page
as text; HTML is converted with links kept; `start_line`/`end_line` read part of a long page) and
`web_search` (title, URL, snippet and source per result). Requests are made by the host, never by commands
(commands' own network is `sandbox.network`, below): `GET` only (a search backend's own API may `POST`),
`http`/`https`, public addresses only (checked after DNS and on every redirect), at most
`web.max_bytes` per response and `web.timeout_secs` per request. `web_fetch` does not read the
result pages of general search engines (Google, Bing, DuckDuckGo and the like): searching is
`web_search`'s job.

Search works without setup, and Declass runs it itself: with `web.search.backend = "auto"` (the
default, the `native` backend) the host asks public sources that publish an API for automated
use, in parallel, with no search provider in between, and merges their answers (each source's
first result, then each source's second, a page listed twice shown once). Every source asked
receives the query and your address, so a search now reaches several parties; `declass doctor`
("web search") lists them.

| Source | What it finds | Asked | Service and limit (without a key) |
|---|---|---|---|
| `stackoverflow` | Stack Overflow questions (answers, score, tags) | by default | Stack Exchange API; 300 requests a day per address |
| `wikipedia` | English Wikipedia articles | by default | MediaWiki API; one request at a time, one a second |
| `github` | GitHub repositories | by default | GitHub REST search, never with a token; 10 searches a minute |
| `crates`, `npm`, `pypi` | packages (`pypi`: an exact name only) | by default when the workspace root has a `Cargo.toml`, a `package.json`, or a Python project file (`pyproject.toml`, `setup.py`, `setup.cfg`, `requirements.txt`, `Pipfile`); otherwise on request | crates.io one request a second; npm's registry search; PyPI's JSON API |
| `github_issues` | GitHub issues and pull requests (error messages, bug reports) | on request | shares GitHub's 10 a minute |
| `serverfault`, `superuser`, `askubuntu`, `unix` | those Stack Exchange sites | on request | shares Stack Exchange's quota |
| `hackernews` | Hacker News stories and their discussions | on request | Algolia's HN Search API; 10,000 an hour |
| `arxiv` | arXiv papers | on request | arXiv API; one request every 3 seconds |

The frontier picks sources per search (`web_search {query, count?, sources?}`); the tool's
description lists the run's sources. Each result shows its source, and the reply starts with what
every source did (its result count, "answered earlier" for an answer kept from earlier in the run,
"skipped" when a rate limit or a source's requested pause would make it wait, "timed out"). A
source gets 10 seconds (or `web.timeout_secs` when shorter), so a slow one never holds up the
others. Stack Overflow and GitHub match every word: a few distinctive words (a name, an error
message) find more than a sentence. Google, Bing and DuckDuckGo are never asked: they publish no
API for this, and Declass does not scrape their result pages.

`web.search.sources` chooses the sources (owner only, confirmed): `["auto"]` (the default: the
table above), `auto` plus names to ask those by default too, or names alone to allow only those.

With a Z.ai frontier and its key, `auto` uses Z.ai's own search instead: its queries go only to the
provider that already receives the session, and it finds pages the native sources do not (set
`web.search.backend = "native"` to keep searches off it). Other backends are used only when the
owner names them in `web.search.backend`; a SearXNG URL or a Brave key alone does not select them
(runs and `declass doctor` name those settings as unused):

| Backend | Who receives the queries | Cost |
|---|---|---|
| `native` (`auto` without a Z.ai frontier) | each source asked (above) | none, no key |
| `searxng` | your instance at `web.search.searxng_url`, which passes queries on to the engines it is set up with | none |
| `brave` | Brave (key in `$BRAVE_API_KEY`) | Brave's plan |
| `wikipedia` | the Wikimedia Foundation (English Wikipedia's search only) | none, no key |
| `zai` (`auto` with a Z.ai frontier and its key) | Z.ai (with a Z.ai frontier, the provider that already receives the run) | coding plan: the plan's search server, counted in the plan's credits; otherwise the Web Search API, billed per search to the account balance (`web.search.zai_engine`) |

```sh
declass doctor                                                               # "web search": the backend, its sources and their hosts
declass config set web.search.sources '["auto", "github_issues"]' --confirm  # also ask GitHub's issue search by default
declass config set web.search.sources '["wikipedia", "stackoverflow"]' --confirm  # only these two
declass config preset searxng --confirm       # private search: settings for a local SearXNG + the docker command
declass config set web.search.backend '"brave"' --confirm                    # Brave Search API; key in $BRAVE_API_KEY
declass config set web.search.backend '"zai"' --confirm                      # Z.ai's search (the plan's server with a coding-plan frontier)
declass config set web.search.backend '"none"'                               # no web_search
declass config set web.allowlist_private '["wiki.corp", "10.20.0.0/16"]' --confirm   # intranet hosts for web_fetch
declass config set --project web.enabled false                              # no web tools in this repository
```

**Private search.** `declass config preset searxng --confirm` sets `web.search.backend = "searxng"` and
`web.search.searxng_url = "http://127.0.0.1:8888"`, writes a SearXNG `settings.yml` with the JSON
format enabled next to the owner config (`~/.config/declass/searxng/`, kept if it exists), and prints
the command that starts it in Docker or OrbStack, listening on loopback only:

```sh
docker run -d --name declass-searxng --restart unless-stopped \
    -p 127.0.0.1:8888:8080 \
    -v "$HOME/.config/declass/searxng:/etc/searxng" \
    docker.io/searxng/searxng:latest
declass doctor --online        # the "web search" check sends it one test query
```

Declass never starts the container itself. Queries then leave your machine only as SearXNG's own
requests to the engines it is set up with: from your address, without an account or key.

**Z.ai search** (`web.search.backend = "zai"`). With a Z.ai frontier (the GLM Coding
Plan), `zai` searches through the plan's Web Search server: no extra key, counted in the plan's
credits (1.2 credits a search as of 2026-09). Its results vary: often only a hit's site is given
(marked "the site only" in the results), and technical queries sometimes get unrelated hits. Z.ai's Web Search API
(`web.search.zai_engine = "search_pro_jina"` or `"search-prime"`) gave better results with page
addresses in tests, but it is billed per search ($0.01 as listed in 2026-09) to the account's
balance, which the coding plan does not cover; without a balance it answers that the account has
none.

In hybrid mode a URL or query holding a placeholder or a known sensitive value, in any part of the
request and in any spelling the check reads (encoded, spelled out, cut into parts, as digits of a
withheld number), is refused before its name is resolved or anything is sent (for a native search,
before any source is contacted; every request declass makes to a third party goes through one checked
client), and fetched content and
results are shown as untrusted data with your own sensitive values replaced (what a public page
holds is public: nothing on it is withheld or blocks a later request). Every call is an audit event
(host, bytes, outcome; a native search one per source asked). Native sources are held to the same
address rules as `web_fetch`. Details: [SECURITY.md](../SECURITY.md) (Web tools).

### Git tools

**Git tools** (when the workspace is a git repository; see Without git above): `git_status`, `git_log {path?, rev?,
max_count?}` (hash, date, author, subject; at most 100), `git_show {rev, path?}` (a commit's
message, files and per-file diffs, or a file as it was at `rev`) and `git_blame {path, start_line?,
end_line?}` (at most 400 lines per call). Commands still cannot read `.git`; a `git ...` command
gets a hint to use these tools. In hybrid mode history is shown by path, like `read_file`: a path
that is sensitive now is sensitive in every revision (held locally, a secret file with its values
replaced), protected source's history is withheld (sealed paths never appear), and old diffs and
commit messages are scanned, so a key removed long ago or an author's email becomes a placeholder.

`git_commit {message, paths?}` commits files the run (or session) wrote itself, or a subset of
them, to the current branch as the operator. It never commits sensitive, derived or protected
files, ignored files or files with a git filter (LFS), refuses a message holding a placeholder or a
sensitive value, runs no hook and never pushes, resets, checks out or switches branches. Each
commit records its hash, paths and index update status in the audit log. If the branch moved
but the index update failed, the commit exists. Inspect `git status` and the reported commit
before changing the index. Do not repeat the commit. `/undo` in a session reverts files, never commits.

```sh
declass config set git.author '"Ada Lovelace <ada@example.com>"'   # else user.name/user.email from git config
declass config set oversight.approve '"risky"'                     # git.commit = "ask" (default): each commit asks, in declass run too
declass config set git.commit '"allow"' --confirm                  # commit without asking (e.g. with approval off)
declass config set --project git.commit '"off"'                    # no git_commit in this repository
```

With the default `git.commit = "ask"`, each commit waits for your approval. In an interactive
session it is asked in the workspace (files and message, answer `y`) even with approval off;
where nobody can be asked (`declass run` with approval off, a session without a terminal) `git_commit` is
not offered. The read-only git tools always are. Details: [SECURITY.md](../SECURITY.md) (Git
tools).

### MCP servers

**MCP servers** (`[mcp.servers.<name>]` in the owner config, or declared by a
[native plugin](EXTENSIONS.md#optional-mcp-tool-servers)): Declass's
own Model Context Protocol client (stdio and streamable HTTP) starts each enabled server at run
start and offers its tools as `mcp__<server>__<tool>`. A stdio server runs in the command sandbox
(same hidden paths as commands, the workspace as working directory, no network, only the environment variables named in `env`); an HTTP server is reached from the host
(`https`, or `http` to loopback; credentials by variable name in `headers_env`). Like every
sandboxed process, a stdio server cannot read the credential stores in your home directory
(`~/.ssh`, `~/.aws`, `~/.kube`, `~/.config/gh`, `~/.npmrc` and the rest of the list in
[SECURITY.md](../SECURITY.md)) or Declass's sign-ins. A server that needs one names it in
`read_home_secrets`, e.g. `read_home_secrets = [".kube"]`; `declass doctor` lists every such
exception. Each server is pinned the first time a run starts it (its program, the package a
launcher runs, and every tool definition); a change is reported, or the server is withheld under
`extensions.integrity = "enforce"`, also when it rewrites its tools during a run.
[Pin and verify extensions](EXTENSIONS.md#mcp-servers).

```toml
[mcp.servers.everything]                  # a stdio server
command = "/usr/local/bin/mcp-server-everything"  # preinstalled
network = false                          # true prevents startup

[network.mcp]
allow = ["mcp.example.com:443"]

[mcp.servers.tickets]                     # a remote server
url = "https://mcp.example.com/mcp"
headers_env = ["Authorization=TICKETS_AUTH"]   # $TICKETS_AUTH holds "Bearer ..."
trust = "sensitive"                       # results stay on this machine
approve = "always"                        # ask before every call (oversight.approve = "risky")
```

`trust = "public"` (default): results are scanned and shown like public command output, and a call
whose arguments hold a placeholder or a known sensitive value is refused. `trust = "sensitive"`:
results stay on this machine (a handle and a local summary, like a `sensitive_data` command); for a
stdio server, placeholders in the arguments are resolved to their values (it is local). `approve`
(`writes` by default) decides which tools need the operator under `oversight.approve = "risky"`:
tools the server does not declare read-only, every tool (`always`) or none (`auto`); with `all`,
every call is asked. Tool descriptions and schemas are untrusted text: scanned and length-capped.
A server that fails to start, stops or hangs costs its calls (tool errors), never the run. Every
start and call is an audit event. `declass doctor` starts each stdio server (HTTP servers with
`--online`) and reports how many tools it offers; `declass config list` shows every server's settings.
Settings are owner-only and changes that start programs or reach servers need `--confirm`, e.g.
`declass config set mcp.servers.fs.command '"my-mcp-server"' --confirm`. Details:
[SECURITY.md](../SECURITY.md) (MCP servers).

### Language servers

**Language servers** (`lsp.*` settings; on by default when a server is installed): the frontier
gets `code_nav` (`definition`, `references`, `hover`, `symbols`, `workspace_symbols`,
`diagnostics`; answers are `path:line:col  text` lines, lines and character columns counted from 1
as `read_file` shows them) and `rename` (applied to every file at once, or to none). After
`edit_file`, `write_file` or `rename` on a file whose server is running, the result ends with a
short `diagnostics:` section (errors first). Declass looks for `rust-analyzer`,
`typescript-language-server`, `pyright-langserver` or `basedpyright-langserver`, `gopls` and
`clangd` on `PATH` (`declass doctor` lists what it found); a server starts on first use, runs in the
command sandbox without network, and is restarted once if it crashes (then the tools report it
unavailable and the run goes on). Other servers, or other commands for these languages:

```toml
# ~/.config/declass/config.toml (owner only; `declass config set lsp.servers.zig.command '"zls"' --confirm` works too)
[lsp.servers.zig]
command = "zls"
extensions = ["zig"]

[lsp.servers.rust]                         # replaces the built-in rust-analyzer lookup
command = "/opt/ra/bin/rust-analyzer"
env = ["RA_LOG"]                           # variables passed through by name
```

`declass config set --project lsp.enabled false` turns the tools off for one repository.

Servers read the workspace like checks do: protected source yes, sensitive files, `.git` and
`.declass` never. In hybrid mode an answer that points into a sensitive or sealed file shows only its
location, an interface-only file shows declarations only, and `rename` refuses to touch any of
them. Details: [SECURITY.md](../SECURITY.md) (Language servers).

### Sub-agents

**Sub-agents** (`subagents.*` settings; on by default): the frontier gets `delegate {task, mode,
paths?, budget?}`, which hands a sub-task to a sub-agent: a fresh loop that knows only the task
(none of the conversation), works with the same tools, boundary and sandbox, never more, and
answers with a report that becomes the tool result. Use it where a fresh context pays off:

- `mode: "read"` to investigate: "where is the retry policy applied, and which callers override
  it?", "why does `tests/export.rs` fail?", "summarize what `src/billing/` exposes". Read
  sub-agents read, search, use the git tools and `ask_local`, run commands with the repository
  read-only, and change nothing. Several asked for in one response run at the same time
  (`subagents.max_parallel`, 3 by default), so one turn can survey several parts of a large code
  base while the main conversation keeps only the reports.
- `mode: "write"` with `paths` (globs such as `src/export/**`) for one focused change: it edits
  and creates files matching `paths` only (anything else is refused), runs one at a time, and its
  result lists the files it changed (created, or `+added -removed` lines). Its commands are
  read-only too, so building and testing stay with the main loop.

Each sub-agent is held to `subagents.max_requests` (60) and `subagents.max_minutes` (a `budget`
`{requests, minutes}` in the call can only lower them), and never more than the run's remaining
requests (split between sub-agents that start together); its requests and time count against the
run's limits. One that runs out stops, and the frontier is told. Sub-agents cannot delegate.
`/undo` in a session reverts what a writing sub-agent wrote in that turn, and a sub-agent cut off by a crash or Ctrl-C is rolled back
when the run or session continues. In the workspace their steps show under their id (`⇢ sub-agent
a1 (read): ...`, `[a1]  · read_file ...`, `⇠ sub-agent a1 completed`); the Runs screen shows them
indented the same way, and `summary.json` reports their requests and usage under `stats.subagents`.

```sh
declass config set --project subagents.max_parallel 2         # fewer at once
declass config set --project subagents.max_requests 20        # fewer frontier requests per sub-agent
declass config set subagents.model '"glm-5.3-flash"' --confirm # another model at the frontier endpoint
declass config set --project subagents.enabled false          # no delegate in this repository
```

In hybrid mode a sub-agent sees exactly what the main loop would (summaries, handles and
placeholders, never sensitive content); every request it makes passes the same outbound gate and
is in the same audit log, with `subagent_start` and `subagent_end` events (the task's hash, never
its text). Details: [SECURITY.md](../SECURITY.md) (Sub-agents).

### Local explorer

**Local explorer** (`explore.*` settings; off by default until measured): with a local model
enabled, the frontier gets `explore {question, paths?, depth?}`. The local model answers a
where/what/how question ("where is the retry policy applied?", "how does an order reach the
invoice?", "which tests cover the CSV export?") by searching and reading the repository itself, in
as many steps as it needs, and the frontier gets one result: a short answer and file:line
references with one-line notes, each checked against the files, with the code at the reference
quoted from open source files. A frontier that would otherwise list, search and read over several
turns (each resending the whole conversation) spends one.

```sh
declass config set explore.enabled true              # offer explore (hybrid and pass-through)
declass config set explore.quick_steps 12            # local model requests per quick call (default depth)
declass config set explore.thorough_steps 30         # ... per thorough call
declass config set explore.max_seconds 600           # time of a thorough call (a quick one: a third)
declass config set explore.max_read_kb 96            # tool output a thorough call reads (a quick one: half)
```

The explorer only reads: `read_file`, `list_files`, `search`, `code_nav` when language servers
are available, and the read-only git tools; no commands, no network, no delegation, no writes. It
reads sensitive files as they are (the local model may), but in hybrid mode its report is cleaned
as local-model output before the frontier sees it: a reference to `data/customers.csv line 3` is
fine (it points to the file's structure view), its content is not, values of the data are withheld
wherever the report names them, and protected source is never quoted (an interface-only file's
reference points to its skeleton, a sealed one's says only that it exists). Keep `explore.max_read_kb` within
your local model's context (data files take about one token per 2 bytes). A call that runs out of
steps or time before it reports tells the frontier which files it read. In pass-through mode the
report is shown as written. Each call is an `explore`
audit event (the question's hash, steps, bytes, local seconds; never content), its local time is
in `summary.json` (`stats.ledger.explore`), and the Runs screen (`/runs`) shows each call's
outcome and counts. Details: [SECURITY.md](../SECURITY.md) (Local explorer).

### Images

**Images** (PNG, JPEG, GIF, WebP): `read_file` on an image in the workspace, `declass run --image
<path>` (repeatable), and `/image <path>` in a session (attached to your
next message). Every image is decoded, scaled to `images.max_side` (1568 px) and encoded again,
which drops its metadata (EXIF location, text chunks); files over 20 MB, or that stay over
3.75 MB encoded, are refused. Detectors cannot read text in an image, so in hybrid mode:

- by default the **local model describes** the image and the frontier gets the description,
  cleaned like any local output (values it recognizes become placeholders, names are withheld),
  plus a handle for `ask_local` follow-up questions. This needs a local model that reads images:
  `local.vision = true` (`declass config set local.vision true --confirm`).
- the frontier gets the **image itself** only when it is public: the operator attaches it with
  `--image-public <path>` or `/image --public <path>` (recorded in the audit log as the operator's
  decision), or `images.to_frontier = "public"` and it is a workspace file on a path that is
  neither sensitive nor protected. This needs `frontier.vision = true` (the `anthropic` and `openai`
  presets set it).
- an image on a **sensitive path** never goes to the frontier, marked public or not; one on a
  protected path is neither shown nor described.
- anything else is **refused with the reason** (for an attachment, before the run starts or
  before the message is sent), never sent anyway.

In pass-through mode an image goes to the frontier when `frontier.vision` is on and is refused
otherwise. Images the frontier sees are kept in the run directory by digest; transcripts and audit
records hold the digest, never the image. `declass doctor --online` tells you whether your models
really read images (see below). Details: [SECURITY.md](../SECURITY.md) (Images).

```sh
declass config set local.vision true --confirm            # a vision-language local model describes images
declass config set frontier.vision true --confirm         # the frontier model accepts images
declass config set --project images.to_frontier '"never"' # default; "public" also sends non-sensitive workspace images
```

### Local-model setup

![The Declass setup screen with Local only selected, the privacy, models and review steps, and local, cloud and network status](assets/setup.png)

*Captured from interactive setup with a test server and a synthetic provider key.*

**Getting a local model.** The interactive `declass setup` automatically checks the
`127.0.0.1:port` entries in `network.local.allow`, including custom ports. It reads
each authorized server's model list (`/v1/models`, or `/engines/v1/models` for Docker Model Runner), and offers
the served text/chat models. Its defaults cover Ollama (11434), LM Studio (1234), llama.cpp (8080,
and 9931 for builds since October 2026), LocalAI, MLX and TensorFold (8080), vLLM and oMLX (8000),
SGLang (30000), LMDeploy (23333), Docker Model Runner (12434), Lemonade (13305), exo (52415),
mlx-serve (11234), TabbyAPI (5000), Jan Desktop (1337), Jan CLI (6767), GPT4All (4891), KoboldCpp
(5001), Strata (8095), and LiteLLM (4000).

Setup also finds a runtime on a port it chose itself (`--port`). It lists processes (`ps`),
recognises local model runtimes by their executables, asks the OS which loopback ports those
processes listen on (`lsof` on macOS, `ss` on Linux), and shows listeners that need permission
separately from servers that returned a list. Command lines are read only to recognise a runtime and are never kept. A
runtime that runs without serving, such as LM Studio with its server off, is named with how to start
it. A server that answers HTTP 401 or 403 is listed as needing an API key. On a default port, it
must refuse with a JSON error, as model APIs do, so other services on those ports don't show up.

Interactive setup also checks filenames under the default Ollama, LM Studio and oMLX
model directories in your home directory. These hints can help you find installed models
when a server is offline. Files on disk and unchecked presets are never offered as verified
models. Press **r** after starting a server. Setup does not scan the LAN.

**Saved servers.** Setup shows your configured local endpoint and model first, including
LAN servers. A saved entry describes your configuration. Select it to review access.
When a grant is missing, setup shows the exact host and port before contacting the server.
You can also choose a detected listener, select a common port or enter a custom URL.

Verify the destination and press **y** on the permission screen to add it to
`network.local.allow`. This persistent grant covers every path and service on that host
and port. Declass records the change and continues setup with your choices intact.
Cancelling setup leaves the approved permission in place. The permission review is
read-only under managed policy. **Enter** cannot grant access.

Select the saved URL to reuse its configured credential. If the saved key has no
verified endpoint binding, setup prompts for a replacement before listing models.
Enter a key or the name of an environment variable prefixed with `$`, such as
`$OMLX_API_KEY` for oMLX. The variable must be set in the shell that starts Declass.
Review the URL and key source before saving. Only the variable name goes into the config.
An IP and its DNS name require separate grants even when they reach the same server.
Remote model trust and plain HTTP each require explicit approval before listing.
Plain HTTP exposes credentials and content on the network. Prefer HTTPS or a loopback
SSH tunnel. Saving the HTTP exception affects all allowlisted local servers.

`DECLASS_LOCAL_PORTS` restricts checks to the listed ports, disables process and model
directory inspection and grants no permissions. Alternatively,
`declass setup --local-url URL` selects a custom endpoint. A remote local endpoint
must pass Declass's allowlist and transport checks before discovery contacts it. Interactive
discovery does not attach API keys. If a server requires one, choose it and enter a variable
such as `$JAN_API_KEY` or `$LITELLM_API_KEY`. Only the variable name is saved. Model discovery
does not download, load or test a model.

With no `local.base_url` in your user config, `declass run` also looks for a server on this machine
only, lists what answered, and uses it for that run when exactly one model is on
offer (saying so, and recording it in the run). With several, or none, it prints the exact
`declass config set` commands and stops. It never writes configuration: `declass config preset <name>`
does that, through the same `--confirm` and audit path as any endpoint change.

**Setup screen.** Declass has no default models. The first interactive `declass`
session and `declass setup` without options open a privacy chooser.

- **Local only** goes directly to local models. The selected model handles your
  code and protected files. Saving sets `clearance.required = "top"`.
- **Protected hybrid** lists cloud providers with available credentials first.
  You can also sign in with a ChatGPT plan in a browser. Choose a cloud model,
  then a local model. Skipping the local model sets `local.enabled = false`.
  If you previously saved local-only mode, lifting it requires **y** on the
  model review. Setup cannot lift a project or managed requirement.
- **Managed enterprise** shows how to check a separately enrolled installation.
  The standard CLI cannot enroll a device.

Use **↑↓** to move, **Enter** to choose and **Esc** to return. **Home** and **End**
jump to either end of a list. **Page Up** and **Page Down** move through longer
lists. Press **r** to refresh the privacy or provider screens. Press **q** outside
a text field to quit.

You can type a custom server URL. Setup asks separately before contacting a
non-loopback host and before sending data over plain HTTP to that host. Enter
`$NAME` to use an environment variable or paste a key. Declass stores a pasted
key in an owner-only file under `credentials/<role>/<endpoint hash>/` next to
its config. Each save uses a new slot. The configuration identifies the slot
and never holds the key. A 401 response prompts for credentials. You can also
type a model name the server supports but does not list.

The final review shows who receives what. You must choose at least one model.
You can scroll a long review, but saving requires the entire review to fit on
screen at once. For scripts, `declass setup --provider … --yes` leaves
`clearance.required` unchanged.

### Upgrade existing credentials and sessions

Use `declass doctor` to inspect the selected providers. Credentials are scoped to their
role and normalized endpoint, including the base path. Changing a URL can require
selecting a credential again. Run `declass setup` if a saved key cannot be verified.
Old `credentials/frontier/api_key` and `credentials/local/api_key` files are left in place.
Declass does not copy them to a new endpoint. A fresh save publishes one configuration
after validation and key staging. A warning about a pending config audit means the
settings were saved. The next load or update retries the missing audit entries.

Resume checks the recorded providers against the current configuration. A matching
provider can use a rotated key from the same source. When an older session lacks the
information to verify a credential, keep its history with `declass history` and start
a new session after configuring the provider. Do not edit the saved manifest to resume.

### Local model checks

In hybrid mode the local model also checks what Declass sends, not only what it reads. Each check is
on by default; a project may turn one on but never off, and turning one off in your own config
loosens privacy and needs `--confirm`.

| Setting | What the local model does |
|---|---|
| `sensitivity.local_judge` | Reads each summary, answer, brief and explorer report it wrote next to the content and withholds the parts that reveal a specific record, person or value, even paraphrased (`⟨withheld:inference⟩`; the whole output when most of it does) |
| `sensitivity.question_intent` | Classifies each `ask_local` question; one aimed at a single record or value ("is customer 7's balance above 900?", in any language) is answered as a question about format and structure |
| `sensitivity.injection_screen` | Screens public files, web pages, MCP results and public command output that look like they address an AI agent; a confirmed injection is marked as data for the frontier and marks the run (see `oversight.on_injection`) |
| `sensitivity.egress_meaning` | Before a web search, a fetch or a call to a network MCP server, checks the request against what the local model told the frontier this run; a request that carries those facts is refused, and so is one it could not check |
| `sensitivity.classify_content` | At run start, reads a sample of public data-like files (JSON, SQL, YAML, logs, notes; not source, tests or fixtures) and holds those with real personal or business data as sensitive, once per file version |
| `sensitivity.operator_pii` | Marks names and addresses in your task and messages, which become placeholders before the frontier sees them |
| `sensitivity.local_narrative` | At the end of a run, writes an account of what the frontier could have learned from local output to the run's `disclosure-narrative.md` (owner-only, never sent) |
| `review.local_diff` | Reviews a bounded set of changed files for data exfiltration, logging of secrets, removed checks and backdoors; findings are advisory and added to the finish summary. A protected rewrite with a serious finding is refused |

**`oversight.on_injection`** (owner only; default `approve`): after a run has read a prompt injection,
`sensitive_data` commands, protected edits, writes outside source files, commits, web tools and MCP calls need your approval as
with `oversight.approve = "risky"`; without a terminal they are refused and the run continues.
`notice` only marks the content.

Every check adds local model time. Measured with a 27B model on a LAN server: about 5 seconds to
classify a question or check an outbound request, about 8 to judge an output, and one call of about
5 seconds per data-like file the first time it is seen. Every decision is an audit event, shown in the Privacy
panel and counted in `declass audit disclosure`. `declass local-eval --suite all` measures your model
in these roles against labelled cases. The local model can withhold and refuse; it never approves
anything the deterministic checks refused.

### Privacy without a local model

**Privacy mode without a local model.** `declass config set local.enabled false` (a repository's own
config may set it too) runs hybrid mode with no local model: nothing is probed or contacted, no
model reads sensitive content, and the frontier sees it only as handles (their error lines with
values replaced, and line shapes or structure views) and synthetic samples. `ask_local` and `edit_protected` are refused, and the task tells
the frontier so. Top clearance, and `sensitivity.local_pii_pass` (which would otherwise be skipped
without a word), refuse to start. Turning it back on lets a local model read sensitive content
again, so it needs `--confirm`. The work is harder for the frontier without answers about the
data; the evaluation lane `declass-hybrid-nolocal` measures by how much.

### Structure views and masked output

**Structure of sensitive data** (`sensitivity.structure_views`, on by default; hybrid mode). The
frontier is told how sensitive data is laid out without seeing it, computed here without a model:
the task note outlines each sensitive file (`data/orders.json: JSON, an object; its records are the
84 elements of \`orders\`: orders[].placed_at (string, date-time yyyy-MM-dd'T'HH:mm:ss'Z'), …`),
and a file's view shows its structure: per field the type, how often it is present, null or empty,
a bucket of distinct values, lengths and shapes (`9999-99-99`, `Aa Aa`, `a.a99@a-999.a`; date
layouts as pictures), and anomalies (two date layouts in one field, integers above 2^53, embedded
delimiters and quotes, keys named `__proto__`). A log shows its line templates; a `.env` file how
each value is written (`integer, 3 digits`, `double-quoted; exported; secret-like, 32 chars`).
Counts and shapes, never values.

A data file's view also holds the first record of its **synthetic sample**, and
`synthetic_sample(handle="h3", rows=10)` gives more (`sensitivity.synthetic_rows`, 20 at most;
0 turns samples off): the file's records with every value replaced by a generated fake of the same
shape (valid dates in the same layout, card numbers and IBANs that pass their checks, emails at
`.test`, the same nulls, missing keys, quoting and delimiters), checked before it is shown to hold
no real value. It is not sensitive: use it as a test fixture. A fixture file made only of sample
lines stays readable to commands even under a sensitivity glob (a `.csv` under `tests/`) for as
long as it holds exactly those lines.

The output of a `sensitive_data` command is shown with every value masked (up to 80 lines):
values as shapes, secrets as `•••`, words kept when they are the public files', the task's, the
command's own or common toolchain words (`passed`, `expected`), numbers of up to two digits as written while `sensitivity.masked_numbers` (24 per
run) lasts, other numbers as `9`s. A short output (at most 200 characters: a count, a match, a yes
or no) is a probe of the data: the run shows at most `sensitivity.output_probes` (12) of them, then
withholds each (the view no longer depends on it; each probe is an `output_probe` audit event). A
project may lower all of these; raising them, or turning views on again, needs `--confirm`.
`cargo run -p declass-boundary --example structure_report -- <workspace> <task file> <state dir>`
prints what the frontier would be shown of a workspace's sensitive files.

### Condensed command output

**Condensed command output.** In hybrid mode, test, build and install output the frontier may see
is shown condensed (`context.condense_output`, on by default): failing tests with their assertion
messages, the first compiler or type error of each kind whole and later ones by location and label,
each warning once per place, summary counts, the exit code and the sandbox's notes. Passing tests,
compile, download and progress lines, repeated warnings, the middle of a long failure and deep
stack frames are left out; each omitted run is one marker naming its lines
(`[lines 4-12 omitted: 8 passing tests, 1 routine line]`), and the view ends with
`condensed from N lines; read_raw(handle="h3", start_line=..., end_line=...) for the full output`.
Formats: `cargo test` and rustc (`cargo build`, `check`, `clippy`), pytest, unittest, jest, vitest,
mocha, `node --test`, `go test`, tsc, eslint, npm, pnpm and yarn, Maven, Gradle, and any output that
reports pass/fail counts. Shown as before: output under about 300 tokens; output in no recognized
format (over `sensitivity.bulky_tokens`: the first lines and an outline, as before); output a view
would cut by less than 30%; output of a command that shows or searches files (`cat`, `grep`,
`git diff`) or that the model piped through a filter (`| grep FAIL`; `| head` and `| tail` are
fine); and output held as sensitive (a `sensitive_data` command's, or over 6,000 characters while
command output is sensitive). Pass-through mode shows command output as it is. On the recorded Gate 2
and X1/X2 runs the condensed outputs shrank by 48%, but only 43 of 1,635 command outputs qualified
(the models already cut test output with `| tail`, and most command output is file reading):
0.26% of the hybrid lane's input tokens.

### Diagnostics

**`declass doctor`** checks the configuration and its origins, the config audit chain, settings looser
than their defaults, the frontier endpoint and whether its key variable is set (the value is never
printed), local-endpoint trust (loopback, allowlist, the plain-HTTP rule), the sandbox, git (and,
outside a repository, what works without one), supported instruction files and overrides, disk
space, the audit chains and anchors of the latest runs, run data past retention, the approval
mode, and whether release signing keys are present (a warning in a build made by
`tools/release.sh`; a note in a development build, since no release has been published). It uses no
network by default. `--online` adds one model listing per configured server (and the local model's
context window), and a cache-reuse check that sends the frontier and the local model the same short
built-in prompt twice (nothing from the workspace) and reports the cached input tokens of the
repeat, warning when there are none, and a vision check that shows the local model (and the
frontier, when `frontier.vision` is on) two generated one-colour images and asks for the colour: a
model whose answers do not match fails while its `*.vision` setting says it reads images (some
servers accept image parts and silently drop them; the model then describes an image it never
saw). Exit code: 0 pass, 1 warn, 2 fail.

Live smoke tests, one per local backend, run with
`DECLASS_LIVE_OLLAMA_URL=http://127.0.0.1:11434/v1 cargo test -p declass-boundary --test backend_smoke -- --ignored`
(also `LMSTUDIO`, `LLAMACPP`, `VLLM`, `OMLX`, `MLX`; `DECLASS_LIVE_<BACKEND>_MODEL` picks the model).

## Models

`declass setup` looks for provider keys by environment variable name. One key lets it select a cloud
provider automatically; several prompt for the intended recipient. `--yes` does not guess among
several cloud accounts. It fetches only that provider's model listing, chooses the existing or
preset model if served, otherwise offers a short ranked list of candidate chat models. A listing
that explicitly says tools or chat are unsupported excludes that model. This is a suggestion,
not a tool-use benchmark. Authentication rejection stops setup. If a listing is unavailable for
another reason, a preset model or `--model ID` can be used. Image input is enabled automatically
only for the preset's known default or when the listing advertises image input. Run
`declass doctor --online` to check the selected model's listing, context, cache and image behavior.

| Frontier preset | Key variable | API dialect |
|---|---|---|
| `zai` | `ZAI_API_KEY` | OpenAI-style chat |
| `anthropic` | `ANTHROPIC_API_KEY` | Anthropic Messages |
| `openai` | `OPENAI_API_KEY` | OpenAI Responses |
| `chatgpt` | none: `declass login chatgpt` | OpenAI Responses, billed to your ChatGPT plan |
| `gemini` | `GEMINI_API_KEY` | OpenAI-style chat |
| `openrouter` | `OPENROUTER_API_KEY` | OpenAI-style chat |
| `deepseek` | `DEEPSEEK_API_KEY` | OpenAI-style chat |
| `xai` | `XAI_API_KEY` | OpenAI-style chat |
| `mistral` | `MISTRAL_API_KEY` | OpenAI-style chat |
| `groq` | `GROQ_API_KEY` | OpenAI-style chat |
| `cerebras` | `CEREBRAS_API_KEY` | OpenAI-style chat |
| `together` | `TOGETHER_API_KEY` | OpenAI-style chat |
| `fireworks` | `FIREWORKS_API_KEY` | OpenAI-style chat |
| `qwen` (Singapore endpoint) | `DASHSCOPE_API_KEY` | OpenAI-style chat |

`frontier.dialect` also supports compatible custom endpoints. The preset URLs and protocol choices
follow the providers' published APIs; live provider/model combinations still need checking with
your account. Mistral, Together and Fireworks deliberately have no hardcoded model: setup uses a
live listing or `--model`. For Fireworks, setup also tries its public account-scoped model
catalog when the inference endpoint has no listing; an account-specific deployment may still need
`--model`. These presets are tested against scripted protocol streams; they are not
a claim that every hosted model supports Declass's tool calls. The outbound gate filters, checks and
audits the exact request body in each dialect.

### ChatGPT plan

With a ChatGPT Plus or Pro plan, the frontier can run on the plan instead of an API key. Declass
uses OpenAI's [Sign in with ChatGPT for open-source apps](https://developers.openai.com/siwc/token-sharing-open-source/sign-in),
which sends requests to the public Responses API (`https://api.openai.com/v1`), never to ChatGPT's
own backend.

```sh
declass login chatgpt                       # browser sign-in; approve "Declass" and its use of your plan
declass config preset chatgpt --confirm     # frontier.auth = "chatgpt", GPT-6.1 Sol, Responses
declass setup --provider chatgpt            # or: choose from the models your plan offers
declass doctor --online                     # sign-in, the plan's model list, a cache probe
```

- **Sign-in.** The first sign-in registers Declass with your account, and later ones reuse that
  registration. Declass verifies the ID token's signature, issuer, audience and nonce, and needs the
  plan-usage permission (`chatgpt.tokens.use.direct`). If you decline it, nothing is saved.
- **Tokens.** Access tokens last an hour and are renewed automatically, under a lock so two
  Declass processes never race. The sign-in lasts while Declass is used at least once every
  30 days.
- **Storage.** Credentials are written owner-only (`0600`) in `credentials/chatgpt/` beside the
  owner config (`~/.config/declass/` or `$DECLASS_CONFIG_HOME`). That directory is denied to every
  command the agent runs.
- **Usage and limits.** Review or limit Declass's use of your plan at
  [ChatGPT settings → Usage](https://chatgpt.com/settings/usage). On Plus, the five-hour limit is
  shared with every app that uses the plan. When the limit is reached the request stops with that
  link instead of retrying. At run start Declass prints `frontier: your ChatGPT plan (usage:
  https://chatgpt.com/settings/usage)`.
- **Request shape.** The plan route accepts a narrower request than the API. Declass groups its
  tools in one namespace and omits the output-token cap and temperature. The audit records that
  exact body.

`declass logout chatgpt` revokes the sign-in at OpenAI and deletes the tokens. Add `--forget` to
sign in with a different account.

Only ChatGPT plans are offered this way. Anthropic's terms do not allow third-party apps to use
Claude Pro or Max plan credentials, and Google ended third-party use of Gemini CLI sign-ins, so
those providers use API keys. Coding plans that issue an API key work as ordinary presets or a
custom `frontier.base_url`: z.ai, Kimi, MiniMax and Alibaba's Model Studio. Check
each plan's terms for the tools it covers.

The local model measured most is `omlx-coding` (Qwen 3.8 27B on oMLX), chosen with `declass local-eval`.
Only oMLX has served live runs so far; other local backends have preset/discovery tests and need
a live smoke test on the operator's machine. `omlx-coding` does not read images, so
`local.vision` stays off. Generic OpenAI-compatible local servers work on loopback or an
allowlisted host; plain HTTP away from loopback needs `local.allow_plaintext`.

## Configuration

Every setting is defined in one registry and editable with `declass config` or in the workspace (`/settings`):
models, sensitivity rules and detectors, protected paths and IP levels, budgets, retention.
Credentials and endpoints live only in your user config (`~/.config/declass/config.toml`); a
repository's `.declass/config.toml` can make privacy stricter but never looser. Settings that
earlier releases used for cost estimates and dollar limits were removed; a configuration or policy
file that still sets one loads with a warning naming it (`<file>: <key> was removed (<why>); delete
it`).

### Long conversations

When a conversation grows past `context.mask_at` (0.7) of `context.window_tokens` (200K), old
tool results are replaced by short stubs that name the call, oldest turns first. With
`context.compaction` on (off by default until it is measured), a long conversation is also
condensed by the local model:

```sh
declass config set context.compaction true
declass config set context.compact_at 100000   # estimated request tokens that trigger it
declass config set context.compact_to 0.4      # what it is brought down to, as a fraction of that
```

Past `context.compact_at`, masking is tried first; if it cannot bring the conversation down to
`context.compact_to` of the threshold, everything between the first message and the recent turns
is replaced by a working summary the local model writes (the task, what was done and why, what
failed, the state, what is open, and the exact paths and names). The recent turns stay verbatim,
and the frontier reads files again when it needs them. It needs a local model (hybrid mode with `local.enabled`); a
failure leaves the conversation as it was and masking goes on. Keep `context.compact_at` below
`context.mask_at` of the window. Each compaction appears in the run's progress, on the Runs screen, as
a `compaction` audit event and in `summary.json` (`stats.compactions`).

To see what compaction would do to a recorded run, replay its transcript offline with your local
model:

```sh
cargo run -p declass-cli --example compaction_replay -- .declass/runs/<run-id> --out /tmp/compaction
```

It reports each event (tokens before and after, local seconds), request tokens over the run with
and without compaction, and writes each summary to the output directory.
