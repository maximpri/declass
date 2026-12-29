// SPDX-License-Identifier: GPL-3.0-or-later
//! Privacy-first setup. Discovery can list models on previously authorized
//! loopback servers. Other listeners are shown without contacting them.
//! Model settings and new network permissions have separate reviews.
//!
//! Like the settings screens, this holds no provider code: discovery, model
//! listings, the ChatGPT sign-in and saving are the CLI's ([`SetupBackend`]),
//! run on worker threads so the screen stays responsive. Saving goes through
//! the audited owner-config path, and only after the review screen.

mod landing;

use crate::models::Job;
use crate::term::safe;
use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{EnterAlternateScreen, LeaveAlternateScreen};
use ratatui::layout::{Constraint, Flex, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Clear, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Tabs,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A cloud provider the operator can choose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudProvider {
    /// The preset name (`declass config preset <name>`).
    pub name: String,
    pub label: String,
    /// The environment variable holding its key; empty for a ChatGPT plan.
    pub key_env: String,
    /// Its key is in the environment.
    pub key_found: bool,
    /// Paid for with a ChatGPT plan (browser sign-in) instead of a key.
    pub plan: bool,
    /// The plan is signed in already.
    pub signed_in: bool,
    /// The preset's model, offered when the provider lists none.
    pub default_model: String,
    /// The host requests go to, for the review.
    pub host: String,
}

impl CloudProvider {
    fn ready(&self) -> bool {
        if self.plan {
            self.signed_in
        } else {
            self.key_found
        }
    }
}

/// A local model server found on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalServer {
    pub base_url: String,
    /// The identified backend (Ollama, LM Studio, ...), or a generic name.
    pub backend: String,
    pub models: Vec<String>,
    /// The variable its key is read from, when the backend uses one.
    pub api_key_env: Option<String>,
    /// It refused to list its models without an API key (HTTP 401 or 403):
    /// choosing it asks for one.
    pub needs_key: bool,
}

/// A listener identified by the OS, or a port explicitly requested by the owner.
/// Its model list has not been read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub label: String,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalKeyState {
    None,
    Configured,
    NeedsReplacement,
}

/// Configured endpoint metadata only. Discovery never contacts this address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedLocal {
    pub base_url: String,
    pub host_port: String,
    pub model: String,
    pub key: LocalKeyState,
}

/// Effective permissions. Only literal IPv4 loopback ports enter discovery.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkInfo {
    pub local_ports: Vec<u16>,
    pub destinations: Vec<String>,
    pub configured: Option<SavedLocal>,
    pub cloud_grants: usize,
    pub missing_cloud: std::collections::BTreeMap<String, String>,
    pub managed: bool,
}

impl NetworkInfo {
    fn permits(&self, destination: &str) -> bool {
        self.destinations
            .iter()
            .any(|d| d.eq_ignore_ascii_case(destination))
            || destination
                .strip_prefix("127.0.0.1:")
                .and_then(|p| p.parse::<u16>().ok())
                .is_some_and(|p| self.local_ports.contains(&p))
    }
}

/// What setup found, before the operator chooses anything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    pub providers: Vec<CloudProvider>,
    pub servers: Vec<LocalServer>,
    pub pending: Vec<Candidate>,
    /// Shortcuts for common ports when no live listener was identified.
    pub presets: Vec<Candidate>,
    pub network: Option<NetworkInfo>,
    /// Local filenames are hints only, never selectable model IDs.
    pub installed: Vec<String>,
    pub local_required: bool,
    /// The owner config file the choices are saved to.
    pub config_path: String,
    /// Problems worth knowing first (the command sandbox is unavailable, ...).
    pub warnings: Vec<String>,
    /// Local runtimes that run but serve on no port, each a sentence saying
    /// how to start its server.
    pub idle: Vec<String>,
    /// The owner config requires top clearance (`clearance.required = "top"`,
    /// as an earlier setup without a cloud model saves it): saving a cloud
    /// model lifts it, which the review says and which takes `y`.
    pub owner_requires_top: bool,
}

/// A server address the operator typed, as the backend reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlInfo {
    /// `host:port`, the local allowlist's form.
    pub host_port: String,
    /// On this machine: no allowlist entry needed.
    pub loopback: bool,
    /// Plain HTTP.
    pub plaintext: bool,
}

/// An API key typed on the screen: held in memory until it is saved, and
/// never shown or printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

/// Where an API key comes from: `$NAME`, an environment variable (only its
/// name is saved), or the key itself, pasted (saved in Declass's
/// credentials, owner-only, never in the configuration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    ConfiguredLocal,
    Env(String),
    Pasted(Secret),
}

/// Reads what was typed at a key prompt: nothing (no key), `$NAME` (a set
/// environment variable) or the key itself.
pub fn parse_key(input: &str) -> Result<Option<KeySource>, String> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(None);
    }
    let Some(name) = input.strip_prefix('$') else {
        if input.chars().any(char::is_whitespace) {
            return Err("A key has no spaces. Paste the key itself, or type $VARIABLE.".into());
        }
        return Ok(Some(KeySource::Pasted(Secret::new(input))));
    };
    let name = name.trim_start_matches('{').trim_end_matches('}');
    let valid = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid {
        return Err(format!("${name} is not a variable name."));
    }
    match std::env::var(name) {
        Ok(v) if !v.trim().is_empty() => Ok(Some(KeySource::Env(name.to_owned()))),
        _ => Err(format!(
            "${name} is not set in the shell that started Declass. Paste the key itself, or set it and start again."
        )),
    }
}

/// Where a chosen key comes from, for the review.
fn key_origin(key: &KeySource) -> String {
    match key {
        KeySource::ConfiguredLocal => "existing endpoint credential".into(),
        KeySource::Env(name) => format!("key from ${name}"),
        KeySource::Pasted(_) => "key saved in Declass's credentials".to_owned(),
    }
}

/// An HTTP 401 or 403: the key is missing or wrong.
fn unauthorized(error: &str) -> bool {
    error.contains("401") || error.contains("403") || error.contains("rejected the key")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudChoice {
    pub provider: String,
    pub label: String,
    pub model: String,
    /// `None`: the provider's own variable (found in the environment) or
    /// its plan sign-in.
    pub key: Option<KeySource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalChoice {
    pub base_url: String,
    pub model: String,
    pub key: Option<KeySource>,
    /// A remote host the operator allowed to receive sensitive files
    /// (`local.allowlist`).
    pub allow_host: Option<String>,
    /// The operator accepted plain HTTP to it (`local.allow_plaintext`).
    pub plaintext: bool,
}

/// What to save. `None` is a deliberate skip: no cloud model means every
/// session is local-only; no local model means sensitive files are only ever
/// handles. Never both.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    pub cloud: Option<CloudChoice>,
    pub local: Option<LocalChoice>,
    /// The operator saved with `y` on a review that said the cloud model
    /// lifts the owner's `clearance.required = "top"` ([`Found::owner_requires_top`]).
    /// Only then is it lifted: never as a side effect of Enter.
    pub lift_top: bool,
}

/// What setup asks of the rest of Declass. Every method may block (network,
/// browser); the screen calls them on worker threads. None may print.
pub trait SetupBackend: Send + Sync {
    /// Persist only the reviewed permission. A provider identifies a cloud grant.
    fn grant_permission(
        &self,
        provider: Option<&str>,
        destination: &str,
    ) -> Result<Option<String>, String>;

    /// Keys in the environment, the ChatGPT sign-in, local servers on this
    /// machine's ports. Lists no cloud provider's models.
    fn scan(&self) -> Found;
    /// The provider's agent models, most suitable first.
    fn cloud_models(&self, provider: &str, key: Option<&KeySource>) -> Result<Vec<String>, String>;
    /// The ChatGPT plan sign-in: opens the browser, passes the address to
    /// `show` (for when it does not open), waits; returns who signed in.
    fn sign_in(&self, show: Box<dyn Fn(String) + Send>) -> Result<String, String>;
    /// Reads a typed server address.
    fn check_url(&self, url: &str) -> Result<UrlInfo, String>;
    /// The models a local server lists (`choice.model` is ignored); a remote
    /// host is contacted only with the operator's `allow_host`.
    fn local_models(&self, choice: &LocalChoice) -> Result<Vec<String>, String>;
    /// Saves the plan through the audited owner-config path; returns the
    /// settings written.
    fn save(&self, plan: &Plan) -> Result<Vec<String>, String>;
}

/// How setup ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Saved { plan: Box<Plan>, lines: Vec<String> },
    Cancelled,
}

/// Takes the terminal, runs setup, and gives the terminal back (also on a
/// panic). `session_follows`: a session starts once setup is saved (the
/// first `declass`), rather than setup ending there (`declass setup`).
pub fn run(backend: Arc<dyn SetupBackend>, session_follows: bool) -> std::io::Result<Outcome> {
    let mut out = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    ratatui::crossterm::terminal::enable_raw_mode()?;
    let _restore = Restore;
    execute!(out, EnterAlternateScreen, EnableBracketedPaste)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(out))?;
    let mut wizard = Wizard::new(backend);
    wizard.session_follows = session_follows;
    loop {
        terminal.draw(|f| wizard.draw(f))?;
        if let Some(outcome) = wizard.outcome.take() {
            return Ok(outcome);
        }
        // Only workers need animation and polling. Otherwise sleep until a
        // key, paste or resize instead of redrawing a whole model catalog.
        if !wizard.busy() || event::poll(Duration::from_millis(120))? {
            match event::read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => wizard.key(key),
                Event::Paste(text) => wizard.paste(&text),
                _ => {}
            }
        }
        wizard.tick();
    }
}

struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        if let Ok(mut out) = std::fs::OpenOptions::new().write(true).open("/dev/tty") {
            let _ = execute!(
                out,
                DisableBracketedPaste,
                LeaveAlternateScreen,
                ratatui::crossterm::cursor::Show
            );
        }
        let _ = ratatui::crossterm::terminal::disable_raw_mode();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Welcome,
    Enterprise,
    Permission,
    Cloud,
    SignIn,
    CloudKey,
    CloudModel,
    CloudName,
    Local,
    LocalUrl,
    AllowHost,
    Plaintext,
    KeyEnv,
    LocalModel,
    ModelName,
    Review,
    Saving,
    Saved,
}

/// One row of the cloud list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloudRow {
    Provider(usize),
    Skip,
}

/// One row of the local list.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LocalRow {
    Configured,
    Model {
        server: usize,
        model: String,
    },
    /// A server found that lists its models only with a key.
    Locked {
        server: usize,
    },
    Pending(u16),
    Other,
    Skip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tone {
    Info,
    Good,
    Problem,
}

/// The setup screen's state; [`run`] feeds it keys and draws it, tests do the
/// same against a test backend.
pub struct Wizard {
    backend: Arc<dyn SetupBackend>,
    step: Step,
    found: Option<Found>,
    scanning: Option<Job<Found>>,
    cursor: usize,
    /// Remember the privacy choice across model lists and rescans.
    privacy: usize,
    cloud_fallback: bool,
    /// Set during the delay and the single retry. Esc drops the pending request.
    cloud_retry: Option<Instant>,
    granting: Option<Job<Result<Option<String>, String>>>,
    permission: String,
    permission_cloud: Option<String>,
    permission_visible: std::cell::Cell<bool>,
    too_small: std::cell::Cell<bool>,
    /// How many list choices fit, for paging and the scrollbar.
    visible_rows: std::cell::Cell<usize>,
    /// The provider chosen on the cloud list.
    provider: Option<usize>,
    /// The key typed for it, when its own variable is not set.
    cloud_key: Option<KeySource>,
    /// Models listed for the step showing them (cloud or local).
    models: Option<Vec<String>>,
    listing: Option<Job<Result<Vec<String>, String>>>,
    signing: Option<Job<Result<String, String>>>,
    sign_in_url: Arc<Mutex<Option<String>>>,
    saving: Option<Job<Result<Vec<String>, String>>>,
    /// The local server being set up (model filled in last).
    local_draft: LocalChoice,
    url_info: Option<UrlInfo>,
    /// Why the key is asked for: what the server answered (`HTTP 401`; empty
    /// when discovery found it refusing), and whether a key was tried.
    key_refusal: String,
    key_rejected: bool,
    input: String,
    plan: Plan,
    /// Whether each side was decided (chosen or skipped).
    cloud_decided: bool,
    message: Option<(Tone, String)>,
    saved: Vec<String>,
    ticks: usize,
    outcome: Option<Outcome>,
    /// A session starts after saving (the first `declass`), so the last
    /// screen says how to begin it; else setup simply ends.
    session_follows: bool,
    /// The first line of the review on screen (↑↓ scroll it).
    review_scroll: usize,
    /// From the review's last drawing: whether any of it was off screen, and
    /// the largest scroll. Saving waits until all of it is on screen; a review
    /// not drawn yet counts as hidden.
    review_view: std::cell::Cell<(bool, usize)>,
}

impl Wizard {
    pub fn new(backend: Arc<dyn SetupBackend>) -> Self {
        let scan = backend.clone();
        Self {
            scanning: Some(Job::spawn(move || scan.scan())),
            backend,
            step: Step::Welcome,
            found: None,
            cursor: 0,
            privacy: 0,
            cloud_fallback: false,
            cloud_retry: None,
            granting: None,
            permission: String::new(),
            permission_cloud: None,
            permission_visible: std::cell::Cell::new(false),
            too_small: std::cell::Cell::new(false),
            visible_rows: std::cell::Cell::new(0),
            provider: None,
            cloud_key: None,
            models: None,
            listing: None,
            signing: None,
            sign_in_url: Arc::default(),
            saving: None,
            local_draft: LocalChoice::default(),
            url_info: None,
            key_refusal: String::new(),
            key_rejected: false,
            input: String::new(),
            plan: Plan::default(),
            cloud_decided: false,
            message: None,
            saved: Vec::new(),
            ticks: 0,
            outcome: None,
            session_follows: true,
            review_scroll: 0,
            review_view: std::cell::Cell::new((true, 0)),
        }
    }

    /// How setup ended, once it has.
    pub fn outcome(&self) -> Option<&Outcome> {
        self.outcome.as_ref()
    }

    /// Whether a worker is still running (tests wait on it).
    pub fn busy(&self) -> bool {
        self.scanning.is_some()
            || self.granting.is_some()
            || self.listing.is_some()
            || self.cloud_retry.is_some()
            || self.signing.is_some()
            || self.saving.is_some()
    }

    /// Collects finished workers.
    pub fn tick(&mut self) {
        self.ticks = self.ticks.wrapping_add(1);
        if let Some(result) = self.granting.as_ref().and_then(Job::poll) {
            self.granting = None;
            match result.unwrap_or_else(|()| Err("Permission worker stopped".into())) {
                Ok(warning) => {
                    self.continue_after_grant();
                    if let Some(warning) = warning {
                        self.message = Some((Tone::Problem, warning));
                    }
                }
                Err(error) => {
                    self.message = Some((Tone::Problem, format!("Permission not saved: {error}")))
                }
            }
        }
        if let Some(r) = self.scanning.as_ref().and_then(Job::poll) {
            self.scanning = None;
            let found = r.unwrap_or_else(|()| Found {
                warnings: vec!["Discovery stopped. Press r to retry.".into()],
                local_required: true,
                ..Found::default()
            });
            if self.step == Step::Welcome {
                if (found.local_required || found.owner_requires_top) && self.cursor == 0 {
                    self.cursor = 1;
                }
            } else {
                self.cursor = 0;
            }
            self.found = Some(found);
        }
        if self.listing.is_none() && self.cloud_retry.is_some_and(|due| Instant::now() >= due) {
            self.list_cloud_models();
        }
        if let Some(r) = self.listing.as_ref().and_then(Job::poll) {
            self.listing = None;
            let retried = self.cloud_retry.take().is_some();
            match r.unwrap_or_else(|()| Err("the listing stopped unexpectedly".into())) {
                Ok(ids) if !ids.is_empty() => {
                    if self.step == Step::LocalModel
                        && let Some(c) = self
                            .configured()
                            .filter(|c| c.base_url == self.local_draft.base_url)
                    {
                        self.cursor = ids.iter().position(|id| id == &c.model).unwrap_or(0);
                    }
                    self.models = Some(ids);
                }
                Err(e)
                    if self.step == Step::CloudModel
                        && !retried
                        && matches!(
                            e.as_str(),
                            "timed out"
                                | "connection refused"
                                | "model listing read failed"
                                | "HTTP 408"
                                | "HTTP 500"
                                | "HTTP 502"
                                | "HTTP 503"
                                | "HTTP 504"
                        ) =>
                {
                    self.cloud_retry = Some(Instant::now() + Duration::from_millis(500));
                }
                Err(e) if unauthorized(&e) && self.step == Step::CloudModel => {
                    let label = self
                        .chosen_provider()
                        .map_or(String::new(), |p| p.label.clone());
                    self.message = Some((
                        Tone::Problem,
                        format!(
                            "{label} refused the key ({e}). Paste the right key, or type $VARIABLE."
                        ),
                    ));
                    self.input.clear();
                    self.go(Step::CloudKey);
                }
                Err(e) if unauthorized(&e) => {
                    // The key screen itself says what the server answered.
                    self.key_rejected = self.local_draft.key.is_some();
                    self.key_refusal = e;
                    self.local_draft.key = None;
                    self.ask_key_env();
                }
                result if self.step == Step::CloudModel => {
                    let reason = match result.as_deref() {
                        Ok(_) => "No usable models listed",
                        Err(e) if e == "HTTP 404" => "Model listing unavailable (HTTP 404)",
                        Err(e) if e == "HTTP 429" => "Rate limited (HTTP 429)",
                        Err(e) if e == "connection refused" => "Could not connect to provider",
                        Err(e) if e == "model listing read failed" => "Incomplete model list",
                        Err(e) if e == "timed out" => "Model listing timed out",
                        Err(e) if e.contains("network.frontier.allow") => {
                            "Blocked by network.frontier.allow"
                        }
                        _ => "Could not fetch models",
                    };
                    // The provider listed nothing usable: its preset's model.
                    let fallback = self.chosen_provider().map(|p| p.default_model.clone());
                    match fallback.filter(|m| !m.is_empty()) {
                        Some(model) => {
                            self.message = Some((
                                Tone::Problem,
                                if retried {
                                    format!("{reason} after 2 attempts · r to retry")
                                } else {
                                    format!("{reason}. Preset only · r to retry")
                                },
                            ));
                            self.cloud_fallback = true;
                            self.models = Some(vec![model]);
                        }
                        None => {
                            self.message = Some((
                                Tone::Problem,
                                "The provider listed no models. Check its key, then choose it again."
                                    .into(),
                            ));
                            self.go(Step::Cloud);
                        }
                    }
                }
                Ok(_) => {
                    // It answers but lists nothing: a model it serves can
                    // still be typed ("Type a model name…" is the only row).
                    self.message = Some((
                        Tone::Problem,
                        "That server lists no models. Type the name of one it serves, or load one (for example `ollama pull qwen3:8b`) and choose the server again."
                            .into(),
                    ));
                    self.models = Some(Vec::new());
                }
                Err(e) if self.typed_server() => {
                    // Back at the address, as typed, to correct it.
                    self.message = Some((
                        Tone::Problem,
                        format!("Could not reach {}: {e}", self.local_draft.base_url),
                    ));
                    self.input = self.local_draft.base_url.clone();
                    self.go(Step::LocalUrl);
                }
                Err(e) => {
                    self.message = Some((Tone::Problem, format!("Could not reach it: {e}")));
                    self.go(Step::Local);
                }
            }
            self.cursor = 0;
        }
        if let Some(r) = self.signing.as_ref().and_then(Job::poll) {
            self.signing = None;
            match r.unwrap_or_else(|()| Err("the sign-in stopped unexpectedly".into())) {
                Ok(who) => {
                    if let (Some(found), Some(i)) = (self.found.as_mut(), self.provider) {
                        found.providers[i].signed_in = true;
                    }
                    self.message = Some((Tone::Good, format!("Signed in as {who}.")));
                    self.list_cloud_models();
                }
                Err(e) if self.step == Step::SignIn => {
                    self.message = Some((Tone::Problem, format!("Sign-in failed: {e}")));
                    self.go(Step::Cloud);
                }
                Err(_) => {}
            }
        }
        if let Some(r) = self.saving.as_ref().and_then(Job::poll) {
            self.saving = None;
            match r.unwrap_or_else(|()| Err("saving stopped unexpectedly".into())) {
                Ok(lines) => {
                    self.saved = lines;
                    self.message = None;
                    self.go(Step::Saved);
                }
                Err(e) => {
                    self.message = Some((Tone::Problem, format!("Not saved: {e}")));
                    self.go(Step::Review);
                }
            }
        }
    }

    fn go(&mut self, step: Step) {
        self.permission_visible.set(false);
        self.step = step;
        self.cursor = 0;
        if step == Step::Review {
            self.review_scroll = 0;
            self.review_view.set((true, 0));
        }
    }

    /// Saving lifts the owner's `clearance.required = "top"`: a cloud model is
    /// chosen and an earlier setup without one saved it.
    fn lifts_top(&self) -> bool {
        self.plan.cloud.is_some() && self.found.as_ref().is_some_and(|f| f.owner_requires_top)
    }

    /// Saves the plan from the review: only once all of the review is on
    /// screen, and, when it lifts local-only, only with `y` (`lift`), never
    /// with Enter alone.
    fn save(&mut self, lift: bool) {
        self.message = None;
        let lifts = self.lifts_top();
        if lift && !lifts {
            return;
        }
        if self.plan.cloud.is_none() && self.plan.local.is_none() {
            self.message = Some((Tone::Problem, "Choose at least one model.".into()));
            return;
        }
        if self.review_view.get().0 {
            self.message = Some((
                Tone::Problem,
                "Part of the review is off screen. Enlarge the terminal so all of it shows, then save (↑↓ scroll it)."
                    .into(),
            ));
            return;
        }
        if lifts && !lift {
            self.message = Some((
                Tone::Problem,
                "Press y to save and allow the cloud model to receive your code and task, or Esc to go back."
                    .into(),
            ));
            return;
        }
        self.plan.lift_top = lifts;
        let (backend, plan) = (self.backend.clone(), self.plan.clone());
        self.saving = Some(Job::spawn(move || backend.save(&plan)));
        self.go(Step::Saving);
    }

    /// The local server being set up was typed, not found by the scan.
    fn typed_server(&self) -> bool {
        self.found.as_ref().is_none_or(|f| {
            !f.servers
                .iter()
                .any(|s| s.base_url == self.local_draft.base_url)
        })
    }

    fn chosen_provider(&self) -> Option<&CloudProvider> {
        self.found.as_ref()?.providers.get(self.provider?)
    }

    fn cloud_rows(&self) -> Vec<CloudRow> {
        let Some(found) = &self.found else {
            return Vec::new();
        };
        let mut rows: Vec<usize> = (0..found.providers.len()).collect();
        // Ready providers first, then the plan sign-in, then the rest.
        rows.sort_by_key(|&i| {
            let p = &found.providers[i];
            (!p.ready(), !p.plan)
        });
        let mut out: Vec<CloudRow> = rows.into_iter().map(CloudRow::Provider).collect();
        out.push(CloudRow::Skip);
        out
    }

    fn local_rows(&self) -> Vec<LocalRow> {
        if self.scanning.is_some() {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some(found) = &self.found {
            if found
                .network
                .as_ref()
                .is_some_and(|n| n.configured.is_some())
            {
                out.push(LocalRow::Configured);
            }
            for (server, s) in found.servers.iter().enumerate() {
                for model in &s.models {
                    out.push(LocalRow::Model {
                        server,
                        model: model.clone(),
                    });
                }
                if s.needs_key {
                    out.push(LocalRow::Locked { server });
                }
            }
            out.extend(
                found
                    .pending
                    .iter()
                    .chain(&found.presets)
                    .map(|p| LocalRow::Pending(p.port)),
            );
        }
        out.push(LocalRow::Other);
        if self.privacy != 1 {
            out.push(LocalRow::Skip);
        }
        out
    }

    fn manual_cloud(&self) -> bool {
        self.cloud_fallback && self.chosen_provider().is_some_and(|p| !p.plan)
    }

    fn rows(&self) -> usize {
        match self.step {
            Step::Welcome => 3,
            Step::Cloud => self.cloud_rows().len(),
            Step::Local => self.local_rows().len(),
            Step::CloudModel => self
                .models
                .as_ref()
                .map_or(0, |m| m.len() + usize::from(self.manual_cloud())),
            // The listed models, then "Type a model name…".
            Step::LocalModel => self.models.as_ref().map_or(0, |m| m.len() + 1),
            _ => 0,
        }
    }

    fn list_cloud_models(&mut self) {
        self.cloud_fallback = false;
        let Some(p) = self.chosen_provider() else {
            return;
        };
        let (backend, name, key) = (self.backend.clone(), p.name.clone(), self.cloud_key.clone());
        self.models = None;
        self.listing = Some(Job::spawn(move || {
            backend.cloud_models(&name, key.as_ref())
        }));
        self.go(Step::CloudModel);
    }

    fn needs_replacement(&self) -> bool {
        self.configured().is_some_and(|c| {
            c.base_url == self.local_draft.base_url && c.key == LocalKeyState::NeedsReplacement
        })
    }

    fn list_local_models(&mut self) {
        if self.local_draft.key.is_none() && self.needs_replacement() {
            self.key_refusal.clear();
            self.key_rejected = false;
            self.ask_key_env();
            return;
        }
        let (backend, choice) = (self.backend.clone(), self.local_draft.clone());
        self.models = None;
        self.listing = Some(Job::spawn(move || backend.local_models(&choice)));
        self.go(Step::LocalModel);
    }

    pub fn paste(&mut self, text: &str) {
        if !self.too_small.get()
            && matches!(
                self.step,
                Step::LocalUrl | Step::KeyEnv | Step::CloudKey | Step::CloudName | Step::ModelName
            )
        {
            self.input.extend(text.chars().filter(|c| !c.is_control()));
        }
    }

    pub fn key(&mut self, key: KeyEvent) {
        let interrupt =
            key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
        if self.step == Step::Saving || self.granting.is_some() {
            return;
        }
        if self.step == Step::Saved && (interrupt || key.code == KeyCode::Char('q')) {
            self.enter();
            return;
        }
        if interrupt {
            self.outcome = Some(Outcome::Cancelled);
            return;
        }
        if self.too_small.get() {
            if key.code == KeyCode::Char('q') {
                self.outcome = Some(Outcome::Cancelled);
            }
            return;
        }
        let typing = matches!(
            self.step,
            Step::LocalUrl | Step::KeyEnv | Step::CloudKey | Step::CloudName | Step::ModelName
        );
        if typing {
            self.type_key(key);
            return;
        }
        match key.code {
            KeyCode::Char('q') => {
                self.outcome = Some(Outcome::Cancelled);
            }
            KeyCode::Up | KeyCode::Char('k') if self.step == Step::Review => {
                self.review_scroll = self.review_scroll.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') if self.step == Step::Review => {
                self.review_scroll = (self.review_scroll + 1).min(self.review_view.get().1);
            }
            KeyCode::Char('y') if self.step == Step::Review => self.save(true),
            KeyCode::Char('y')
                if self.step == Step::Permission && self.permission_visible.get() =>
            {
                if self.can_grant() && key.kind == KeyEventKind::Press {
                    let backend = self.backend.clone();
                    let provider = self.permission_cloud.clone();
                    let destination = self.permission.clone();
                    self.message = None;
                    self.granting = Some(Job::spawn(move || {
                        backend.grant_permission(provider.as_deref(), &destination)
                    }));
                }
            }
            KeyCode::Char('n') if matches!(self.step, Step::Permission) => self.back(),
            KeyCode::Home if self.step == Step::Review => self.review_scroll = 0,
            KeyCode::End if self.step == Step::Review => {
                self.review_scroll = self.review_view.get().1
            }
            KeyCode::PageDown if self.visible_rows.get() > 0 => {
                self.cursor =
                    (self.cursor + self.visible_rows.get()).min(self.rows().saturating_sub(1));
            }
            KeyCode::PageUp if self.visible_rows.get() > 0 => {
                self.cursor = self.cursor.saturating_sub(self.visible_rows.get());
            }
            KeyCode::Home if self.rows() > 0 => self.cursor = 0,
            KeyCode::End if self.rows() > 0 => self.cursor = self.rows() - 1,
            KeyCode::Up | KeyCode::Char('k') => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => {
                self.cursor = (self.cursor + 1).min(self.rows().saturating_sub(1));
            }
            KeyCode::Char('r' | 'R')
                if self.listing.is_none()
                    && self.cloud_retry.is_none()
                    && matches!(self.step, Step::CloudModel | Step::LocalModel) =>
            {
                self.message = None;
                if self.step == Step::CloudModel {
                    self.list_cloud_models();
                } else {
                    self.list_local_models();
                }
            }
            KeyCode::Char('r' | 'R')
                if self.scanning.is_none()
                    && matches!(self.step, Step::Welcome | Step::Cloud | Step::Local) =>
            {
                let backend = self.backend.clone();
                self.found = None;
                self.scanning = Some(Job::spawn(move || backend.scan()));
                self.message = None;
            }
            KeyCode::Esc => self.back(),
            KeyCode::Enter if !matches!(self.step, Step::AllowHost | Step::Plaintext) => {
                self.enter()
            }
            KeyCode::Char('y')
                if matches!(self.step, Step::AllowHost | Step::Plaintext)
                    && self.permission_visible.get()
                    && key.kind == KeyEventKind::Press =>
            {
                self.enter()
            }
            KeyCode::Char('n') if matches!(self.step, Step::AllowHost | Step::Plaintext) => {
                self.message = Some((
                    Tone::Info,
                    "Not allowed. Choose another server, or skip the local model.".into(),
                ));
                self.go(Step::Local);
            }
            _ => {}
        }
    }

    fn type_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.back(),
            KeyCode::Enter => self.enter(),
            KeyCode::Backspace => {
                self.input.pop();
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.input.push(c)
            }
            _ => {}
        }
    }

    fn back(&mut self) {
        self.message = None;
        let to = match self.step {
            Step::Welcome => {
                self.outcome = Some(Outcome::Cancelled);
                return;
            }
            Step::Cloud | Step::Enterprise => Step::Welcome,
            Step::Permission if self.permission_cloud.is_some() => Step::Cloud,
            Step::Permission => Step::Local,
            Step::Local if self.privacy == 1 => Step::Welcome,
            Step::SignIn | Step::CloudModel | Step::CloudKey => {
                self.listing = None;
                self.cloud_retry = None;
                self.signing = None;
                Step::Cloud
            }
            Step::Local => Step::Cloud,
            Step::LocalUrl | Step::AllowHost | Step::Plaintext | Step::KeyEnv => Step::Local,
            Step::LocalModel => {
                self.listing = None;
                Step::Local
            }
            Step::CloudName => Step::CloudModel,
            Step::ModelName => Step::LocalModel,
            Step::Review => Step::Local,
            Step::Saving | Step::Saved => return,
        };
        let from = self.step;
        self.go(to);
        // Back on the row that was chosen, not at the top of the list.
        self.cursor = match (to, from) {
            (Step::Welcome, _) => Some(self.privacy),
            (Step::Local, Step::Permission) => self.local_rows().iter().position(|row| match row {
                LocalRow::Configured => self
                    .configured()
                    .is_some_and(|c| c.host_port == self.permission),
                LocalRow::Pending(port) => self.permission == format!("127.0.0.1:{port}"),
                LocalRow::Other => true,
                _ => false,
            }),
            (Step::Cloud, _) => self.cloud_rows().iter().position(|r| match r {
                CloudRow::Provider(i) => Some(*i) == self.provider,
                CloudRow::Skip => self.cloud_decided && self.plan.cloud.is_none(),
            }),
            (Step::Local, Step::Review) => {
                let rows = self.local_rows();
                let at = |want: LocalRow| rows.iter().position(|r| *r == want);
                match &self.plan.local {
                    None => at(LocalRow::Skip),
                    Some(c) if self.configured().is_some_and(|s| s.base_url == c.base_url) => {
                        at(LocalRow::Configured)
                    }
                    Some(c) => self
                        .found
                        .as_ref()
                        .and_then(|f| f.servers.iter().position(|s| s.base_url == c.base_url))
                        .and_then(|server| {
                            at(LocalRow::Model {
                                server,
                                model: c.model.clone(),
                            })
                            .or_else(|| at(LocalRow::Locked { server }))
                        })
                        .or_else(|| at(LocalRow::Other)),
                }
            }
            (Step::Local, _)
                if self
                    .configured()
                    .is_some_and(|c| c.base_url == self.local_draft.base_url) =>
            {
                Some(0)
            }
            (Step::Local, from) => {
                let rows = self.local_rows();
                let locked = (from == Step::KeyEnv)
                    .then(|| {
                        self.found
                            .as_ref()?
                            .servers
                            .iter()
                            .position(|s| s.needs_key && s.base_url == self.local_draft.base_url)
                    })
                    .flatten()
                    .and_then(|server| rows.iter().position(|r| *r == LocalRow::Locked { server }));
                locked.or_else(|| rows.iter().position(|r| *r == LocalRow::Other))
            }
            _ => None,
        }
        .unwrap_or(0);
    }

    fn configured(&self) -> Option<&SavedLocal> {
        self.found.as_ref()?.network.as_ref()?.configured.as_ref()
    }

    fn continue_after_grant(&mut self) {
        let Some(network) = self.found.as_mut().and_then(|f| f.network.as_mut()) else {
            return;
        };
        if let Some(name) = &self.permission_cloud {
            network.missing_cloud.remove(name);
            network.cloud_grants += 1;
            // Return to the same provider and follow its normal key/list flow.
            self.back();
            self.enter();
        } else {
            network.destinations.push(self.permission.clone());
            if self.url_info.is_some() {
                // A LAN host and plaintext still require separate consent.
                self.choose_url(self.local_draft.base_url.clone());
            } else {
                self.go(Step::Local);
                let backend = self.backend.clone();
                self.found = None;
                self.scanning = Some(Job::spawn(move || backend.scan()));
            }
        }
    }

    fn can_grant(&self) -> bool {
        !self.permission.is_empty()
            && self
                .found
                .as_ref()
                .and_then(|f| f.network.as_ref())
                .is_some_and(|n| {
                    !n.managed
                        && match &self.permission_cloud {
                            Some(name) => n.missing_cloud.get(name) == Some(&self.permission),
                            None => !n.permits(&self.permission),
                        }
                })
    }

    fn review_permission(&mut self, destination: String) {
        self.permission_cloud = None;
        self.permission = destination;
        self.go(Step::Permission);
    }

    fn choose_url(&mut self, url: String) {
        let info = match self.backend.check_url(&url) {
            Ok(info) => info,
            Err(e) => {
                self.message = Some((Tone::Problem, e));
                return;
            }
        };
        let configured = self
            .configured()
            .is_some_and(|c| c.base_url == url && c.key == LocalKeyState::Configured);
        self.local_draft = LocalChoice {
            base_url: url,
            key: configured.then_some(KeySource::ConfiguredLocal),
            ..LocalChoice::default()
        };
        let loopback = info.loopback;
        let destination = info.host_port.clone();
        self.url_info = Some(info);
        if self
            .found
            .as_ref()
            .and_then(|f| f.network.as_ref())
            .is_some_and(|n| !n.permits(&destination))
        {
            self.review_permission(destination);
        } else if loopback {
            self.list_local_models();
        } else {
            self.go(Step::AllowHost);
        }
    }

    fn enter(&mut self) {
        if self.scanning.is_some() && matches!(self.step, Step::Local | Step::Cloud) {
            // A refresh has cleared the list. Do not choose an invisible
            // manual/skip row or enter review with incomplete policy data.
            return;
        }
        self.message = None;
        match self.step {
            Step::Welcome => {
                if self.cursor == 2 {
                    self.privacy = 2;
                    self.go(Step::Enterprise);
                    return;
                }
                let Some(found) = &self.found else { return };
                if found.local_required && self.cursor == 0 {
                    self.cursor = 1;
                    return;
                }
                self.privacy = self.cursor;
                self.plan = Plan::default();
                self.cloud_key = None;
                self.provider = None;
                self.local_draft = LocalChoice::default();
                self.cloud_decided = self.privacy == 1;
                self.go(if self.cloud_decided {
                    Step::Local
                } else {
                    Step::Cloud
                });
            }
            Step::Enterprise => self.back(),
            Step::Permission => {} // Enter never grants access.
            Step::Cloud => {
                let rows = self.cloud_rows();
                match rows.get(self.cursor).copied() {
                    Some(CloudRow::Provider(i)) => {
                        let p = &self.found.as_ref().expect("rows need a scan").providers[i];
                        self.provider = Some(i);
                        self.cloud_key = None;
                        if let Some(destination) = self
                            .found
                            .as_ref()
                            .and_then(|f| f.network.as_ref())
                            .and_then(|n| n.missing_cloud.get(&p.name))
                        {
                            self.permission_cloud = Some(p.name.clone());
                            self.permission = destination.clone();
                            self.go(Step::Permission);
                        } else if p.plan && !p.signed_in {
                            *self.sign_in_url.lock().unwrap() = None;
                            let (backend, url) = (self.backend.clone(), self.sign_in_url.clone());
                            self.signing = Some(Job::spawn(move || {
                                backend.sign_in(Box::new(move |u| *url.lock().unwrap() = Some(u)))
                            }));
                            self.go(Step::SignIn);
                        } else if p.ready() {
                            self.list_cloud_models();
                        } else {
                            self.input.clear();
                            self.go(Step::CloudKey);
                        }
                    }
                    Some(CloudRow::Skip) => {
                        self.plan.cloud = None;
                        self.cloud_decided = true;
                        self.go(Step::Local);
                    }
                    None => {}
                }
            }
            Step::CloudModel | Step::CloudName => {
                let Some(p) = self.chosen_provider() else {
                    return;
                };
                let model = if self.step == Step::CloudName {
                    let id = self.input.trim();
                    if id.is_empty() {
                        return;
                    }
                    id.to_owned()
                } else {
                    let Some(models) = &self.models else { return };
                    if self.cursor == models.len() && self.manual_cloud() {
                        self.input.clear();
                        self.go(Step::CloudName);
                        return;
                    }
                    let Some(id) = models.get(self.cursor) else {
                        return;
                    };
                    id.clone()
                };
                self.plan.cloud = Some(CloudChoice {
                    provider: p.name.clone(),
                    label: p.label.clone(),
                    model,
                    key: self.cloud_key.clone(),
                });
                self.cloud_decided = true;
                self.go(Step::Local);
            }
            Step::SignIn => {}
            Step::CloudKey => match parse_key(&self.input) {
                Ok(Some(key)) => {
                    self.cloud_key = Some(key);
                    self.list_cloud_models();
                }
                Ok(None) => {
                    self.message = Some((
                        Tone::Info,
                        "Paste the key, or type $VARIABLE for one in your environment.".into(),
                    ))
                }
                Err(e) => self.message = Some((Tone::Problem, e)),
            },
            Step::Local => match self.local_rows().get(self.cursor).cloned() {
                Some(LocalRow::Model { server, model }) => {
                    let s = &self.found.as_ref().expect("rows need a scan").servers[server];
                    self.plan.local = Some(LocalChoice {
                        base_url: s.base_url.clone(),
                        model,
                        key: s.api_key_env.clone().map(KeySource::Env),
                        allow_host: None,
                        plaintext: false,
                    });
                    self.go(Step::Review);
                }
                Some(LocalRow::Locked { server }) => {
                    let s = &self.found.as_ref().expect("rows need a scan").servers[server];
                    self.local_draft = LocalChoice {
                        base_url: s.base_url.clone(),
                        ..LocalChoice::default()
                    };
                    self.key_refusal.clear();
                    self.key_rejected = false;
                    self.ask_key_env();
                }
                Some(LocalRow::Configured) => {
                    let url = self.configured().expect("saved row").base_url.clone();
                    self.choose_url(url);
                }
                Some(LocalRow::Pending(port)) => {
                    self.url_info = None;
                    self.review_permission(format!("127.0.0.1:{port}"));
                }
                Some(LocalRow::Other) => {
                    self.input.clear();
                    self.go(Step::LocalUrl);
                }
                Some(LocalRow::Skip) => {
                    if self.cloud_decided && self.plan.cloud.is_none() {
                        self.message = Some((
                            Tone::Problem,
                            "Without a cloud model, Declass needs a local one. Choose a server, or go back (Esc) and choose a cloud model."
                                .into(),
                        ));
                        return;
                    }
                    self.plan.local = None;
                    self.go(Step::Review);
                }
                None => {}
            },
            Step::LocalUrl => {
                let url = self.input.trim().to_owned();
                if url.is_empty() {
                    return;
                }
                self.choose_url(url);
            }
            Step::AllowHost => {
                let info = self.url_info.clone().expect("a checked address");
                self.local_draft.allow_host = Some(info.host_port);
                if info.plaintext {
                    self.go(Step::Plaintext);
                } else {
                    self.list_local_models();
                }
            }
            Step::Plaintext => {
                self.local_draft.plaintext = true;
                self.list_local_models();
            }
            Step::ModelName => {
                let model = self.input.trim().to_owned();
                if model.is_empty() {
                    return;
                }
                let mut choice = self.local_draft.clone();
                choice.model = model;
                self.plan.local = Some(choice);
                self.go(Step::Review);
            }
            // A rejected or unverified credential needs an explicit replacement.
            Step::KeyEnv => match parse_key(&self.input) {
                Ok(Some(key)) => {
                    self.local_draft.key = Some(key);
                    self.list_local_models();
                }
                Ok(None) => {
                    self.message = Some((
                        Tone::Problem,
                        if self.needs_replacement() {
                            "Paste a replacement key, type $VARIABLE, or press Esc to choose another server."
                        } else {
                            "This server answers only with a key. Paste it, type $VARIABLE, or press Esc to choose another server."
                        }.into(),
                    ))
                }
                Err(e) => self.message = Some((Tone::Problem, e)),
            },
            Step::LocalModel => {
                let Some(models) = &self.models else {
                    return;
                };
                if self.cursor == models.len() {
                    self.input.clear();
                    self.step = Step::ModelName;
                    return;
                }
                let Some(model) = models.get(self.cursor) else {
                    return;
                };
                let mut choice = self.local_draft.clone();
                choice.model = model.clone();
                self.plan.local = Some(choice);
                self.go(Step::Review);
            }
            Step::Review => self.save(false),
            Step::Saving => {}
            Step::Saved => {
                self.outcome = Some(Outcome::Saved {
                    plan: Box::new(self.plan.clone()),
                    lines: self.saved.clone(),
                });
            }
        }
    }

    /// Ask for a credential after rejection or when the saved key cannot be used.
    fn ask_key_env(&mut self) {
        self.input.clear();
        self.go(Step::KeyEnv);
    }

    /// Typing steps show their message under the field, where the eye is;
    /// lists show it at the bottom, under the choices.
    fn message_inline(&self) -> bool {
        matches!(
            self.step,
            Step::LocalUrl | Step::KeyEnv | Step::CloudKey | Step::CloudName | Step::ModelName
        )
    }

    fn spinner(&self) -> &'static str {
        const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        FRAMES[self.ticks % FRAMES.len()]
    }

    pub fn draw(&self, f: &mut Frame) {
        let area = f.area();
        f.render_widget(Clear, area);
        self.too_small.set(area.width < 30 || area.height < 11);
        self.visible_rows.set(0);
        if self.too_small.get() {
            self.permission_visible.set(false);
            self.review_view.set((true, 0));
            f.render_widget(Paragraph::new("Resize to 30 × 11 or larger"), area);
            return;
        }
        let content = self.frame(f);
        if self.step == Step::Welcome {
            self.landing(f, content);
        } else {
            self.draw_step(f, content);
        }
        if !crate::term::colour(true) {
            for cell in f.buffer_mut().content.iter_mut() {
                cell.set_fg(Color::Reset).set_bg(Color::Reset);
            }
        }
    }

    fn draw_step(&self, f: &mut Frame, content: Rect) {
        let width = usize::from(content.width);
        // The message takes the rows it wraps to (at most four), only when there is one.
        let message_lines: Vec<Line<'static>> = match &self.message {
            Some((tone, text)) => {
                let colour = match tone {
                    Tone::Info => Color::Cyan,
                    Tone::Good => Color::Green,
                    Tone::Problem => Color::Yellow,
                };
                let mut lines = fold(
                    &Line::styled(text.clone(), Style::new().fg(colour)),
                    width,
                    0,
                );
                lines.truncate(4);
                lines
            }
            None => Vec::new(),
        };
        let inline = if self.message_inline() && !message_lines.is_empty() {
            std::iter::once(Line::default())
                .chain(message_lines)
                .collect()
        } else {
            message_lines
        };
        let (inline, message_lines) = if self.message_inline() {
            (inline, Vec::new())
        } else {
            (Vec::new(), inline)
        };
        let [steps, _, body, message, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(4),
            Constraint::Length(message_lines.len() as u16),
            Constraint::Length(1),
        ])
        .areas(content);
        self.steps(f, steps);
        let mut lines = self.body(usize::from(body.width), usize::from(body.height));
        lines.extend(inline);
        if matches!(
            self.step,
            Step::Permission | Step::AllowHost | Step::Plaintext
        ) {
            self.permission_visible
                .set(lines.len() <= usize::from(body.height));
        }
        f.render_widget(Paragraph::new(lines), body);
        let visible = self.visible_rows.get();
        let (total, position) = if self.step == Step::Review {
            (self.review_view.get().1 + 1, self.review_scroll)
        } else if visible > 0 && visible < self.rows() {
            (self.rows(), self.cursor)
        } else {
            (0, 0)
        };
        if total > 1 {
            let track = Rect::new(body.right(), body.y, 1, body.height);
            let bar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .thumb_style(Style::new().fg(Color::LightCyan));
            f.render_stateful_widget(
                bar,
                track,
                &mut ScrollbarState::new(total).position(position),
            );
        }
        f.render_widget(Paragraph::new(message_lines), message);
        let hints = self.hints();
        let help = if Line::raw(&hints).width() <= footer.width.into() {
            hints
        } else {
            match self.step {
                Step::Cloud | Step::Local => "↑↓  Enter  r scan  Esc".into(),
                Step::CloudModel | Step::LocalModel => "↑↓ Enter  r refresh  Esc".into(),
                Step::Review if self.review_view.get().0 && footer.width < 40 => {
                    "↑↓ scroll · grow to save".into()
                }
                Step::Review if !self.review_view.get().0 && !self.lifts_top() => {
                    "Enter save · Esc back".into()
                }
                Step::LocalUrl
                | Step::CloudKey
                | Step::CloudName
                | Step::ModelName
                | Step::KeyEnv => "Enter continue · Esc back".into(),
                _ => hints,
            }
        };
        f.render_widget(
            Line::styled(help, Style::new().fg(Color::LightCyan)),
            footer,
        );
    }

    fn hints(&self) -> String {
        match self.step {
            Step::Welcome => unreachable!(),
            Step::Enterprise => "Enter or Esc back · q quit",
            Step::Permission if self.granting.is_some() => "Saving permission…",
            Step::Permission if !self.can_grant() => "Esc back · q quit",
            Step::Permission | Step::AllowHost | Step::Plaintext if !self.permission_visible.get() => "Enlarge to review · Esc back",
            Step::Permission => "y allow and continue · Esc cancel",
            Step::Cloud | Step::Local => {
                "↑↓ move · Enter choose · r rescan · Esc back · q quit"
            }
            Step::CloudModel | Step::LocalModel if self.models.is_none() => "Esc back · q quit",
            Step::CloudModel | Step::LocalModel => "↑↓ move · Enter choose · r refresh · Esc back · q quit",
            Step::SignIn => "Esc cancel · q quit",
            Step::LocalUrl | Step::CloudName | Step::ModelName => "type or paste · Enter continue · Esc back",
            Step::CloudKey => "paste the key, or $VARIABLE · Enter continue · Esc back",
            Step::KeyEnv => "paste the key, or $VARIABLE · Enter continue · Esc another server",
            Step::AllowHost | Step::Plaintext => "y allow · n don't · Esc back",
            // Drawn after the review, so it knows whether any of it is hidden.
            Step::Review if self.review_view.get().0 => {
                "↑↓ scroll · enlarge the terminal to save · Esc back · q quit"
            }
            Step::Review if self.lifts_top() => {
                "y save and allow cloud requests (lifts local-only) · Esc back · q quit without saving"
            }
            Step::Review => "Enter save · Esc back · q quit without saving",
            Step::Saving => "saving…",
            Step::Saved if self.session_follows => "Enter start Declass",
            Step::Saved => "Enter finish",
        }
        .into()
    }

    /// `rows` (already drawn) as many as fit in the screen rows left under
    /// `l` once folded to `width`, the cursor's always among them, with a line
    /// saying how many more there are above and below. When the text above
    /// leaves the list less than three rows, it is cut from its end (the
    /// title stays): the choices matter more than their explanation.
    fn list(
        &self,
        l: &mut Vec<Line<'static>>,
        rows: Vec<Line<'static>>,
        width: usize,
        height: usize,
    ) {
        if rows.is_empty() {
            return;
        }
        let rows: Vec<Vec<Line<'static>>> =
            rows.iter().map(|r| fold(r, width, ROW_INDENT)).collect();
        let heights: Vec<usize> = rows.iter().map(Vec::len).collect();
        let used =
            |l: &[Line<'static>]| -> usize { l.iter().map(|x| fold(x, width, 0).len()).sum() };
        let want = heights.iter().sum::<usize>().min(3);
        while l.len() > 1 && height.saturating_sub(used(l)) < want {
            l.pop();
        }
        let shown = window(&heights, self.cursor, height.saturating_sub(used(l)));
        self.visible_rows.set(shown.len());
        let (above, below) = (shown.start, rows.len() - shown.end);
        let more = Style::new();
        if above > 0 {
            l.push(Line::styled(format!("    ↑ {above} more"), more));
        }
        l.extend(rows[shown].iter().flatten().cloned());
        if below > 0 {
            l.push(Line::styled(format!("    ↓ {below} more"), more));
        }
    }

    /// The step's text, folded to `width` columns: each line a screen row.
    /// The review scrolls, says how much of it is above and below, and
    /// records whether any of it is off screen: it is saved only once all of
    /// it has been on screen at once.
    fn body(&self, width: usize, height: usize) -> Vec<Line<'static>> {
        let lines: Vec<Line<'static>> = self
            .text(width, height)
            .iter()
            .flat_map(|line| fold(line, width, 0))
            .collect();
        if !matches!(self.step, Step::Review | Step::Saving) {
            return lines;
        }
        let (shown, max) = scrolled(lines.len(), self.review_scroll, height);
        let (above, below) = (shown.start, lines.len() - shown.end);
        self.review_view.set((above > 0 || below > 0, max));
        let more = Style::new();
        let mut out = Vec::new();
        if above > 0 {
            out.push(Line::styled(format!("    ↑ {above} more"), more));
        }
        out.extend(lines[shown].iter().cloned());
        if below > 0 {
            out.push(Line::styled(format!("    ↓ {below} more"), more));
        }
        out
    }

    fn text(&self, width: usize, height: usize) -> Vec<Line<'static>> {
        let dim = Style::new();
        let bold = Style::new().add_modifier(Modifier::BOLD);
        let mut l: Vec<Line<'static>> = Vec::new();
        match self.step {
            Step::Welcome => unreachable!(),
            Step::Enterprise => {
                l.push(Line::styled("Managed enterprise", bold));
                l.push(Line::default());
                l.push(Line::from(
                    "Ask your administrator for the Enterprise build and a signed device policy.",
                ));
                l.push(Line::from(
                    "On an enrolled device, check the installation with",
                ));
                l.push(Line::default());
                l.push(Line::styled(
                    "  declass-enterprise policy check",
                    Style::new().fg(Color::LightCyan),
                ));
                l.push(Line::default());
                l.push(Line::from("This setup configures the standard CLI only."));
            }
            Step::Permission => {
                let cloud = self.permission_cloud.is_some();
                let (label, channel) = if cloud {
                    ("cloud", "frontier")
                } else {
                    ("local", "local")
                };
                l.push(Line::styled(
                    format!("Review {label} network permission"),
                    bold,
                ));
                l.push(Line::default());
                l.push(Line::styled(
                    format!("{}  ·  network.{channel}.allow", self.permission),
                    Style::new().fg(Color::Yellow),
                ));
                l.push(Line::default());
                if cloud && self.can_grant() {
                    l.push(Line::from("Allow cloud model listings and requests to this host and port. This lets Declass send your API key, tasks and shared code to the provider."));
                    l.push(Line::default());
                    l.push(Line::styled(
                        "Press y to allow and continue to model selection.",
                        bold,
                    ));
                    l.push(Line::from(
                        "The permission persists even if you cancel setup.",
                    ));
                } else if self.can_grant() && self.url_info.as_ref().is_some_and(|i| !i.loopback) {
                    l.push(Line::from("Allow model listings and requests to this exact host and port. The local model can receive code and protected files."));
                    if self.url_info.as_ref().is_some_and(|i| i.plaintext) {
                        l.push(Line::styled("Plain HTTP exposes keys and content on the network. Prefer HTTPS or an SSH tunnel.", Style::new().fg(Color::Yellow)));
                    }
                    if let Some(saved) =
                        self.configured().filter(|c| c.host_port != self.permission)
                    {
                        l.push(Line::styled(format!("Saved server  {} · Esc to choose it instead. Credentials stay with the saved URL.",saved.host_port), Style::new().fg(Color::Yellow)));
                    }
                    l.push(Line::default());
                    l.push(Line::from(
                        "This permission persists even if you cancel setup.",
                    ));
                    l.push(Line::styled(
                        "Press y to allow and continue to server review.",
                        bold,
                    ));
                } else if self.can_grant() {
                    l.push(Line::from("Allow Declass to list models and send local model requests to this port. A chosen model can receive code and protected files."));
                    l.push(Line::from("Check which service owns this port. Permission applies to any service that listens there, even after a restart."));
                    l.push(Line::default());
                    l.push(Line::styled("Press y to allow and discover models.", bold));
                    l.push(Line::from(
                        "This permission persists even if you cancel setup.",
                    ));
                } else {
                    l.push(Line::from("This device has a managed policy. Ask your administrator to authorize the address above, then reopen Declass."));
                }
            }
            Step::Cloud => {
                l.push(Line::styled("Which cloud model writes the code?", bold));
                l.push(Line::styled(
                    "This provider receives your task and the code shared with it.",
                    dim,
                ));
                l.push(Line::default());
                match &self.found {
                    None => l.push(Line::styled(format!("{} Looking…", self.spinner()), dim)),
                    Some(found) => {
                        if found.network.as_ref().is_some_and(|n| n.cloud_grants == 0) {
                            l.push(Line::styled(
                                "Cloud access blocked · no hosts in network.frontier.allow",
                                Style::new().fg(Color::Yellow),
                            ));
                            l.push(Line::default());
                        }
                        let mut rows = Vec::new();
                        for (i, row) in self.cloud_rows().into_iter().enumerate() {
                            let (mark, label, note) = match row {
                                CloudRow::Provider(p) => {
                                    let p = &found.providers[p];
                                    let note = if p.plan {
                                        if p.signed_in {
                                            "signed in".to_owned()
                                        } else {
                                            "sign in with your browser".to_owned()
                                        }
                                    } else if p.key_found {
                                        format!("{} found", p.key_env)
                                    } else {
                                        format!("paste a key, or set {}", p.key_env)
                                    };
                                    (if p.ready() { "✓" } else { "·" }, p.label.clone(), note)
                                }
                                CloudRow::Skip => (
                                    " ",
                                    "No cloud model".to_owned(),
                                    "use a local model only".to_owned(),
                                ),
                            };
                            let label = if width >= 72 {
                                format!("{label:<27}")
                            } else {
                                label
                            };
                            rows.push(self.row(i, mark, &label, &note));
                        }
                        self.list(&mut l, rows, width, height);
                    }
                }
            }
            Step::SignIn => {
                l.push(Line::styled("Sign in with ChatGPT", bold));
                l.push(Line::default());
                l.push(Line::from(
                    "Your browser should open. Sign in and allow Declass to use your plan.",
                ));
                l.push(Line::from(
                    "Requests then count against your plan's usage, which you can limit in ChatGPT's settings.",
                ));
                l.push(Line::default());
                if let Some(url) = self.sign_in_url.lock().unwrap().clone() {
                    l.push(Line::styled("If it doesn't open, visit:", dim));
                    l.push(Line::from(url));
                    l.push(Line::default());
                }
                l.push(Line::styled(
                    format!(
                        "{} Waiting for the sign-in (up to 5 minutes)…",
                        self.spinner()
                    ),
                    dim,
                ));
            }
            Step::CloudModel | Step::LocalModel => {
                let title = if self.step == Step::CloudModel {
                    format!(
                        "Which {} model?",
                        self.chosen_provider().map_or("", |p| p.label.as_str())
                    )
                } else {
                    format!("Which model on {}?", self.local_draft.base_url)
                };
                l.push(Line::styled(title, bold));
                l.push(Line::default());
                match &self.models {
                    None if self.cloud_retry.is_some() => l.push(Line::styled(
                        format!("{} Retrying model list… (2 of 2)", self.spinner()),
                        bold,
                    )),
                    None => l.push(Line::styled(
                        format!("{} Listing models…", self.spinner()),
                        dim,
                    )),
                    Some(models) => {
                        let mut rows: Vec<Line<'static>> = models
                            .iter()
                            .enumerate()
                            .map(|(i, m)| {
                                self.row(
                                    i,
                                    " ",
                                    m,
                                    if self.step == Step::CloudModel && self.cloud_fallback {
                                        "unverified preset"
                                    } else if i == 0 {
                                        "suggested"
                                    } else {
                                        ""
                                    },
                                )
                            })
                            .collect();
                        if self.step == Step::CloudModel && self.manual_cloud() {
                            rows.push(self.row(
                                models.len(),
                                " ",
                                "Type a model ID…",
                                "use an exact ID from your plan",
                            ));
                        } else if self.step == Step::LocalModel {
                            rows.push(self.row(
                                models.len(),
                                " ",
                                "Type a model name…",
                                "a model the server serves but does not list",
                            ));
                        }
                        self.list(&mut l, rows, width, height);
                    }
                }
            }
            Step::Local => {
                let (title, explanation) = if self.plan.cloud.is_none() {
                    (
                        "Which local model should run your task?",
                        "This model handles code and protected files. No cloud model is used.",
                    )
                } else {
                    (
                        "Which local model reads your sensitive files?",
                        "Use a server you trust with protected files such as .env, data and logs.",
                    )
                };
                l.push(Line::styled(title, bold));
                l.push(Line::styled(explanation, dim));
                l.push(Line::default());
                match &self.found {
                    None => l.push(Line::styled(format!("{} Looking…", self.spinner()), dim)),
                    Some(found) => {
                        let warn = Style::new().fg(Color::Yellow);
                        let before = l.len();
                        if !found.pending.is_empty() {
                            l.push(Line::styled(
                                "Select a port to review its network permission.",
                                warn,
                            ));
                        }
                        for hint in &found.idle {
                            l.push(Line::styled(hint.clone(), warn));
                        }
                        for s in found
                            .servers
                            .iter()
                            .filter(|s| s.models.is_empty() && !s.needs_key)
                        {
                            l.push(Line::styled(
                                format!("{} · no compatible chat models listed", s.backend),
                                warn,
                            ));
                        }
                        if found.servers.is_empty() && self.configured().is_none() {
                            for hint in found.installed.iter().take(3) {
                                l.push(Line::from(format!("On disk  {hint}")));
                            }
                            if found.idle.is_empty() && found.pending.is_empty() {
                                if found
                                    .network
                                    .as_ref()
                                    .is_some_and(|n| n.local_ports.is_empty())
                                {
                                    l.push(Line::styled("No loopback ports authorized. Review a port or enter a URL.", warn));
                                }
                                l.push(Line::from("Start your server, then press r to rescan."));
                            }
                        }
                        if !found.presets.is_empty() && self.configured().is_none() {
                            l.push(Line::styled(
                                "Common ports · verify your server before granting access",
                                bold,
                            ));
                        }
                        if l.len() > before {
                            l.push(Line::default());
                        }
                        let mut rows = Vec::new();
                        for (i, row) in self.local_rows().into_iter().enumerate() {
                            match row {
                                LocalRow::Configured => {
                                    let c = self.configured().expect("saved row");
                                    let permitted = found
                                        .network
                                        .as_ref()
                                        .is_some_and(|n| n.permits(&c.host_port));
                                    rows.push(self.row(
                                        i,
                                        if permitted { " " } else { "!" },
                                        &format!(
                                            "Saved · {} · {}",
                                            safe(&c.model),
                                            safe(&c.base_url)
                                        ),
                                        if !permitted {
                                            "review network permission"
                                        } else if c.key == LocalKeyState::NeedsReplacement {
                                            "enter a new key"
                                        } else if c.key == LocalKeyState::Configured {
                                            "list with configured key"
                                        } else {
                                            "list models"
                                        },
                                    ));
                                }
                                LocalRow::Model { server, model } => {
                                    let s = &found.servers[server];
                                    let note = format!("{} · {}", s.backend, s.base_url);
                                    rows.push(self.row(i, "✓", &model, &note));
                                }
                                LocalRow::Locked { server } => {
                                    let s = &found.servers[server];
                                    rows.push(self.row(
                                        i,
                                        " ",
                                        &format!("{} · {}", s.backend, s.base_url),
                                        "needs an API key to list its models",
                                    ));
                                }
                                LocalRow::Pending(port) => {
                                    let candidate = found
                                        .pending
                                        .iter()
                                        .chain(&found.presets)
                                        .find(|p| p.port == port)
                                        .expect("a pending port");
                                    rows.push(self.row(
                                        i,
                                        "!",
                                        &format!("{} · 127.0.0.1:{port}", candidate.label),
                                        if found.presets.is_empty() {
                                            "permission required"
                                        } else {
                                            "preset · unchecked"
                                        },
                                    ));
                                }
                                LocalRow::Other => rows.push(self.row(
                                    i,
                                    " ",
                                    "Enter a server URL…",
                                    "custom port or private server",
                                )),
                                LocalRow::Skip => rows.push(self.row(
                                    i,
                                    " ",
                                    "No local model",
                                    "the cloud model sees sensitive files only as placeholders",
                                )),
                            }
                        }
                        self.list(&mut l, rows, width, height);
                    }
                }
            }
            Step::LocalUrl => {
                l.push(Line::styled("Where is your local model server?", bold));
                l.push(Line::styled(
                    "Its OpenAI-compatible address, for example http://127.0.0.1:11434/v1 or https://gpu.lan:8443/v1",
                    dim,
                ));
                l.push(Line::default());
                l.push(self.field());
                if let Some(c) = self.configured() {
                    l.push(Line::default());
                    l.push(Line::styled(
                        format!("Saved server  {} · Esc to select it", c.host_port),
                        dim,
                    ));
                    l.push(Line::from("A different URL needs its own credential. Hostnames and IPs use separate grants."));
                }
            }
            Step::AllowHost => {
                let host = self
                    .url_info
                    .as_ref()
                    .map_or(String::new(), |i| i.host_port.clone());
                l.push(Line::styled(format!("Allow {host}?"), bold));
                l.push(Line::default());
                l.push(Line::from(format!(
                    "{host} is not this machine. Declass sends it your sensitive files for the local model to read."
                )));
                l.push(Line::from(
                    "Allow it only if you control that machine and the network between.",
                ));
            }
            Step::Plaintext => {
                l.push(Line::styled("Allow plain HTTP?", bold));
                if let Some(info) = &self.url_info {
                    l.push(Line::styled(
                        info.host_port.clone(),
                        Style::new().fg(Color::Yellow),
                    ));
                }
                l.push(Line::default());
                l.push(Line::from(
                    "This server uses http://, so API keys and sensitive files would cross the network unencrypted.",
                ));
                l.push(Line::from(
                    "Saving enables HTTP for allowlisted local servers. Prefer HTTPS or an SSH tunnel (ssh -N -L).",
                ));
            }
            Step::KeyEnv => {
                let url = &self.local_draft.base_url;
                l.push(Line::styled(
                    if !self.key_rejected && self.needs_replacement() {
                        format!("Replace the key for {url}")
                    } else if self.key_rejected {
                        format!("{url} refused that key")
                    } else {
                        format!("{url} needs an API key")
                    },
                    bold,
                ));
                let why = match (self.key_rejected, self.key_refusal.as_str()) {
                    (true, e) => {
                        format!("It answered {e}. Check the key the server was started with.")
                    }
                    (false, "") if self.needs_replacement() => {
                        "The saved key could not be verified for this URL. No key was sent."
                            .to_owned()
                    }
                    (false, "") => "It lists its models only with a key.".to_owned(),
                    (false, e) => format!("It answered {e} without one."),
                };
                l.push(Line::styled(
                    format!(
                        "{why} Paste the key itself, or type $VARIABLE for one in your environment."
                    ),
                    dim,
                ));
                if self.needs_replacement() {
                    l.push(Line::from(
                        "For oMLX, type $OMLX_API_KEY if it holds this server’s key.",
                    ));
                }
                l.push(Line::styled(
                    "A pasted key is kept in Declass's credentials (owner-only), never in its configuration.",
                    dim,
                ));
                l.push(Line::default());
                l.push(self.field());
            }
            Step::CloudName => {
                l.push(Line::styled("Which cloud model ID?", bold));
                l.push(Line::styled(
                    "Enter the exact ID from your plan. Availability is unverified.",
                    dim,
                ));
                l.push(Line::default());
                l.push(self.field());
            }
            Step::ModelName => {
                l.push(Line::styled("Which model name?", bold));
                l.push(Line::styled(
                    format!(
                        "The model id {} should run, exactly as the server knows it.",
                        self.local_draft.base_url
                    ),
                    dim,
                ));
                l.push(Line::default());
                l.push(self.field());
            }
            Step::CloudKey => {
                let p = self.chosen_provider();
                l.push(Line::styled(
                    format!("{} API key", p.map_or("", |p| p.label.as_str())),
                    bold,
                ));
                l.push(Line::styled(
                    format!(
                        "Paste the key itself, or type ${} (or another $VARIABLE) if it is in your environment.",
                        p.map_or("", |p| p.key_env.as_str())
                    ),
                    dim,
                ));
                l.push(Line::styled(
                    "A pasted key is kept in Declass's credentials (owner-only), never in its configuration.",
                    dim,
                ));
                l.push(Line::default());
                l.push(self.field());
            }
            Step::Review | Step::Saving => {
                l.push(Line::styled("Ready to save", bold));
                l.push(Line::default());
                let found = self.found.as_ref();
                match &self.plan.cloud {
                    Some(c) => {
                        let p =
                            found.and_then(|f| f.providers.iter().find(|p| p.name == c.provider));
                        let how = match (p, &c.key) {
                            (Some(p), _) if p.plan => "paid by your ChatGPT plan".to_owned(),
                            (_, Some(k)) => key_origin(k),
                            (Some(p), None) => format!("key from ${}", p.key_env),
                            (None, None) => String::new(),
                        };
                        l.push(Line::from(vec![
                            Span::styled("Cloud model   ", bold),
                            Span::raw(format!("{} · {}", c.label, c.model)),
                        ]));
                        l.push(Line::styled(
                            format!(
                                "              receives code and task at {} ({how})",
                                p.map_or("", |p| p.host.as_str())
                            ),
                            dim,
                        ));
                        if found.is_some_and(|f| f.owner_requires_top) {
                            l.push(Line::styled(
                                "              sessions are no longer local-only (lifts clearance.required = top)",
                                Style::new().fg(Color::Yellow),
                            ));
                        }
                    }
                    None => {
                        l.push(Line::from(vec![
                            Span::styled("Cloud model   ", bold),
                            Span::raw("none: every session is local-only"),
                        ]));
                        l.push(Line::styled("              clearance.required = top", dim));
                    }
                }
                l.push(Line::default());
                match &self.plan.local {
                    Some(c) => {
                        l.push(Line::from(vec![
                            Span::styled("Local model   ", bold),
                            Span::raw(format!("{} · {}", c.model, c.base_url)),
                        ]));
                        let role = if self.plan.cloud.is_none() {
                            "handles code and protected files"
                        } else {
                            "reads your sensitive files"
                        };
                        l.push(Line::styled(
                            match &c.key {
                                Some(k) => format!("              {role} ({})", key_origin(k)),
                                None => format!("              {role} (no API key)"),
                            },
                            dim,
                        ));
                        if let Some(host) = &c.allow_host {
                            l.push(Line::styled(
                                format!("              {host} is allowed to receive them"),
                                Style::new().fg(Color::Yellow),
                            ));
                        }
                        if c.plaintext {
                            l.push(Line::styled(
                                "              over plain HTTP, unencrypted",
                                Style::new().fg(Color::Yellow),
                            ));
                        }
                    }
                    None => {
                        l.push(Line::from(vec![
                            Span::styled("Local model   ", bold),
                            Span::raw("none: nothing reads sensitive files"),
                        ]));
                        l.push(Line::styled(
                            "              the cloud model sees them only as placeholders (local.enabled = false)",
                            dim,
                        ));
                    }
                }
                l.push(Line::default());
                if let Some(f) = found {
                    l.push(Line::styled(
                        format!("Save to {}", safe(&f.config_path)),
                        dim,
                    ));
                }
                l.push(Line::styled(
                    "Change these any time: F2 in a session, or `declass setup`.",
                    dim,
                ));
                if self.step == Step::Saving {
                    l.push(Line::default());
                    l.push(Line::styled(format!("{} Saving…", self.spinner()), dim));
                }
            }
            Step::Saved => {
                l.push(Line::styled(
                    "Saved.",
                    Style::new().fg(Color::Green).add_modifier(Modifier::BOLD),
                ));
                l.push(Line::default());
                for line in &self.saved {
                    l.push(Line::styled(format!("  {line}"), dim));
                }
                l.push(Line::default());
                l.push(Line::from(if self.session_follows {
                    "Press Enter, then describe what you want to build or fix."
                } else {
                    "Press Enter to finish, then run `declass` in a project to start."
                }));
            }
        }
        l
    }

    fn row(&self, i: usize, mark: &str, label: &str, note: &str) -> Line<'static> {
        let selected = i == self.cursor;
        let pointer = if selected { "›" } else { " " };
        let mark_style = if mark == "✓" {
            Style::new().fg(Color::Green)
        } else if mark == "!" {
            Style::new().fg(Color::Yellow)
        } else {
            Style::new()
        };
        let label_style = if selected {
            Style::new()
                .fg(Color::LightCyan)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else {
            Style::new()
        };
        Line::from(vec![
            Span::styled(format!("{pointer} "), Style::new().fg(Color::Cyan)),
            Span::styled(format!("{mark} "), mark_style),
            Span::styled(format!(" {} ", safe(label)), label_style),
            Span::styled(
                if note.is_empty() {
                    String::new()
                } else {
                    format!("  {}", safe(note))
                },
                Style::new(),
            ),
        ])
    }

    fn field(&self) -> Line<'static> {
        // A key is never shown: only a `$VARIABLE` or an address is.
        let masked = matches!(self.step, Step::KeyEnv | Step::CloudKey)
            && !self.input.trim_start().starts_with('$');
        let shown = if masked {
            "•".repeat(self.input.chars().count().min(48))
        } else {
            crate::term::safe(&self.input)
        };
        Line::from(vec![
            Span::styled("› ", Style::new().fg(Color::Cyan)),
            Span::raw(shown),
            Span::styled("▏", Style::new().fg(Color::Cyan)),
        ])
    }
}

/// Where a list row's label starts: its folded rows continue under it.
const ROW_INDENT: usize = 5;

/// `line` as the screen rows it takes `width` columns wide, cut at spaces as
/// words wrap; rows after the first are indented by `indent`.
fn fold(line: &Line<'static>, width: usize, indent: usize) -> Vec<Line<'static>> {
    let indent = indent.min(width / 2);
    let mut rows = crate::workspace::ansi::wrap_widths(line, width, width - indent);
    for row in rows.iter_mut().skip(1) {
        row.spans.insert(0, Span::raw(" ".repeat(indent)));
    }
    rows
}

/// The lines of `n` shown in `room` rows from line `scroll`, a row kept for
/// "↑ N more" and "↓ N more" when lines are left out above or below, and the
/// largest scroll (at which the last line is shown).
fn scrolled(n: usize, scroll: usize, room: usize) -> (std::ops::Range<usize>, usize) {
    if n <= room {
        return (0..n, 0);
    }
    let room = room.max(3);
    let max = n - (room - 1);
    let start = scroll.min(max);
    let above = usize::from(start > 0);
    let end = if n - start + above <= room {
        n
    } else {
        start + room - above - 1
    };
    (start..end, max)
}

/// Which rows of a list, `heights[i]` screen rows each, fit in `room` rows
/// with the cursor's in view, a row kept for "↑ N more" and "↓ N more" when
/// rows are left out above or below: from the top while the cursor's row
/// fits, else ending at it. The cursor's row is shown even when nothing else
/// fits.
fn window(heights: &[usize], cursor: usize, room: usize) -> std::ops::Range<usize> {
    let n = heights.len();
    let cursor = cursor.min(n.saturating_sub(1));
    let fits = |r: std::ops::Range<usize>| {
        let more = usize::from(r.start > 0) + usize::from(r.end < n);
        heights[r].iter().sum::<usize>() + more <= room
    };
    let mut end = 0;
    while end < n && fits(0..end + 1) {
        end += 1;
    }
    if cursor < end {
        return 0..end;
    }
    let mut start = cursor;
    while start > 0 && fits(start - 1..cursor + 1) {
        start -= 1;
    }
    start..cursor + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[derive(Default)]
    struct Fake {
        saved: Mutex<Option<Plan>>,
        signed: Mutex<bool>,
        /// The owner config requires top clearance.
        top: Mutex<bool>,
        /// Long provider and model names (a review that needs room).
        long: Mutex<bool>,
        /// The scan also finds a server that needs a key (`local-key-1`).
        locked: Mutex<bool>,
        listing_error: Mutex<Option<String>>,
        grants: Mutex<Vec<(Option<String>, String)>>,
        fail_grant: Mutex<bool>,
    }

    const LONG_LABEL: &str = "Anthropic (Messages API through a provider with a long name)";
    const LONG_MODEL: &str = "claude-ultra-long-model-name-2026-11-preview-edition";
    const LONG_LOCAL: &str = "remote-27b-instruct-q4-k-m-with-an-even-longer-name";

    impl SetupBackend for Fake {
        fn grant_permission(
            &self,
            provider: Option<&str>,
            destination: &str,
        ) -> Result<Option<String>, String> {
            if *self.fail_grant.lock().unwrap() {
                return Err("config changed".into());
            }
            self.grants
                .lock()
                .unwrap()
                .push((provider.map(str::to_owned), destination.into()));
            Ok(None)
        }
        fn scan(&self) -> Found {
            let provider = |name: &str, label: &str, key_env: &str, found: bool| CloudProvider {
                name: name.into(),
                label: label.into(),
                key_env: key_env.into(),
                key_found: found,
                plan: false,
                signed_in: false,
                default_model: format!("{name}-default"),
                host: format!("api.{name}.example"),
            };
            let long = *self.long.lock().unwrap();
            // Read once: two guards of one lock in a single expression deadlock.
            let locked = *self.locked.lock().unwrap();
            Found {
                providers: vec![
                    provider("zai", "z.ai GLM", "ZAI_API_KEY", false),
                    provider(
                        "anthropic",
                        if long { LONG_LABEL } else { "Anthropic" },
                        "ANTHROPIC_API_KEY",
                        true,
                    ),
                    CloudProvider {
                        plan: true,
                        signed_in: *self.signed.lock().unwrap(),
                        key_env: String::new(),
                        ..provider("chatgpt", "ChatGPT plan", "", false)
                    },
                ],
                servers: std::iter::once(LocalServer {
                    base_url: "http://127.0.0.1:11434/v1".into(),
                    backend: "Ollama".into(),
                    models: vec!["qwen3:8b".into()],
                    api_key_env: None,
                    needs_key: false,
                })
                .chain(locked.then(|| LocalServer {
                    base_url: "http://127.0.0.1:1234/needs-key/v1".into(),
                    backend: "LM Studio".into(),
                    models: Vec::new(),
                    api_key_env: None,
                    needs_key: true,
                }))
                .collect(),
                config_path: "/home/owner/.config/declass/config.toml".into(),
                warnings: Vec::new(),
                idle: locked
                    .then(|| {
                        "Jan local API is running, but its server is not answering.".to_owned()
                    })
                    .into_iter()
                    .collect(),
                owner_requires_top: *self.top.lock().unwrap(),
                ..Found::default()
            }
        }
        fn cloud_models(
            &self,
            provider: &str,
            key: Option<&KeySource>,
        ) -> Result<Vec<String>, String> {
            if let Some(error) = self.listing_error.lock().unwrap().take() {
                return Err(error);
            }
            match (provider, key) {
                ("zai", Some(KeySource::Pasted(k))) if k.expose() != "zk-right" => {
                    Err("HTTP 401".into())
                }
                ("zai", None) => Err("HTTP 401".into()),
                _ if *self.long.lock().unwrap() => Ok(vec![LONG_MODEL.into()]),
                _ => Ok(vec![format!("{provider}-big"), format!("{provider}-small")]),
            }
        }
        fn sign_in(&self, show: Box<dyn Fn(String) + Send>) -> Result<String, String> {
            show("https://auth.example/sign-in".into());
            *self.signed.lock().unwrap() = true;
            Ok("owner@example.com".into())
        }
        fn check_url(&self, url: &str) -> Result<UrlInfo, String> {
            let loopback = url.contains("127.0.0.1");
            Ok(UrlInfo {
                host_port: if loopback {
                    "127.0.0.1:8080".into()
                } else {
                    "192.0.2.7:8080".into()
                },
                loopback,
                plaintext: url.starts_with("http://"),
            })
        }
        fn local_models(&self, choice: &LocalChoice) -> Result<Vec<String>, String> {
            if choice.allow_host.is_none() && !choice.base_url.contains("127.0.0.1") {
                return Err("not allowed".into());
            }
            if choice.base_url.contains("needs-key")
                && choice.key != Some(KeySource::Pasted(Secret::new("local-key-1")))
            {
                return Err("HTTP 403".into());
            }
            if choice.base_url.contains("unreachable") {
                return Err("connection refused".into());
            }
            if choice.base_url.contains("empty") {
                return Ok(Vec::new());
            }
            if *self.long.lock().unwrap() {
                return Ok(vec![LONG_LOCAL.into()]);
            }
            Ok(vec!["remote-27b".into()])
        }
        fn save(&self, plan: &Plan) -> Result<Vec<String>, String> {
            *self.saved.lock().unwrap() = Some(plan.clone());
            Ok(vec!["frontier.model = \"x\"".into()])
        }
    }

    /// A key, then a drawing at 100x30, as [`run`] draws after every event.
    fn press(w: &mut Wizard, code: KeyCode) {
        key_only(w, code);
        screen(w);
    }

    /// A key, without drawing the screen afterwards.
    fn key_only(w: &mut Wizard, code: KeyCode) {
        w.key(KeyEvent::new(code, KeyModifiers::NONE));
        settle(w);
    }

    fn typed(w: &mut Wizard, text: &str) {
        for c in text.chars() {
            w.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
    }

    fn settle(w: &mut Wizard) {
        for _ in 0..500 {
            w.tick();
            if !w.busy() {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("a worker never finished");
    }

    fn screen(w: &Wizard) -> String {
        let mut t = Terminal::new(TestBackend::new(100, 30)).unwrap();
        t.draw(|f| w.draw(f)).unwrap();
        let buf = t.backend().buffer().clone();
        (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf[(x, y)].symbol().to_owned())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn wizard() -> (Wizard, Arc<Fake>) {
        let fake = Arc::new(Fake::default());
        let mut w = Wizard::new(fake.clone());
        settle(&mut w);
        (w, fake)
    }

    #[test]
    fn cloud_permission_requires_a_visible_unmanaged_review() {
        for managed in [true, false] {
            let (mut w, fake) = wizard();
            w.found.as_mut().unwrap().network = Some(NetworkInfo {
                managed,
                missing_cloud: [("anthropic".into(), "api.anthropic.example:443".into())].into(),
                ..Default::default()
            });
            press(&mut w, KeyCode::Enter);
            key_only(&mut w, KeyCode::Enter);
            assert_eq!(w.step, Step::Permission);
            key_only(&mut w, KeyCode::Char('y'));
            assert!(w.outcome.is_none());
            assert!(screen(&w).contains("network.frontier.allow"));
            press(&mut w, KeyCode::Esc);
            assert_eq!(w.step, Step::Cloud);
            press(&mut w, KeyCode::Enter);
            press(&mut w, KeyCode::Char('y'));
            assert!(w.outcome.is_none());
            assert_eq!(
                w.step,
                if managed {
                    Step::Permission
                } else {
                    Step::CloudModel
                }
            );
            let grants = fake.grants.lock().unwrap();
            if managed {
                assert!(grants.is_empty());
            } else {
                assert_eq!(
                    *grants,
                    [(Some("anthropic".into()), "api.anthropic.example:443".into())]
                );
                assert!(screen(&w).contains("anthropic-big"));
            }
            assert!(fake.saved.lock().unwrap().is_none());
        }
    }

    #[test]
    fn transient_cloud_failure_recovers_without_a_keypress() {
        let (mut w, fake) = wizard();
        *fake.listing_error.lock().unwrap() = Some("timed out".into());
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("anthropic-big"));
        assert!(w.cloud_retry.is_none());
    }

    #[test]
    fn cloud_retry_is_bounded_and_cancelled_on_back() {
        for cancel in [false, true] {
            let (mut w, fake) = wizard();
            press(&mut w, KeyCode::Enter);
            press(&mut w, KeyCode::Enter);
            w.models = None;
            w.listing = Some(Job::spawn(|| Err("HTTP 503".into())));
            for _ in 0..500 {
                w.tick();
                if w.cloud_retry.is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(screen(&w).contains("Retrying model list"));
            *fake.listing_error.lock().unwrap() = Some("HTTP 502".into());
            if cancel {
                press(&mut w, KeyCode::Esc);
                assert!(w.cloud_retry.is_none());
                assert!(fake.listing_error.lock().unwrap().is_some());
            } else {
                w.cloud_retry = Some(Instant::now());
                settle(&mut w);
                assert!(screen(&w).contains("after 2 attempts"));
                press(&mut w, KeyCode::Char('r'));
                assert!(screen(&w).contains("anthropic-big"));
            }
        }
    }

    #[test]
    fn retry_replaces_a_cloud_preset_and_can_recover_from_another_failure() {
        let (mut w, fake) = wizard();
        *fake.listing_error.lock().unwrap() = Some("HTTP 404".into());
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        let ui = screen(&w);
        assert!(
            ui.contains("HTTP 404") && ui.contains("unverified preset") && ui.contains("r refresh"),
            "{ui}"
        );
        press(&mut w, KeyCode::Char('r'));
        assert!(screen(&w).contains("anthropic-big"));
        assert!(!screen(&w).contains("unverified preset"));
        *fake.listing_error.lock().unwrap() = Some("HTTP 429".into());
        press(&mut w, KeyCode::Char('R'));
        assert!(!screen(&w).contains("anthropic-big"));
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        typed(&mut w, "provider-model");
        press(&mut w, KeyCode::Enter);
        assert_eq!(w.plan.cloud.unwrap().model, "provider-model");
    }

    #[test]
    fn the_operator_chooses_both_models_and_nothing_is_saved_before_the_review() {
        let (mut w, fake) = wizard();
        assert!(screen(&w).contains("keys for Anthropic"));
        press(&mut w, KeyCode::Enter);
        // The provider with a key is listed first; nothing was preselected.
        assert!(screen(&w).contains("ANTHROPIC_API_KEY found"));
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("anthropic-big"));
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("qwen3:8b"));
        press(&mut w, KeyCode::Enter);
        let review = screen(&w);
        assert!(review.contains("Anthropic · anthropic-small"), "{review}");
        assert!(
            review.contains("qwen3:8b · http://127.0.0.1:11434/v1"),
            "{review}"
        );
        assert!(fake.saved.lock().unwrap().is_none());
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("Saved."));
        press(&mut w, KeyCode::Enter);
        let Some(Outcome::Saved { plan, .. }) = w.outcome() else {
            panic!("not saved")
        };
        assert_eq!(plan.cloud.as_ref().unwrap().model, "anthropic-small");
        assert_eq!(plan.local.as_ref().unwrap().model, "qwen3:8b");
        assert_eq!(fake.saved.lock().unwrap().as_ref(), Some(&**plan));
    }

    #[test]
    fn a_provider_without_its_key_takes_a_pasted_key_that_is_never_shown() {
        let (mut w, fake) = wizard();
        press(&mut w, KeyCode::Enter);
        // Anthropic, ChatGPT plan, then z.ai (no key in the environment).
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("z.ai GLM API key"), "{}", screen(&w));
        typed(&mut w, "zk-wrong");
        assert!(!screen(&w).contains("zk-wrong"));
        assert!(screen(&w).contains("••••••••"));
        press(&mut w, KeyCode::Enter);
        // Refused: back at the key, which is asked again.
        assert!(screen(&w).contains("refused the key"), "{}", screen(&w));
        typed(&mut w, "zk-right");
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("zai-big"), "{}", screen(&w));
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        let review = screen(&w);
        assert!(review.contains("key saved in Declass"), "{review}");
        assert!(!review.contains("zk-right"));
        press(&mut w, KeyCode::Enter);
        let plan = fake.saved.lock().unwrap().clone().unwrap();
        assert_eq!(
            plan.cloud.unwrap().key,
            Some(KeySource::Pasted(Secret::new("zk-right")))
        );
        assert!(!format!("{:?}", Secret::new("zk-right")).contains("zk-right"));
    }

    #[test]
    fn a_dollar_names_a_variable_that_must_be_set() {
        assert_eq!(parse_key("").unwrap(), None);
        assert_eq!(
            parse_key("$PATH").unwrap(),
            Some(KeySource::Env("PATH".into()))
        );
        assert_eq!(
            parse_key("${PATH}").unwrap(),
            Some(KeySource::Env("PATH".into()))
        );
        assert!(
            parse_key("$DECLASS_SETUP_TEST_UNSET_VARIABLE")
                .unwrap_err()
                .contains("not set")
        );
        assert!(parse_key("$1BAD").is_err());
        assert_eq!(
            parse_key(" k3y-for-test \n").unwrap(),
            Some(KeySource::Pasted(Secret::new("k3y-for-test")))
        );
        assert!(parse_key("two words").is_err());
    }

    #[test]
    fn a_server_that_needs_a_key_asks_for_it_again() {
        let (mut w, fake) = wizard();
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        typed(&mut w, "http://127.0.0.1:9000/needs-key/v1");
        press(&mut w, KeyCode::Enter);
        // Tried without a key first: only its refusal asks for one, and
        // says what it answered. There is no "none" to choose.
        let s = screen(&w);
        assert!(s.contains("needs-key/v1 needs an API key"), "{s}");
        assert!(s.contains("answered HTTP 403 without one"), "{s}");
        assert!(!s.contains("Enter for none"), "{s}");
        press(&mut w, KeyCode::Enter);
        assert_eq!(w.step, Step::KeyEnv);
        assert!(
            screen(&w).contains("answers only with a key"),
            "{}",
            screen(&w)
        );
        // A wrong key: refused, and asked again.
        typed(&mut w, "local-key-0");
        press(&mut w, KeyCode::Enter);
        let s = screen(&w);
        assert!(s.contains("refused that key"), "{s}");
        assert!(!s.contains("local-key-0"), "{s}");
        typed(&mut w, "local-key-1");
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        let local = fake.saved.lock().unwrap().clone().unwrap().local.unwrap();
        assert_eq!(
            local.key,
            Some(KeySource::Pasted(Secret::new("local-key-1")))
        );
        assert_eq!(local.base_url, "http://127.0.0.1:9000/needs-key/v1");
    }

    #[test]
    fn a_local_model_the_server_does_not_list_can_be_typed() {
        let (mut w, fake) = wizard();
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        typed(&mut w, "http://127.0.0.1:9000/v1");
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("Type a model name"), "{}", screen(&w));
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        typed(&mut w, "Org/Some-27B-q4");
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        let local = fake.saved.lock().unwrap().clone().unwrap().local.unwrap();
        assert_eq!(local.model, "Org/Some-27B-q4");
    }

    #[test]
    fn leaving_the_saved_screen_reports_committed_state() {
        let (mut w, _) = wizard();
        for _ in 0..5 {
            press(&mut w, KeyCode::Enter);
        }
        assert!(screen(&w).contains("Saved."));
        press(&mut w, KeyCode::Char('q'));
        assert!(matches!(w.outcome(), Some(Outcome::Saved { .. })));
    }

    #[test]
    fn quitting_saves_nothing() {
        let (mut w, fake) = wizard();
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Char('q'));
        assert_eq!(w.outcome(), Some(&Outcome::Cancelled));
        assert!(fake.saved.lock().unwrap().is_none());
    }

    #[test]
    fn the_chatgpt_plan_signs_in_on_screen() {
        let (mut w, _) = wizard();
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("chatgpt-big"), "{}", screen(&w));
        assert!(screen(&w).contains("Signed in as owner@example.com"));
    }

    #[test]
    fn a_remote_server_needs_both_consents_and_skipping_both_models_is_refused() {
        let (mut w, fake) = wizard();
        press(&mut w, KeyCode::Enter);
        // Skip the cloud model (the last row).
        for _ in 0..3 {
            press(&mut w, KeyCode::Down);
        }
        press(&mut w, KeyCode::Enter);
        // Skipping the local model too is refused.
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("needs a local one"), "{}", screen(&w));
        // Another address: a LAN host over plain HTTP.
        press(&mut w, KeyCode::Up);
        press(&mut w, KeyCode::Enter);
        typed(&mut w, "http://192.0.2.7:8080/v1");
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("Allow 192.0.2.7:8080?"));
        press(&mut w, KeyCode::Char('y'));
        assert!(screen(&w).contains("Allow plain HTTP?"));
        press(&mut w, KeyCode::Char('y'));
        press(&mut w, KeyCode::Enter);
        let review = screen(&w);
        assert!(review.contains("every session is local-only"), "{review}");
        assert!(review.contains("192.0.2.7:8080 is allowed"), "{review}");
        assert!(review.contains("plain HTTP"), "{review}");
        press(&mut w, KeyCode::Enter);
        let plan = fake.saved.lock().unwrap().clone().unwrap();
        assert!(plan.cloud.is_none());
        let local = plan.local.unwrap();
        assert_eq!(local.allow_host.as_deref(), Some("192.0.2.7:8080"));
        assert!(local.plaintext);
        assert_eq!(local.model, "remote-27b");
    }

    #[test]
    fn long_lists_scroll_with_the_cursor_on_a_small_terminal() {
        let (mut w, _) = wizard();
        press(&mut w, KeyCode::Enter);
        let small = |w: &Wizard| {
            let mut t = Terminal::new(TestBackend::new(80, 20)).unwrap();
            t.draw(|f| w.draw(f)).unwrap();
            let buf = t.backend().buffer().clone();
            (0..buf.area.height)
                .map(|y| {
                    (0..buf.area.width)
                        .map(|x| buf[(x, y)].symbol().to_owned())
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        for _ in 0..3 {
            press(&mut w, KeyCode::Down);
        }
        let s = small(&w);
        assert!(s.contains("No cloud model"), "{s}");
        assert!(s.contains("↑"), "{s}");
    }

    fn sized(w: &Wizard, columns: u16, rows: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(columns, rows)).unwrap();
        t.draw(|f| w.draw(f)).unwrap();
        let buf = t.backend().buffer().clone();
        (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf[(x, y)].symbol().to_owned())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn privacy_choices_fit_small_windows_and_stay_centered_in_large_ones() {
        let (w, _) = wizard();
        for (cols, height) in [(30, 11), (44, 14), (64, 18), (80, 24), (275, 78)] {
            let view = sized(&w, cols, height);
            for label in [
                "DECLASS",
                "Protected hybrid",
                "Local only",
                "Managed enterprise",
                "Enter",
                "q",
            ] {
                assert!(view.contains(label), "{cols}x{height}: {label} {view}");
            }
            if height == 78 {
                let start = view.lines().position(|l| l.contains('╭')).unwrap();
                let end = view.lines().position(|l| l.contains('╰')).unwrap();
                assert!(start.abs_diff(77 - end) <= 1 && end - start <= 24);
                assert!(view.contains("Ollama · qwen3:8b"));
            }
        }
    }

    #[test]
    fn local_only_skips_cloud_even_after_rescan_and_back_preserves_the_choice() {
        let (mut w, fake) = wizard();
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Char('r'));
        press(&mut w, KeyCode::Enter);
        assert_eq!(w.step, Step::Local);
        assert!(!screen(&w).contains("No local model"));
        press(&mut w, KeyCode::Esc);
        assert_eq!((w.step, w.cursor), (Step::Welcome, 1));
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("declass-enterprise policy check"));
        assert!(fake.saved.lock().unwrap().is_none());
        press(&mut w, KeyCode::Esc);
        press(&mut w, KeyCode::Up);
        for _ in 0..3 {
            press(&mut w, KeyCode::Enter);
        }
        let plan = fake.saved.lock().unwrap().clone().unwrap();
        assert!(plan.cloud.is_none());
        assert_eq!(plan.local.unwrap().model, "qwen3:8b");
    }

    #[test]
    fn legacy_key_recovery_keeps_host_consent_and_never_sends_the_saved_key() {
        let (mut w, fake) = wizard();
        let url = "http://192.0.2.7:8080/needs-key/v1";
        w.found.as_mut().unwrap().network = Some(NetworkInfo {
            destinations: vec!["192.0.2.7:8080".into()],
            configured: Some(SavedLocal {
                base_url: url.into(),
                host_port: "192.0.2.7:8080".into(),
                model: "omlx-coding".into(),
                key: LocalKeyState::NeedsReplacement,
            }),
            ..Default::default()
        });
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        assert_eq!(w.step, Step::AllowHost);
        press(&mut w, KeyCode::Char('y'));
        assert_eq!(w.step, Step::Plaintext);
        press(&mut w, KeyCode::Char('y'));
        assert_eq!(w.step, Step::KeyEnv);
        assert!(w.local_draft.key.is_none());
        assert!(screen(&w).contains("No key was sent"));
        typed(&mut w, "local-key-1");
        assert!(!screen(&w).contains("local-key-1"));
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("remote-27b"));
        press(&mut w, KeyCode::Enter);
        assert!(w.plan.local.as_ref().unwrap().plaintext);
        assert!(fake.saved.lock().unwrap().is_none());
    }

    #[test]
    fn saved_lan_endpoint_requires_a_visible_grant_then_separate_host_and_http_consent() {
        let (mut w, fake) = wizard();
        let destination = "192.0.2.7:8080";
        let url = "http://192.0.2.7:8080/v1";
        w.found.as_mut().unwrap().network = Some(NetworkInfo {
            configured: Some(SavedLocal {
                base_url: url.into(),
                host_port: destination.into(),
                model: "omlx-coding".into(),
                key: LocalKeyState::Configured,
            }),
            ..NetworkInfo::default()
        });
        assert!(screen(&w).contains("Needs permission"));
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("Saved · omlx-coding"));
        key_only(&mut w, KeyCode::Enter);
        key_only(&mut w, KeyCode::Char('y'));
        assert!(w.outcome().is_none());
        assert!(sized(&w, 80, 24).contains("Plain HTTP exposes keys"));
        press(&mut w, KeyCode::Enter);
        assert!(w.outcome().is_none() && w.listing.is_none());
        press(&mut w, KeyCode::Esc);
        assert_eq!(w.cursor, 0);
        w.found
            .as_mut()
            .unwrap()
            .network
            .as_mut()
            .unwrap()
            .destinations
            .push(destination.into());
        press(&mut w, KeyCode::Enter);
        assert_eq!(w.local_draft.key, Some(KeySource::ConfiguredLocal));
        press(&mut w, KeyCode::Enter);
        assert_eq!(w.step, Step::AllowHost);
        press(&mut w, KeyCode::Char('y'));
        press(&mut w, KeyCode::Enter);
        assert_eq!(w.step, Step::Plaintext);
        press(&mut w, KeyCode::Esc);
        assert!(fake.saved.lock().unwrap().is_none());
        w.choose_url("http://alias:8080/v1".into());
        assert_eq!(w.local_draft.key, None);
    }

    #[test]
    fn grant_failure_and_retry_preserve_cloud_choice_and_require_host_review() {
        let (mut w, fake) = wizard();
        for _ in 0..3 {
            press(&mut w, KeyCode::Enter);
        }
        let cloud = w.plan.cloud.clone().unwrap();
        w.found.as_mut().unwrap().network = Some(NetworkInfo::default());
        w.choose_url("http://192.0.2.7:8080/v1".into());
        screen(&w);
        *fake.fail_grant.lock().unwrap() = true;
        press(&mut w, KeyCode::Char('y'));
        assert_eq!(w.step, Step::Permission);
        assert!(screen(&w).contains("config changed"));
        *fake.fail_grant.lock().unwrap() = false;
        press(&mut w, KeyCode::Char('y'));
        assert_eq!(w.step, Step::AllowHost);
        assert_eq!(w.plan.cloud, Some(cloud));
        assert!(fake.saved.lock().unwrap().is_none());
    }

    #[test]
    fn typed_remote_permission_never_changes_model_settings() {
        for managed in [false, true] {
            let (mut w, fake) = wizard();
            w.found.as_mut().unwrap().network = Some(NetworkInfo {
                managed,
                ..NetworkInfo::default()
            });
            w.choose_url("http://192.0.2.7:8080/v1".into());
            assert_eq!(w.step, Step::Permission);
            sized(&w, 36, 12);
            key_only(&mut w, KeyCode::Char('y'));
            assert!(w.outcome().is_none());
            screen(&w);
            press(&mut w, KeyCode::Char('y'));
            assert!(w.outcome.is_none());
            assert_eq!(
                w.step,
                if managed {
                    Step::Permission
                } else {
                    Step::AllowHost
                }
            );
            assert_eq!(fake.grants.lock().unwrap().len(), usize::from(!managed));
            assert!(fake.saved.lock().unwrap().is_none());
        }
    }

    #[test]
    fn typed_loopback_and_unverified_presets_use_a_separate_permission_review() {
        let (mut w, _) = wizard();
        let found = w.found.as_mut().unwrap();
        found.servers.clear();
        found.network = Some(NetworkInfo::default());
        found.presets.push(Candidate {
            label: "Ollama".to_owned(),
            port: 11434,
        });
        let view = screen(&w);
        assert!(!view.contains("Ollama"));
        assert!(view.contains("No ports authorized"));
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("preset · unchecked"));
        press(&mut w, KeyCode::Enter);
        assert_eq!(w.step, Step::Permission);
        assert_eq!(w.permission, "127.0.0.1:11434");
        press(&mut w, KeyCode::Char('n'));
        press(&mut w, KeyCode::End);
        press(&mut w, KeyCode::Enter);
        typed(&mut w, "http://127.0.0.1:8080/v1");
        press(&mut w, KeyCode::Enter);
        assert_eq!(w.step, Step::Permission);
        assert_eq!(w.permission, "127.0.0.1:8080");
        assert!(sized(&w, 29, 10).contains("Resize"));
        key_only(&mut w, KeyCode::Char('y'));
        assert!(w.outcome().is_none());
    }

    #[test]
    fn page_navigation_uses_the_visible_model_count() {
        let (mut w, _) = wizard();
        w.found.as_mut().unwrap().servers[0].models =
            (0..80).map(|i| format!("model-{i}")).collect();
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        sized(&w, 64, 18);
        let page = w.visible_rows.get();
        assert!(page > 0 && page < 18);
        key_only(&mut w, KeyCode::PageDown);
        assert_eq!(w.cursor, page);
        assert!(sized(&w, 64, 18).contains(&format!("model-{page}")));
        key_only(&mut w, KeyCode::End);
        assert!(sized(&w, 64, 18).contains("Enter a server URL"));
        key_only(&mut w, KeyCode::Home);
        assert_eq!(w.cursor, 0);
    }

    #[test]
    fn required_local_mode_never_opens_cloud_choices() {
        let (mut w, _) = wizard();
        w.found.as_mut().unwrap().local_required = true;
        press(&mut w, KeyCode::Enter);
        assert_eq!((w.step, w.cursor), (Step::Welcome, 1));
        press(&mut w, KeyCode::Enter);
        assert_eq!(w.step, Step::Local);
    }

    #[test]
    fn permission_requires_its_own_visible_review_and_y_and_cannot_override_management() {
        for managed in [true, false] {
            let (mut w, fake) = wizard();
            let found = w.found.as_mut().unwrap();
            found.servers.clear();
            found.pending.push(Candidate {
                label: "oMLX".into(),
                port: 8123,
            });
            found.network = Some(NetworkInfo {
                managed,
                ..NetworkInfo::default()
            });
            assert!(screen(&w).contains("permission needed on port 8123"));
            for key in [KeyCode::Down, KeyCode::Enter, KeyCode::Enter] {
                press(&mut w, key);
            }
            assert_eq!(w.step, Step::Permission);
            assert_eq!(w.permission, "127.0.0.1:8123");
            assert!(screen(&w).contains("127.0.0.1:8123"));
            press(&mut w, KeyCode::Enter);
            assert!(w.outcome().is_none());
            sized(&w, 44, 14);
            key_only(&mut w, KeyCode::Char('y'));
            assert!(w.outcome().is_none());
            press(&mut w, KeyCode::Esc);
            assert_eq!((w.step, w.cursor), (Step::Local, 0));
            press(&mut w, KeyCode::Enter);
            press(&mut w, KeyCode::Char('y'));
            if managed {
                assert!(w.outcome().is_none());
                assert!(screen(&w).contains("administrator"));
            } else {
                assert!(w.outcome.is_none());
                assert_eq!(w.step, Step::Local);
                assert_eq!(
                    *fake.grants.lock().unwrap(),
                    [(None, "127.0.0.1:8123".into())]
                );
            }
            assert!(fake.saved.lock().unwrap().is_none());
        }
    }

    #[test]
    fn a_narrow_terminal_keeps_the_cursor_and_the_choices_in_view() {
        let (mut w, _) = wizard();
        press(&mut w, KeyCode::Enter);
        // At this width every row folds onto a second line: the last one,
        // where the cursor is, must still be drawn.
        for _ in 0..3 {
            press(&mut w, KeyCode::Down);
        }
        let s = sized(&w, 44, 14);
        assert!(s.contains("No cloud model"), "{s}");
        assert!(s.contains("↑ 2 more"), "{s}");
        // The local list's explanation is longer than the room: the choices
        // are shown, not the explanation.
        press(&mut w, KeyCode::Enter);
        let s = sized(&w, 44, 14);
        assert!(s.contains("Which local model"), "{s}");
        assert!(s.contains("qwen3:8b"), "{s}");
        for _ in 0..2 {
            press(&mut w, KeyCode::Down);
        }
        let s = sized(&w, 44, 14);
        assert!(s.contains("No local model"), "{s}");
    }

    #[test]
    fn a_list_window_keeps_the_cursor_and_a_row_for_each_count() {
        let one = [1; 10];
        // Four rows and "↓ 6 more"; "↑ 6 more" and four rows; both counts.
        assert_eq!(window(&one, 0, 5), 0..4);
        assert_eq!(window(&one, 9, 5), 6..10);
        assert_eq!(window(&one, 5, 5), 3..6);
        assert_eq!(window(&one, 3, 20), 0..10);
        // Folded rows count every line; the cursor's row is shown even alone.
        assert_eq!(window(&[3, 3, 3], 2, 2), 2..3);
        // The review scrolls the same way: 20 lines in 9 rows.
        assert_eq!(scrolled(5, 3, 9), (0..5, 0));
        assert_eq!(scrolled(20, 0, 9), (0..8, 12));
        assert_eq!(scrolled(20, 5, 9), (5..12, 12));
        assert_eq!(scrolled(20, 99, 9), (12..20, 12));
    }

    #[test]
    fn going_back_returns_to_the_row_that_was_chosen() {
        let (mut w, _) = wizard();
        press(&mut w, KeyCode::Enter);
        // z.ai (third: no key) asks for one; Esc returns to it, not to the top.
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("z.ai GLM API key"), "{}", screen(&w));
        press(&mut w, KeyCode::Esc);
        assert_eq!(w.cursor, 2);
        // From the review, back to the local model chosen.
        press(&mut w, KeyCode::Up);
        press(&mut w, KeyCode::Up);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("Ready to save"), "{}", screen(&w));
        press(&mut w, KeyCode::Esc);
        assert_eq!(w.step, Step::Local);
        assert_eq!(w.cursor, 0, "qwen3:8b");
        // An address typed by hand: back on "A server at another address…".
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Esc);
        assert_eq!(w.cursor, 1);
    }

    fn save_anthropic_and_ollama(w: &mut Wizard) {
        for _ in 0..4 {
            press(w, KeyCode::Enter);
        }
        assert!(screen(w).contains("Ready to save"), "{}", screen(w));
    }

    #[test]
    fn the_last_screen_says_what_enter_does_next() {
        let (mut w, _) = wizard();
        save_anthropic_and_ollama(&mut w);
        press(&mut w, KeyCode::Enter);
        let s = screen(&w);
        assert!(s.contains("Enter start Declass"), "{s}");
        // `declass setup`: no session follows.
        let (mut w, _) = wizard();
        w.session_follows = false;
        save_anthropic_and_ollama(&mut w);
        press(&mut w, KeyCode::Enter);
        let s = screen(&w);
        assert!(s.contains("Enter finish"), "{s}");
        assert!(s.contains("run `declass` in a project"), "{s}");
        assert!(!s.contains("start Declass"), "{s}");
    }

    #[test]
    fn lifting_a_local_only_setup_takes_y_and_is_never_a_side_effect() {
        let fake = Arc::new(Fake::default());
        *fake.top.lock().unwrap() = true;
        let mut w = Wizard::new(fake.clone());
        settle(&mut w);
        assert_eq!(w.cursor, 1);
        press(&mut w, KeyCode::Up);
        save_anthropic_and_ollama(&mut w);
        let review = screen(&w);
        assert!(
            review.contains("lifts clearance.required = top"),
            "{review}"
        );
        assert!(
            review.contains("y save and allow cloud requests (lifts local-only)"),
            "{review}"
        );
        // Enter alone saves nothing and says what y does.
        press(&mut w, KeyCode::Enter);
        assert!(fake.saved.lock().unwrap().is_none());
        assert!(screen(&w).contains("Press y to save"), "{}", screen(&w));
        press(&mut w, KeyCode::Char('y'));
        let plan = fake.saved.lock().unwrap().clone().expect("saved with y");
        assert!(plan.lift_top);
        // With nothing to lift, Enter saves and y does nothing.
        let (mut w, fake) = wizard();
        save_anthropic_and_ollama(&mut w);
        assert!(!screen(&w).contains("clearance.required"));
        press(&mut w, KeyCode::Char('y'));
        assert!(fake.saved.lock().unwrap().is_none());
        press(&mut w, KeyCode::Enter);
        assert!(!fake.saved.lock().unwrap().clone().expect("saved").lift_top);
    }

    #[test]
    fn a_review_that_does_not_fit_scrolls_and_cannot_be_saved_until_it_all_shows() {
        let fake = Arc::new(Fake::default());
        *fake.top.lock().unwrap() = true;
        *fake.long.lock().unwrap() = true;
        let mut w = Wizard::new(fake.clone());
        settle(&mut w);
        press(&mut w, KeyCode::Up);
        // The long-named provider and model, then a remote server over plain
        // HTTP with a pasted key: the longest review there is.
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        typed(&mut w, "http://gpu-box.internal.example:8080/v1");
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Char('y'));
        press(&mut w, KeyCode::Char('y'));
        typed(&mut w, "a-pasted-key-0123456789abcdef");
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("Ready to save"), "{}", screen(&w));
        // At 50x16 the review does not fit: the rest is announced, and
        // neither Enter nor y saves while any of it is off screen.
        let s = sized(&w, 50, 16);
        assert!(s.contains("↓"), "{s}");
        assert!(s.contains("enlarge the terminal to save"), "{s}");
        for code in [KeyCode::Enter, KeyCode::Char('y')] {
            key_only(&mut w, code);
            assert!(fake.saved.lock().unwrap().is_none());
            let s = sized(&w, 50, 16);
            assert!(s.contains("Part of the review is off screen"), "{s}");
        }
        // ↓ reaches every line, the notice that local-only is lifted and the
        // plain-HTTP warning among them; scrolled down, the top is hidden, so
        // it still cannot be saved here.
        let mut seen = String::new();
        for _ in 0..40 {
            key_only(&mut w, KeyCode::Down);
            seen.push_str(&sized(&w, 50, 16));
        }
        for needle in [
            "lifts clearance.required",
            "over plain HTTP, unencrypted",
            "192.0.2.7:8080 is allowed",
            "Change these any time",
        ] {
            assert!(seen.contains(needle), "{needle}: {seen}");
        }
        let s = sized(&w, 50, 16);
        assert!(s.contains("↑"), "{s}");
        key_only(&mut w, KeyCode::Char('y'));
        assert!(fake.saved.lock().unwrap().is_none());
        // A terminal where all of it shows: saved, with y.
        let s = screen(&w);
        assert!(!s.contains(" more"), "nothing above or below: {s}");
        key_only(&mut w, KeyCode::Char('y'));
        let plan = fake.saved.lock().unwrap().clone().expect("saved");
        assert!(plan.lift_top);
        assert_eq!(plan.cloud.unwrap().model, LONG_MODEL);
        assert_eq!(plan.local.unwrap().model, LONG_LOCAL);
    }

    #[test]
    fn refusing_a_remote_host_contacts_nothing() {
        let (mut w, _) = wizard();
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        typed(&mut w, "https://gpu.lan:8443/v1");
        press(&mut w, KeyCode::Enter);
        press(&mut w, KeyCode::Char('n'));
        assert!(screen(&w).contains("Not allowed"));
        assert!(screen(&w).contains("Which local model"));
    }

    #[test]
    fn a_found_server_that_needs_a_key_is_listed_and_asks_for_it() {
        let fake = Arc::new(Fake::default());
        *fake.locked.lock().unwrap() = true;
        let mut w = Wizard::new(fake.clone());
        settle(&mut w);
        for _ in 0..3 {
            press(&mut w, KeyCode::Enter);
        }
        let s = screen(&w);
        assert!(
            s.contains("Jan local API is running, but its server"),
            "{s}"
        );
        assert!(!s.contains("No local model server found"), "{s}");
        assert!(
            s.contains("LM Studio · http://127.0.0.1:1234/needs-key/v1"),
            "{s}"
        );
        assert!(s.contains("needs an API key"), "{s}");
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        let s = screen(&w);
        assert!(s.contains("needs-key/v1 needs an API key"), "{s}");
        assert!(s.contains("lists its models only with a key"), "{s}");
        // Esc returns to it, not to the top of the list.
        press(&mut w, KeyCode::Esc);
        assert_eq!(w.cursor, 1);
        press(&mut w, KeyCode::Enter);
        typed(&mut w, "local-key-1");
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("remote-27b"), "{}", screen(&w));
        press(&mut w, KeyCode::Enter);
        assert!(screen(&w).contains("Ready to save"), "{}", screen(&w));
        press(&mut w, KeyCode::Esc);
        assert_eq!(w.cursor, 1, "back on the server chosen");
    }

    #[test]
    fn an_address_that_does_not_answer_comes_back_to_be_corrected() {
        let (mut w, _) = wizard();
        for _ in 0..3 {
            press(&mut w, KeyCode::Enter);
        }
        press(&mut w, KeyCode::Down);
        press(&mut w, KeyCode::Enter);
        typed(&mut w, "http://127.0.0.1:9/unreachable/v1");
        press(&mut w, KeyCode::Enter);
        assert_eq!(w.step, Step::LocalUrl);
        assert_eq!(w.input, "http://127.0.0.1:9/unreachable/v1");
        let s = screen(&w);
        assert!(s.contains("connection refused"), "{s}");
        // The message is drawn under the field, not at the bottom.
        let rows: Vec<&str> = s.lines().collect();
        let field = rows.iter().position(|r| r.contains("› http")).unwrap();
        let said = rows
            .iter()
            .position(|r| r.contains("connection refused"))
            .unwrap();
        assert!(said > field && said - field <= 3, "{s}");
        // A server that lists nothing still takes a typed model name.
        for _ in 0.."unreachable/v1".len() {
            w.key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
        }
        typed(&mut w, "empty/v1");
        press(&mut w, KeyCode::Enter);
        let s = screen(&w);
        assert!(s.contains("lists no models"), "{s}");
        assert!(s.contains("Type a model name"), "{s}");
        press(&mut w, KeyCode::Enter);
        assert_eq!(w.step, Step::ModelName);
    }
}
