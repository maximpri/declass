// SPDX-License-Identifier: GPL-3.0-or-later
//! Owner setup: audited owner-config changes, local backend, frontier and
//! private-search presets, and the no-config bootstrap that finds a local
//! server on loopback for one run.

use crate::config_audit_path;
use anyhow::Result;
use declass_boundary::audit::settings;
use declass_config::{Config, Origin, Target};
use declass_provider::backends::{self, FRONTIER_PRESETS, PRESETS, Pick, Server};
use std::io::{self, IsTerminal, Write};
use std::time::Duration;
use toml::Value;

/// Applies owner-config changes through the loosening rules: when any of them
/// loosens privacy and `confirm` is not given, every loosening change is shown
/// and nothing is applied (exit code 2). Each applied change is recorded in the
/// owner's config audit log.
pub fn apply_owner(cfg: &mut Config, changes: &[(&str, Value)], confirm: bool) -> Result<i32> {
    let mut refused = Vec::new();
    for (key, new) in changes {
        let p = cfg.propose(Target::Owner, key, new.clone())?;
        if let Some(weakens) = &p.weakens {
            refused.push(format!(
                "  {key}\n  - {}\n  + {}\n\n  weakens: {weakens}\n",
                p.old, p.new
            ));
        }
    }
    if !refused.is_empty() && !confirm {
        eprintln!(
            "policy change not applied: it loosens privacy\n\n{}\nRe-run with --confirm to apply it; the change is recorded in {}.",
            refused.join("\n"),
            config_audit_path().display()
        );
        return Ok(2);
    }
    let outcome = settings::commit(cfg, &config_audit_path(), changes, confirm, || Ok(()))
        .map_err(anyhow::Error::msg)?;
    if let Some(warning) = outcome.warning {
        eprintln!("warning: {warning}");
    }
    for change in outcome.changes {
        println!("{} = {}", change.key, change.new);
    }
    Ok(0)
}

/// `declass config preset`: without a name, the preset tables; with a local
/// backend's name, the owner's `local.base_url` (and `local.model` when given);
/// with a frontier's name, the owner's `frontier.base_url`, `frontier.model`
/// (the preset's unless `--model` is given), `frontier.api_key_env`,
/// `frontier.dialect` and `frontier.vision` (whether the preset's model takes
/// images). Every change goes through the audited owner-config path.
pub fn preset(
    cfg: &mut Config,
    name: Option<&str>,
    model: Option<&str>,
    port: Option<u16>,
    confirm: bool,
) -> Result<i32> {
    let Some(name) = name else {
        println!(
            "{:<10} {:<20} {:<26} models / context window",
            "preset", "backend", "local.base_url"
        );
        for p in PRESETS {
            println!(
                "{:<10} {:<20} {:<26} {}\n{:<58} {}",
                p.name,
                p.label,
                p.base_url(None),
                p.models,
                "",
                p.context
            );
        }
        println!(
            "\n{:<10} {:<24} {:<10} {:<18} frontier.base_url / model",
            "preset", "frontier", "dialect", "key variable"
        );
        for p in FRONTIER_PRESETS {
            let credential = if p.auth == "chatgpt" {
                "(declass login)"
            } else {
                p.api_key_env
            };
            // Mistral, Together and Fireworks have no fixed model: setup lists theirs.
            let model = if p.model.is_empty() {
                "(chosen with declass setup)"
            } else {
                p.model
            };
            println!(
                "{:<10} {:<24} {:<10} {:<18} {} / {model}",
                p.name, p.label, p.dialect, credential, p.base_url
            );
        }
        println!(
            "\n{:<10} private web search: a SearXNG instance in Docker or OrbStack on 127.0.0.1:{SEARXNG_PORT} \
(prints the commands; runs nothing)",
            "searxng"
        );
        println!(
            "\nApply one with: declass config preset <name> [--model <id>] [--port <n>] --confirm\n\
(--port applies to local backends and searxng)"
        );
        return Ok(0);
    };
    if name.eq_ignore_ascii_case("searxng") {
        anyhow::ensure!(model.is_none(), "--model does not apply to searxng");
        return searxng(cfg, port.unwrap_or(SEARXNG_PORT), confirm);
    }
    if let Some(f) = backends::frontier_preset(name) {
        anyhow::ensure!(
            port.is_none(),
            "--port applies to local backends; {name} is a frontier preset"
        );
        anyhow::ensure!(
            model.is_some() || !f.model.is_empty(),
            "{name} has no stable default model; use `declass setup --provider {name}` to discover one, or pass --model"
        );
        let changes = vec![
            ("frontier.base_url", Value::String(f.base_url.to_owned())),
            (
                "frontier.model",
                Value::String(model.unwrap_or(f.model).to_owned()),
            ),
            (
                "frontier.api_key_env",
                Value::String(f.api_key_env.to_owned()),
            ),
            ("frontier.dialect", Value::String(f.dialect.to_owned())),
            ("frontier.vision", Value::Boolean(f.vision)),
            ("frontier.auth", Value::String(f.auth.to_owned())),
        ];
        let code = apply_owner(cfg, &changes, confirm)?;
        if code == 0 {
            if f.auth == "chatgpt" {
                if !crate::plan_signed_in() {
                    println!(
                        "Sign in before `declass run`: declass login chatgpt (your ChatGPT plan pays for the frontier's requests)."
                    );
                }
            } else if std::env::var(f.api_key_env).map_or(true, |k| k.is_empty()) {
                println!(
                    "{} is not set in this environment; export it before `declass run` (Declass stores only the variable's name).",
                    f.api_key_env
                );
            }
        }
        return Ok(code);
    }
    let Some(p) = backends::preset(name) else {
        let names: Vec<_> = PRESETS
            .iter()
            .map(|p| p.name)
            .chain(FRONTIER_PRESETS.iter().map(|p| p.name))
            .collect();
        anyhow::bail!("unknown preset {name}; one of {}", names.join(", "));
    };
    let mut changes = vec![("local.base_url", Value::String(p.base_url(port)))];
    changes.push((
        "local.api_key_env",
        Value::String(local_key_env(p.name).unwrap_or("").into()),
    ));
    if let Some(m) = model {
        changes.push(("local.model", Value::String(m.to_owned())));
    }
    let code = apply_owner(cfg, &changes, confirm)?;
    if code == 0 && model.is_none() {
        println!(
            "local.model is still {}. Run `declass setup` to discover and choose a served model (for {}: {}).",
            cfg.value("local.model")?,
            p.label,
            p.example_model
        );
    }
    if code == 0
        && let Some(name) = local_key_env(p.name)
        && !key_present(name)
    {
        println!("{name} is not set; export the server's API key before using this backend.");
    }
    Ok(code)
}

fn local_key_env(name: &str) -> Option<&'static str> {
    match name {
        "jan" => Some("JAN_API_KEY"),
        "litellm" => Some("LITELLM_API_KEY"),
        _ => None,
    }
}

/// `declass setup --provider chatgpt`: the frontier settings for ChatGPT plan
/// usage, with the model chosen from the signed-in account's own list.
async fn chatgpt_frontier(
    cfg: &Config,
    provider: &backends::FrontierPreset,
    options: &AutoOptions,
) -> Result<Vec<(&'static str, Value)>> {
    use declass_provider::chatgpt;
    use declass_provider::client::TokenSource as _;
    let session = chatgpt::PlanSession::new(crate::chatgpt_store(), chatgpt::Issuer::openai());
    let token = session.token().await.map_err(|e| {
        anyhow::anyhow!(
            "{} (sign in with `declass login chatgpt`, then run setup again)",
            e.message
        )
    })?;
    let models = match chatgpt::list_models(&token, chatgpt::API_BASE).await {
        Ok(models) => models,
        Err(e) => {
            eprintln!(
                "ChatGPT plan model list unavailable ({}); the preset's model is used",
                e.message
            );
            Vec::new()
        }
    };
    let ids: Vec<String> = models.iter().map(|m| m.slug.clone()).collect();
    let prior = (cfg.str("frontier.auth")? == "chatgpt")
        .then(|| cfg.str("frontier.model").ok())
        .flatten();
    let preferred = prior.as_deref().unwrap_or(provider.model);
    let model = if ids.is_empty() && options.model.is_none() {
        preferred.to_owned()
    } else {
        choose_model(
            "frontier model",
            &ids,
            Some(preferred),
            options.model.as_deref(),
            options.yes,
        )?
    };
    eprintln!(
        "frontier: {} · {model} · {}",
        provider.label, provider.base_url
    );
    eprintln!(
        "your ChatGPT plan pays for the frontier's requests (usage: {})",
        chatgpt::USAGE_URL
    );
    Ok(vec![
        ("frontier.base_url", Value::String(provider.base_url.into())),
        ("frontier.model", Value::String(model.clone())),
        ("frontier.api_key_env", Value::String(String::new())),
        ("frontier.dialect", Value::String(provider.dialect.into())),
        ("frontier.vision", Value::Boolean(provider.vision)),
        ("frontier.auth", Value::String(provider.auth.into())),
    ])
}

pub(crate) fn key_present(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| !value.is_empty())
}

/// A single guided setup pass. Discovery only reads local loopback model
/// listings and the selected frontier's model listing. It never asks a model
/// to generate or puts a credential in configuration or terminal output.
pub struct AutoOptions {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub local_model: Option<String>,
    pub local_url: Option<String>,
    pub yes: bool,
}

fn choose_number(label: &str, options: &[String], recommended: usize, yes: bool) -> Result<usize> {
    anyhow::ensure!(!options.is_empty(), "no {label} choices available");
    if options.len() == 1 {
        return Ok(0);
    }
    eprintln!("{label} choices:");
    for (i, option) in options.iter().enumerate() {
        eprintln!(
            "  {}. {}{}",
            i + 1,
            option,
            if i == recommended { " (suggested)" } else { "" }
        );
    }
    if yes {
        return Ok(recommended);
    }
    if !io::stdin().is_terminal() {
        anyhow::bail!(
            "choose {label} with an explicit setup option (or use an interactive terminal)"
        );
    }
    eprint!("choose {label} [Enter for {}]: ", recommended + 1);
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let answer = line.trim();
    if answer.is_empty() {
        return Ok(recommended);
    }
    let n: usize = answer
        .parse()
        .map_err(|_| anyhow::anyhow!("enter a choice number"))?;
    anyhow::ensure!((1..=options.len()).contains(&n), "choice out of range");
    Ok(n - 1)
}

pub(crate) fn model_score(id: &str) -> i32 {
    let id = id.to_ascii_lowercase();
    let mut score = 0;
    for (word, points) in [
        ("coder", 40),
        ("code", 30),
        ("devstral", 40),
        ("instruct", 18),
        ("sonnet", 16),
        ("sol", 15),
        ("pro", 12),
        ("flash", 8),
        ("latest", 5),
        ("preview", -20),
        ("experimental", -30),
    ] {
        if id.contains(word) {
            score += points;
        }
    }
    score
}

fn suggested(ids: &[String]) -> usize {
    ids.iter()
        .enumerate()
        .max_by_key(|(_, id)| model_score(id))
        .map_or(0, |(i, _)| i)
}

fn choose_model(
    label: &str,
    ids: &[String],
    preferred: Option<&str>,
    requested: Option<&str>,
    yes: bool,
) -> Result<String> {
    if let Some(id) = requested {
        anyhow::ensure!(
            ids.is_empty() || ids.iter().any(|candidate| candidate == id),
            "{label} model {id} is not in the server's listing"
        );
        return Ok(id.to_owned());
    }
    if let Some(id) = preferred.filter(|id| ids.iter().any(|candidate| candidate == id)) {
        return Ok(id.to_owned());
    }
    anyhow::ensure!(
        !ids.is_empty(),
        "{label} listed no suitable models; pass --model explicitly"
    );
    let mut choices = ids.to_vec();
    choices.sort_by(|a, b| model_score(b).cmp(&model_score(a)).then_with(|| a.cmp(b)));
    if choices.len() > 12 {
        eprintln!(
            "showing 12 of {} {label}s; use --model for any other listed id",
            choices.len()
        );
        choices.truncate(12);
    }
    let i = choose_number(label, &choices, 0, yes)?;
    Ok(choices[i].clone())
}

/// Guided provider/model configuration. Existing explicit settings are kept
/// unless a selection is passed. Ambiguous cloud credentials always require
/// a provider choice; `--yes` never silently chooses a data recipient.
pub async fn auto(cfg: &mut Config, options: AutoOptions) -> Result<i32> {
    if cfg.list("network.local.allow")?.is_empty() {
        eprintln!("{NETWORK_HINT}");
    }
    let mut changes: Vec<(&str, Value)> = Vec::new();
    let select_frontier = options.provider.is_some()
        || options.model.is_some()
        || cfg.origin("frontier.base_url") == Some(Origin::Default);
    if select_frontier {
        let provider = if let Some(name) = options.provider.as_deref() {
            Some(backends::frontier_preset(name).ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown frontier provider {name}; run `declass config preset` for names"
                )
            })?)
        } else if cfg.origin("frontier.base_url") != Some(Origin::Default) {
            let (url, auth) = (cfg.str("frontier.base_url")?, cfg.str("frontier.auth")?);
            Some(FRONTIER_PRESETS
                .iter()
                .find(|p| p.base_url == url && p.auth == auth)
                .ok_or_else(|| anyhow::anyhow!("the configured frontier endpoint is custom; pass --provider to change it, or use `declass config set frontier.model` for that endpoint"))?)
        } else {
            let available: Vec<_> = FRONTIER_PRESETS
                .iter()
                .filter(|p| key_present(p.api_key_env))
                .collect();
            match available.as_slice() {
                [] => {
                    eprintln!(
                        "no frontier API key found in the environment; add one of the variables shown by `declass config preset`"
                    );
                    None
                }
                [only] => Some(*only),
                _ => {
                    let labels: Vec<_> = available
                        .iter()
                        .map(|p| format!("{} ({})", p.label, p.name))
                        .collect();
                    anyhow::ensure!(
                        !options.yes,
                        "several frontier credentials are present; select the data recipient with --provider"
                    );
                    Some(available[choose_number("frontier provider", &labels, 0, false)?])
                }
            }
        };
        if let Some(provider) = provider {
            if provider.auth == "chatgpt" {
                changes.extend(chatgpt_frontier(cfg, provider, &options).await?);
            } else if key_present(provider.api_key_env) {
                let dialect =
                    declass_provider::Dialect::parse(provider.dialect).ok_or_else(|| {
                        anyhow::anyhow!("unsupported dialect in {} preset", provider.name)
                    })?;
                let key = std::env::var(provider.api_key_env)?;
                let listing = backends::list_frontier_models(
                    provider.base_url,
                    dialect,
                    Some(&key),
                    Duration::from_secs(5),
                )
                .await;
                let ids = match listing.as_ref() {
                    Ok(value) => backends::agent_model_ids(value),
                    Err(error) => {
                        anyhow::ensure!(
                            error != "HTTP 401" && error != "HTTP 403",
                            "{} rejected {}: check that key before setup",
                            provider.label,
                            provider.api_key_env
                        );
                        eprintln!(
                            "{} model listing unavailable ({error}); a preset or explicit model is required",
                            provider.label
                        );
                        Vec::new()
                    }
                };
                let prior = (cfg.str("frontier.base_url")? == provider.base_url)
                    .then(|| cfg.str("frontier.model").ok())
                    .flatten();
                let preferred = prior
                    .as_deref()
                    .or((!provider.model.is_empty()).then_some(provider.model));
                let model = if ids.is_empty() && options.model.is_none() {
                    anyhow::ensure!(
                        preferred.is_some(),
                        "{} has no fallback model; pass --model after checking the provider's catalog",
                        provider.name
                    );
                    preferred.unwrap().to_owned()
                } else {
                    choose_model(
                        "frontier model",
                        &ids,
                        preferred,
                        options.model.as_deref(),
                        options.yes,
                    )?
                };
                let vision = listing
                    .as_ref()
                    .ok()
                    .and_then(|value| backends::model_vision_capability(value, &model))
                    .unwrap_or(model == provider.model && provider.vision);
                eprintln!(
                    "frontier: {} · {model} · {}",
                    provider.label, provider.base_url
                );
                changes.extend([
                    ("frontier.base_url", Value::String(provider.base_url.into())),
                    ("frontier.model", Value::String(model.clone())),
                    (
                        "frontier.api_key_env",
                        Value::String(provider.api_key_env.into()),
                    ),
                    ("frontier.dialect", Value::String(provider.dialect.into())),
                    ("frontier.vision", Value::Boolean(vision)),
                    ("frontier.auth", Value::String(provider.auth.into())),
                ]);
            } else if options.provider.is_some() || options.model.is_some() {
                anyhow::bail!(
                    "{} is not set; export the provider's API key before setup",
                    provider.api_key_env
                );
            }
        }
    }

    if let Some(url) = options.local_url.as_deref() {
        let endpoint = declass_provider::endpoint::ApprovedEndpoint::new(
            url,
            &declass_provider::Role::Local {
                allowlist: cfg.list("local.allowlist")?,
                allow_plaintext: cfg.bool("local.allow_plaintext")?,
            },
        )
        .map_err(|e| anyhow::anyhow!(e.message))?;
        let same = crate::credentials::same_endpoint(&cfg.str("local.base_url")?, url);
        let key_env = if same {
            cfg.str("local.api_key_env")?
        } else {
            String::new()
        };
        let key = if same {
            crate::credentials::listing_key(cfg, "local")?
        } else {
            None
        };
        let listing = backends::list_models(&endpoint, key.as_deref(), Duration::from_secs(5))
            .await
            .map_err(anyhow::Error::msg)?;
        let ids = backends::agent_model_ids(&listing);
        let preferred = if same {
            cfg.str("local.model").ok()
        } else {
            None
        };
        let model = choose_model(
            "local model",
            &ids,
            preferred.as_deref(),
            options.local_model.as_deref(),
            options.yes,
        )?;
        changes.extend([
            ("local.base_url", Value::String(url.into())),
            ("local.model", Value::String(model)),
        ]);
        if !same || !cfg.bool("local.api_key_saved")? {
            changes.push(("local.api_key_env", Value::String(key_env)));
        }
    } else if cfg.origin("local.base_url") != Some(Origin::Default)
        && let Some(model) = options.local_model.as_deref()
    {
        let url = cfg.str("local.base_url")?;
        let endpoint = declass_provider::endpoint::ApprovedEndpoint::new(
            &url,
            &declass_provider::Role::Local {
                allowlist: cfg.list("local.allowlist")?,
                allow_plaintext: cfg.bool("local.allow_plaintext")?,
            },
        )
        .map_err(|e| anyhow::anyhow!(e.message))?;
        let key = crate::credentials::listing_key(cfg, "local")?;
        let listing = backends::list_models(&endpoint, key.as_deref(), Duration::from_secs(5))
            .await
            .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            backends::agent_model_ids(&listing)
                .iter()
                .any(|id| id == model),
            "{model} is not listed by the configured local endpoint {url}"
        );
        changes.push(("local.model", Value::String(model.into())));
    } else if cfg.origin("local.base_url") == Some(Origin::Default) {
        let found = discover_servers().await;
        for hint in idle_hints(&found.idle) {
            eprintln!("local: {hint}");
        }
        let servers = found.servers;
        let serving: Vec<_> = servers.iter().filter(|s| !s.models.is_empty()).collect();
        if let Some(guarded) = servers.iter().find(|s| s.needs_key)
            && serving.is_empty()
        {
            eprintln!(
                "local: {} answered but needs an API key; run `declass setup` in a terminal to give it one",
                guarded.base_url
            );
        } else if serving.is_empty() {
            eprintln!(
                "local: no model server found on loopback; start one ({SERVERS}), then rerun setup"
            );
        } else {
            let choices: Vec<(String, &Server, &str)> = serving
                .iter()
                .flat_map(|server| {
                    server.models.iter().map(|model| {
                        (
                            format!("{model} at {}", server.base_url),
                            *server,
                            model.as_str(),
                        )
                    })
                })
                .filter(|(_, _, model)| {
                    options
                        .local_model
                        .as_deref()
                        .is_none_or(|want| want == *model)
                })
                .collect();
            anyhow::ensure!(
                !choices.is_empty(),
                "the requested local model is not listed by a discovered server"
            );
            let labels: Vec<String> = choices.iter().map(|(label, _, _)| label.clone()).collect();
            let preferred = cfg.str("local.model").ok();
            let index = if let Some(want) = preferred.as_deref()
                && let [only] = choices
                    .iter()
                    .enumerate()
                    .filter(|(_, (_, _, model))| *model == want)
                    .collect::<Vec<_>>()
                    .as_slice()
            {
                only.0
            } else {
                let ranked: Vec<String> = choices
                    .iter()
                    .map(|(_, _, model)| (*model).to_owned())
                    .collect();
                choose_number("local model", &labels, suggested(&ranked), options.yes)?
            };
            let (_, server, model) = &choices[index];
            eprintln!("local: {model} · {}", server.base_url);
            changes.extend([
                ("local.base_url", Value::String(server.base_url.clone())),
                ("local.model", Value::String((*model).to_owned())),
                (
                    "local.api_key_env",
                    Value::String(server.api_key_env.unwrap_or("").into()),
                ),
            ]);
        }
    }
    if changes.is_empty() {
        // Nothing found and nothing configured is not a setup that succeeded.
        let frontier = !crate::overrides::top_clearance_required(cfg)?;
        if needs_first_run(cfg, frontier, cfg.bool("local.enabled")?)? {
            eprintln!(
                "Declass is not set up yet: export a provider's API key (`declass config preset` \
lists the variables) or start a local model server, then run `declass setup` again; in a terminal, \
`declass setup` also takes a pasted key or a server's address"
            );
            return Ok(1);
        }
        eprintln!(
            "no settings to change; `declass doctor --online` checks the current configuration"
        );
        return Ok(0);
    }
    eprintln!("\nproposed owner settings:");
    for (name, value) in &changes {
        eprintln!("  {name} = {value}");
    }
    if !options.yes {
        if !io::stdin().is_terminal() {
            eprintln!(
                "run `declass setup --yes` to apply this exact discovery (or pass --provider/--model to select)"
            );
            return Ok(2);
        }
        eprint!("Apply these settings? [y/N] ");
        io::stderr().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        if !matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Ok(2);
        }
    }
    let code = apply_owner(cfg, &changes, true)?;
    if code == 0 {
        eprintln!(
            "setup saved; run `declass doctor --online` to check model listings, context, cache and configured vision"
        );
    }
    Ok(code)
}

/// Whether a new interactive session would start without what its mode
/// needs: the configured frontier's key (`frontier`), or a saved local model
/// (`local`; without one every run probes loopback and stops when it finds
/// none or several). `declass` then runs [`first_run`] before the session.
pub fn needs_first_run(cfg: &Config, frontier: bool, local: bool) -> Result<bool> {
    Ok(!missing(cfg, frontier, local)?.is_empty())
}

/// What a session that needs the frontier (`frontier`) and a local model
/// (`local`) still lacks, in words for the operator; empty when nothing is
/// missing (see [`needs_first_run`]).
pub(crate) fn missing(cfg: &Config, frontier: bool, local: bool) -> Result<Vec<String>> {
    let mut out = Vec::new();
    if frontier {
        if cfg.str("frontier.base_url")?.is_empty() || cfg.str("frontier.model")?.is_empty() {
            out.push("no cloud model is chosen".to_owned());
        } else if let Some(problem) = credential_problem(cfg)? {
            out.push(problem);
        }
    }
    if local && !local_chosen(cfg)? {
        out.push("no local model is chosen".to_owned());
    } else if local && let Err(e) = crate::credentials::listing_key(cfg, "local") {
        out.push(e.to_string());
    }
    Ok(out)
}

/// What keeps the configured frontier's credential from being used, said the
/// way the operator fixes it: the ChatGPT plan is not signed in, the key
/// `declass setup` saved is gone, or the key variable is not set here.
fn credential_problem(cfg: &Config) -> Result<Option<String>> {
    if crate::chatgpt_plan(cfg)? {
        return Ok((!crate::plan_signed_in()).then(|| {
            "the cloud model is paid for with your ChatGPT plan, and Declass is not signed in to \
it: run `declass login chatgpt`"
                .to_owned()
        }));
    }
    if let Err(e) = crate::credentials::listing_key(cfg, "frontier") {
        return Ok(Some(e.to_string()));
    }
    if cfg.bool("frontier.api_key_saved")? {
        return Ok(None);
    }
    let key_env = cfg.str("frontier.api_key_env")?;
    Ok((!key_env.is_empty() && !key_present(&key_env)).then(|| {
        format!(
            "{key_env} is not set in this environment, and the cloud model's requests need it: \
export it (Declass keeps only the variable's name), or run `declass setup` to give the key"
        )
    }))
}

/// Refuses a new run or session in a mode with a frontier when none can be
/// used, before anything is probed or recorded: no cloud model is set up, or
/// its credential is missing. `url` and `model` are the command line's
/// `--frontier-url` and `--frontier-model`; an override must match the recipient
/// selected by the owner when a credential is configured.
pub fn require_frontier(cfg: &Config, url: Option<&str>, model: Option<&str>) -> Result<()> {
    let url = url.map_or_else(|| cfg.str("frontier.base_url"), |u| Ok(u.to_owned()))?;
    let model = model.map_or_else(|| cfg.str("frontier.model"), |m| Ok(m.to_owned()))?;
    anyhow::ensure!(
        !url.is_empty() && !model.is_empty(),
        "{}; `--mode local-only` uses only your local model",
        crate::NO_FRONTIER
    );
    crate::credentials::check_frontier(cfg, &url)?;
    match credential_problem(cfg)? {
        Some(problem) => anyhow::bail!(problem),
        None => Ok(()),
    }
}

/// The owner chose a local model (there is no default).
pub fn local_chosen(cfg: &Config) -> Result<bool> {
    Ok(!cfg.str("local.base_url")?.is_empty() && !cfg.str("local.model")?.is_empty())
}

/// The local servers setup and bootstrap look for, as advice names them.
const SERVERS: &str = "Ollama, LM Studio, llama.cpp, vLLM, SGLang, oMLX, MLX, Jan, KoboldCpp, LocalAI, LMDeploy, \
Docker Model Runner, Lemonade, exo or LiteLLM";

/// The host port of the local SearXNG the `searxng` preset sets up.
pub const SEARXNG_PORT: u16 = 8888;

/// SearXNG's settings for Declass: its defaults, plus the JSON format that
/// `web_search` reads and no rate limiter (one user, on loopback).
fn searxng_settings(secret: &str) -> String {
    format!(
        "# SearXNG settings written by `declass config preset searxng`: SearXNG's defaults, plus the\n\
# JSON format Declass's web_search reads. The container mounts this folder at /etc/searxng.\n\
use_default_settings: true\n\
server:\n  secret_key: \"{secret}\"\n  limiter: false\n  image_proxy: false\n\
search:\n  formats:\n    - html\n    - json\n"
    )
}

/// `declass config preset searxng`: points `web_search` at a SearXNG instance
/// on `127.0.0.1:<port>` (through the audited owner-config path), writes its
/// settings next to the owner config when there are none, and prints the
/// command that starts it. Starting containers is left to the operator.
fn searxng(cfg: &mut Config, port: u16, confirm: bool) -> Result<i32> {
    let url = format!("http://127.0.0.1:{port}");
    let changes = [
        ("web.search.backend", Value::String("searxng".into())),
        ("web.search.searxng_url", Value::String(url.clone())),
    ];
    let code = apply_owner(cfg, &changes, confirm)?;
    if code != 0 {
        return Ok(code);
    }
    let dir = cfg
        .owner_path
        .parent()
        .map_or_else(
            || std::path::PathBuf::from("."),
            std::path::Path::to_path_buf,
        )
        .join("searxng");
    let settings = dir.join("settings.yml");
    if settings.exists() {
        println!("kept {} (not overwritten)", settings.display());
    } else {
        std::fs::create_dir_all(&dir)?;
        let secret = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        std::fs::write(&settings, searxng_settings(&secret))?;
        println!("wrote {} (JSON format on)", settings.display());
    }
    println!(
        "\nDeclass does not start containers. Start SearXNG yourself (Docker or OrbStack), \
listening on loopback only:\n\n  docker run -d --name declass-searxng --restart unless-stopped \\\n    \
-p 127.0.0.1:{port}:8080 \\\n    -v \"{}:/etc/searxng\" \\\n    docker.io/searxng/searxng:latest\n\n\
Then check it answers: declass doctor --online\n\
Queries go from your machine to the search engines SearXNG is set up with, without an account \
or key; stop it with: docker rm -f declass-searxng",
        dir.display()
    );
    Ok(0)
}

/// The local endpoint chosen for one run when the owner configured none.
pub struct Bootstrap {
    pub base_url: String,
    pub model: String,
    pub api_key_env: Option<String>,
}

/// The local model servers on this machine: those on [`bootstrap_ports`],
/// and, unless `DECLASS_LOCAL_PORTS` names the ports, those on the ports the
/// local runtimes running here listen on, with the runtimes that run but
/// serve nowhere.
pub(crate) async fn discover_servers() -> backends::Discovery {
    let timeout = Duration::from_millis(1500);
    if std::env::var_os("DECLASS_LOCAL_PORTS").is_some() {
        return backends::Discovery {
            servers: backends::discover_loopback(&bootstrap_ports(), timeout).await,
            idle: Vec::new(),
        };
    }
    backends::discover_local(&bootstrap_ports(), timeout).await
}

/// One line per runtime that runs without serving: how to start it.
pub(crate) fn idle_hints(idle: &[&str]) -> Vec<String> {
    idle.iter()
        .map(|label| {
            format!(
                "{label} is running, but its server is not answering: {}.",
                declass_provider::runtimes::start_hint(label)
            )
        })
        .collect()
}

/// Loopback ports bootstrap probes: `DECLASS_LOCAL_PORTS` (comma-separated) or the preset ports.
pub fn bootstrap_ports() -> Vec<u16> {
    std::env::var("DECLASS_LOCAL_PORTS")
        .ok()
        .map(|v| v.split(',').filter_map(|p| p.trim().parse().ok()).collect())
        .unwrap_or_else(backends::loopback_ports)
}

fn describe(s: &Server) -> String {
    format!(
        "{} at {}: {}",
        s.backend.unwrap_or("OpenAI-compatible server"),
        s.base_url,
        if s.needs_key {
            "needs an API key (`declass setup` asks for it)".to_owned()
        } else if s.models.is_empty() {
            "no models listed".to_owned()
        } else {
            s.models.join(", ")
        }
    )
}

fn set_commands(base_url: &str, model: &str, key_env: Option<&str>) -> String {
    let shell = |value: &str| format!("'{}'", value.replace('\'', "'\\''"));
    let base = shell(&Value::String(base_url.to_owned()).to_string());
    let model = shell(&Value::String(model.to_owned()).to_string());
    let key_line = key_env.map_or_else(String::new, |name| {
        format!(
            "\n  declass config set local.api_key_env {}",
            shell(&Value::String(name.to_owned()).to_string())
        )
    });
    format!(
        "  declass config set local.base_url {base} --confirm\n  declass config set local.model {model}{key_line}"
    )
}

pub(crate) const NETWORK_HINT: &str = "Outbound connections require owner grants before discovery. For example, run `declass config set network.local.allow '[\"127.0.0.1:11434\"]' --confirm` for local Ollama. Grant cloud hosts separately in network.frontier.allow.";

/// When the owner has not configured a local endpoint, looks for a server on
/// loopback. Returns `Ok(None)` when configuration applies, `Ok(Some(..))` to
/// use a single unambiguous server for this run, or `Err(code)` after printing
/// the commands that would configure one. Never writes configuration.
pub async fn bootstrap(cfg: &Config) -> Result<Option<Bootstrap>, i32> {
    if cfg.origin("local.base_url") != Some(Origin::Default) {
        return Ok(None);
    }
    if cfg.list("network.local.allow").is_ok_and(|l| l.is_empty()) {
        eprintln!("{NETWORK_HINT}");
    }
    let ports = bootstrap_ports();
    let list: Vec<String> = ports.iter().map(u16::to_string).collect();
    eprintln!(
        "no local model endpoint is configured; looking for a local server on 127.0.0.1 port(s) {}{}",
        list.join(", "),
        if std::env::var_os("DECLASS_LOCAL_PORTS").is_some() {
            ""
        } else {
            " and the ports local model runtimes listen on"
        }
    );
    let found = discover_servers().await;
    let servers = found.servers;
    for s in &servers {
        eprintln!("  found {}", describe(s));
    }
    for hint in idle_hints(&found.idle) {
        eprintln!("  {hint}");
    }
    let preferred = cfg.str("local.model").ok();
    match backends::pick(&servers, preferred.as_deref()) {
        Pick::One { server, model } => {
            eprintln!(
                "using {model} at {} for this run only (configuration unchanged). To keep it:\n{}",
                server.base_url,
                set_commands(&server.base_url, &model, server.api_key_env)
            );
            Ok(Some(Bootstrap {
                base_url: server.base_url.clone(),
                model,
                api_key_env: server.api_key_env.map(str::to_owned),
            }))
        }
        Pick::Ambiguous => {
            eprintln!("\nmore than one local model is available; choose one:");
            for s in servers.iter().filter(|s| !s.models.is_empty()) {
                for m in &s.models {
                    eprintln!("{}\n", set_commands(&s.base_url, m, s.api_key_env));
                }
            }
            Err(2)
        }
        Pick::Nothing => {
            eprintln!(
                "\nno local model server answered. Start one ({SERVERS}), then choose its model with \
`declass setup`, or point Declass at yours:\n  declass config preset            # list backends and their default ports\n  \
declass config preset <name> --model <id> --confirm\n  declass config set local.base_url '\"http://127.0.0.1:<port>/v1\"' --confirm"
            );
            Err(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_choice_prefers_a_live_default_and_rejects_a_typo() {
        let ids = vec!["other".to_owned(), "gpt-6.1-sol".to_owned()];
        assert_eq!(
            choose_model("frontier", &ids, Some("gpt-6.1-sol"), None, true).unwrap(),
            "gpt-6.1-sol"
        );
        assert!(choose_model("frontier", &ids, None, Some("gpt-6.1-s0l"), true).is_err());
    }

    #[test]
    fn first_run_is_needed_until_the_key_and_a_local_model_are_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let owner = dir.path().join("owner.toml");
        // Nothing chosen: there is no default frontier or local model.
        std::fs::write(&owner, "").unwrap();
        let cfg = Config::load(&owner, None).unwrap();
        assert!(needs_first_run(&cfg, true, false).unwrap());
        assert!(needs_first_run(&cfg, false, true).unwrap());
        // What is missing, in words (an editor shows them: `declass acp`).
        assert_eq!(
            missing(&cfg, true, true).unwrap(),
            ["no cloud model is chosen", "no local model is chosen"]
        );
        assert!(missing(&cfg, false, false).unwrap().is_empty());
        // A chosen frontier whose key variable no environment sets.
        std::fs::write(
            &owner,
            "[frontier]\nbase_url = \"https://api.example/v1\"\nmodel = \"m\"\napi_key_env = \"DECLASS_FIRST_RUN_TEST_UNSET_KEY\"\n",
        )
        .unwrap();
        let cfg = Config::load(&owner, None).unwrap();
        assert!(needs_first_run(&cfg, true, false).unwrap());
        let said = missing(&cfg, true, false).unwrap();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("DECLASS_FIRST_RUN_TEST_UNSET_KEY is not set in this environment"),
            "{said:?}"
        );
        // Top clearance needs no frontier key; passthrough no local model.
        std::fs::write(
            &owner,
            "[frontier]\nbase_url = \"https://api.example/v1\"\nmodel = \"m\"\napi_key_env = \"DECLASS_FIRST_RUN_TEST_UNSET_KEY\"\n\
             [local]\nbase_url = \"http://127.0.0.1:11434/v1\"\nmodel = \"m\"\n",
        )
        .unwrap();
        let cfg = Config::load(&owner, None).unwrap();
        assert!(!needs_first_run(&cfg, false, true).unwrap());
        assert!(needs_first_run(&cfg, true, true).unwrap());
        // `PATH` is set wherever tests run: a present key and a saved local model.
        std::fs::write(
            &owner,
            "[frontier]\nbase_url = \"https://api.example/v1\"\nmodel = \"m\"\napi_key_env = \"PATH\"\n\
             [local]\nbase_url = \"http://127.0.0.1:11434/v1\"\nmodel = \"m\"\n",
        )
        .unwrap();
        let cfg = Config::load(&owner, None).unwrap();
        assert!(!needs_first_run(&cfg, true, true).unwrap());
    }

    #[test]
    fn setup_does_not_guess_an_unknown_model_when_listing_fails() {
        assert!(choose_model("frontier", &[], None, None, true).is_err());
        assert_eq!(
            choose_model("frontier", &[], None, Some("explicit"), true).unwrap(),
            "explicit"
        );
        assert_eq!(local_key_env("jan"), Some("JAN_API_KEY"));
    }

    #[test]
    fn model_scores_rank_the_names_setup_offers() {
        // "coder" also contains "code": both count.
        assert_eq!(model_score("gpt-6.1-coder"), 70);
        assert_eq!(model_score("Sonnet-PREVIEW"), -4);
        assert_eq!(model_score("flash-latest"), 13);
        assert_eq!(model_score("qwen4-35b-a3b"), 0);
        assert_eq!(model_score("experimental-devstral"), 10);
        let ids = vec![
            "plain".to_owned(),
            "claude-sonnet-4".to_owned(),
            "gpt-6.1-coder".to_owned(),
        ];
        assert_eq!(suggested(&ids), 2);
        assert_eq!(suggested(&[]), 0);
    }

    #[test]
    fn small_helpers_format_what_setup_prints() {
        // Environment presence, without touching the environment.
        assert!(key_present("PATH"));
        assert!(!key_present("DECLASS_SETUP_TEST_DEFINITELY_UNSET"));
        // SearXNG settings carry the secret and the JSON format.
        let s = searxng_settings("s3cret");
        assert!(s.contains("secret_key: \"s3cret\""), "{s}");
        assert!(s.contains("- json"), "{s}");
        assert!(s.contains("limiter: false"), "{s}");
        // Idle runtimes get their start hint.
        let hints = idle_hints(&["ollama", "lm-studio"]);
        assert_eq!(hints.len(), 2);
        for h in &hints {
            assert!(
                h.contains("is running, but its server is not answering"),
                "{h}"
            );
        }
        // Preset ports: the environment or the defaults, never empty.
        assert!(!bootstrap_ports().is_empty());
        // describe() names backend, URL and what it serves.
        let server = Server {
            base_url: "http://127.0.0.1:11434/v1".into(),
            backend: Some("Ollama"),
            models: vec!["qwen3".into(), "llama3".into()],
            api_key_env: None,
            needs_key: false,
        };
        assert_eq!(
            describe(&server),
            "Ollama at http://127.0.0.1:11434/v1: qwen3, llama3"
        );
        let keyed = Server {
            needs_key: true,
            ..server.clone()
        };
        assert!(
            describe(&keyed).ends_with("needs an API key (`declass setup` asks for it)"),
            "{}",
            describe(&keyed)
        );
        let bare = Server {
            backend: None,
            models: vec![],
            ..server
        };
        assert_eq!(
            describe(&bare),
            "OpenAI-compatible server at http://127.0.0.1:11434/v1: no models listed"
        );
        // The commands setup prints quote their values as JSON strings.
        let c = set_commands("http://127.0.0.1:11434/v1", "qwen3", Some("MY_KEY"));
        assert!(
            c.contains(
                "declass config set local.base_url '\"http://127.0.0.1:11434/v1\"' --confirm"
            ),
            "{c}"
        );
        assert!(
            c.contains("declass config set local.model '\"qwen3\"'"),
            "{c}"
        );
        assert!(
            c.contains("declass config set local.api_key_env '\"MY_KEY\"'"),
            "{c}"
        );
        let c = set_commands("http://a'b", "m", None);
        assert!(!c.contains("api_key_env"), "{c}");
        // A single quote inside a value is shell-escaped.
        assert!(c.contains(r"a'\''b"), "{c}");
    }

    #[test]
    fn a_frontier_run_is_refused_before_anything_is_probed() {
        let dir = tempfile::tempdir().unwrap();
        let owner = dir.path().join("owner.toml");
        std::fs::write(&owner, "").unwrap();
        let cfg = Config::load(&owner, None).unwrap();
        // Nothing chosen: no local model, and a frontier run is refused.
        assert!(!local_chosen(&cfg).unwrap());
        let e = require_frontier(&cfg, None, None).unwrap_err().to_string();
        assert!(e.contains("--mode local-only"), "{e}");
        // A local endpoint makes local_chosen true.
        std::fs::write(
            &owner,
            "[local]\nbase_url = \"http://127.0.0.1:11434/v1\"\nmodel = \"m\"\n",
        )
        .unwrap();
        let cfg = Config::load(&owner, None).unwrap();
        assert!(local_chosen(&cfg).unwrap());
    }
}
