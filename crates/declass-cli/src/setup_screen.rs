// SPDX-License-Identifier: GPL-3.0-or-later
//! The setup screen's backend ([`declass_tui::setup`]): what it finds, the
//! models it lists, the ChatGPT sign-in, and saving through the audited
//! owner-config path. Nothing here prints: the screen owns the terminal.

use crate::config_audit_path;
use crate::setup::{key_present, model_score};
use anyhow::Result;
use declass_boundary::audit::settings;
use declass_config::Config;
use declass_provider::backends::{self, FRONTIER_PRESETS};
use declass_provider::endpoint::{ApprovedEndpoint, is_loopback_host};
use declass_provider::{Dialect, Role};
use declass_tui::setup::{
    CloudProvider, Found, KeySource, LocalChoice, LocalServer, Outcome, Plan, SetupBackend, UrlInfo,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use toml::Value;

struct Backend {
    cfg: Mutex<Config>,
    runtime: tokio::runtime::Handle,
    /// Each provider's model listing, for its models' vision capability.
    listings: Mutex<HashMap<String, serde_json::Value>>,
}

/// Runs the setup screen on this terminal. The configuration is saved (by the
/// screen, after its review) or left untouched. `session_follows`: the first
/// `declass` starts a session once setup is saved; `declass setup` ends there.
pub async fn run(cfg: Config, session_follows: bool) -> Result<Outcome> {
    let backend = Arc::new(Backend {
        cfg: Mutex::new(cfg),
        runtime: tokio::runtime::Handle::current(),
        listings: Mutex::default(),
    });
    Ok(
        tokio::task::spawn_blocking(move || declass_tui::setup::run(backend, session_follows))
            .await??,
    )
}

/// The owner's own config requires top clearance, as setup saves it when no
/// cloud model is chosen. A project's or a policy's requirement is theirs:
/// setup never lifts it.
fn owner_requires_top(cfg: &Config) -> bool {
    cfg.str("clearance.required").is_ok_and(|v| v == "top")
        && cfg.origin("clearance.required") == Some(declass_config::Origin::Owner)
}

/// `~/…` for a path under the home directory.
fn shown(path: &std::path::Path) -> String {
    match std::env::var_os("HOME").map(std::path::PathBuf::from) {
        Some(home) if path.starts_with(&home) => {
            format!("~/{}", path.strip_prefix(&home).unwrap_or(path).display())
        }
        _ => path.display().to_string(),
    }
}

/// `ids` with `first` (when listed) first, then by suitability.
fn ranked(mut ids: Vec<String>, first: Option<&str>) -> Vec<String> {
    ids.sort_by(|a, b| {
        let lead = |id: &String| Some(id.as_str()) == first;
        lead(b)
            .cmp(&lead(a))
            .then(model_score(b).cmp(&model_score(a)))
            .then(a.cmp(b))
    });
    ids.dedup();
    ids
}

impl SetupBackend for Backend {
    fn scan(&self) -> Found {
        let signed_in = crate::plan_signed_in();
        let providers = FRONTIER_PRESETS
            .iter()
            .map(|p| {
                let plan = p.auth == "chatgpt";
                CloudProvider {
                    name: p.name.into(),
                    label: p.label.into(),
                    key_env: if plan {
                        String::new()
                    } else {
                        p.api_key_env.into()
                    },
                    key_found: !plan && key_present(p.api_key_env),
                    plan,
                    signed_in: plan && signed_in,
                    default_model: p.model.into(),
                    host: url::Url::parse(p.base_url)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_owned))
                        .unwrap_or_default(),
                }
            })
            .collect();
        let discovery = self.runtime.block_on(crate::setup::discover_servers());
        let idle = crate::setup::idle_hints(&discovery.idle);
        let servers = discovery
            .servers
            .into_iter()
            .map(|s| LocalServer {
                base_url: s.base_url,
                backend: s.backend.unwrap_or("OpenAI-compatible server").into(),
                models: ranked(s.models, None),
                api_key_env: s.api_key_env.map(str::to_owned),
                needs_key: s.needs_key,
            })
            .collect();
        let mut warnings = Vec::new();
        if let Err(e) = declass_sandbox::detect() {
            warnings.push(format!(
                "The command sandbox is unavailable ({e}); on Linux, install bubblewrap."
            ));
        }
        let cfg = self.cfg.lock().unwrap();
        if cfg.list("network.local.allow").is_ok_and(|l| l.is_empty()) {
            warnings.push(crate::setup::NETWORK_HINT.into());
        }
        Found {
            providers,
            servers,
            config_path: shown(&cfg.owner_path),
            warnings,
            idle,
            owner_requires_top: owner_requires_top(&cfg),
        }
    }

    fn cloud_models(&self, provider: &str, key: Option<&KeySource>) -> Result<Vec<String>, String> {
        let p = backends::frontier_preset(provider).ok_or("unknown provider")?;
        if p.auth == "chatgpt" {
            use declass_provider::chatgpt;
            use declass_provider::client::TokenSource as _;
            return self.runtime.block_on(async {
                let session =
                    chatgpt::PlanSession::new(crate::chatgpt_store(), chatgpt::Issuer::openai());
                let token = session.token().await.map_err(|e| e.message)?;
                let models = chatgpt::list_models(&token, chatgpt::API_BASE)
                    .await
                    .map_err(|e| e.message)?;
                Ok(ranked(
                    models.into_iter().map(|m| m.slug).collect(),
                    Some(p.model),
                ))
            });
        }
        let key = key_value(key, p.api_key_env)?;
        let dialect = Dialect::parse(p.dialect).ok_or("unsupported dialect")?;
        let listing = self
            .runtime
            .block_on(backends::list_frontier_models(
                p.base_url,
                dialect,
                Some(&key),
                Duration::from_secs(8),
            ))
            .map_err(|e| match e.as_str() {
                "HTTP 401" | "HTTP 403" => format!("{} rejected the key ({e})", p.label),
                _ => e,
            })?;
        let ids = backends::agent_model_ids(&listing);
        self.listings.lock().unwrap().insert(p.name.into(), listing);
        Ok(ranked(ids, Some(p.model)))
    }

    fn sign_in(&self, show: Box<dyn Fn(String) + Send>) -> Result<String, String> {
        use declass_provider::chatgpt;
        self.runtime.block_on(async {
            let store = crate::chatgpt_store();
            let pending = chatgpt::begin(&store, &chatgpt::Issuer::openai())
                .await
                .map_err(|e| format!("{e:#}"))?;
            show(pending.display_url().to_string());
            crate::login::open_browser(pending.url());
            let signed = pending
                .finish(crate::login::SIGN_IN_WAIT)
                .await
                .map_err(|e| format!("{e:#}"))?;
            if !signed.account.plan_enabled() {
                return Err(
                    "plan use isn't enabled for Declass; sign in again and allow it".into(),
                );
            }
            Ok(signed
                .account
                .email
                .clone()
                .unwrap_or_else(|| signed.account.subject.clone()))
        })
    }

    fn check_url(&self, url: &str) -> Result<UrlInfo, String> {
        let parsed = url::Url::parse(url).map_err(|e| format!("{url} is not an address: {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err("use an http:// or https:// address".into());
        }
        let host = parsed.host_str().ok_or("the address names no host")?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        Ok(UrlInfo {
            host_port: format!("{host}:{port}"),
            loopback: is_loopback_host(host),
            plaintext: parsed.scheme() == "http",
        })
    }

    fn local_models(&self, choice: &LocalChoice) -> Result<Vec<String>, String> {
        let (mut allowlist, allow_plaintext) = {
            let cfg = self.cfg.lock().unwrap();
            (
                cfg.list("local.allowlist").map_err(|e| e.to_string())?,
                cfg.bool("local.allow_plaintext")
                    .map_err(|e| e.to_string())?,
            )
        };
        allowlist.extend(choice.allow_host.clone());
        let endpoint = ApprovedEndpoint::new(
            &choice.base_url,
            &Role::Local {
                allowlist,
                allow_plaintext: allow_plaintext || choice.plaintext,
            },
        )
        .map_err(|e| e.message)?;
        let key = match &choice.key {
            Some(k) => Some(key_value(Some(k), "")?),
            None => None,
        };
        let listing = self.runtime.block_on(backends::list_models(
            &endpoint,
            key.as_deref(),
            Duration::from_secs(8),
        ))?;
        Ok(ranked(backends::agent_model_ids(&listing), None))
    }

    fn save(&self, plan: &Plan) -> Result<Vec<String>, String> {
        let mut cfg = self.cfg.lock().unwrap();
        save_plan(
            &mut cfg,
            plan,
            &self.listings.lock().unwrap(),
            &config_audit_path(),
        )
        .map_err(|e| format!("{e:#}"))
    }
}

/// Only the final atomic owner file replacement selects the new slots. No
/// stage overwrites an active key or puts its contents in config or audit.
fn save_plan(
    cfg: &mut Config,
    plan: &Plan,
    listings: &HashMap<String, serde_json::Value>,
    audit: &std::path::Path,
) -> Result<Vec<String>> {
    let mut changes = changes(cfg, plan, listings)?;
    let mut staged = Vec::new();
    for (role, slot_key, url_key, key) in [
        (
            "frontier",
            "frontier.api_key_slot",
            "frontier.base_url",
            plan.cloud.as_ref().and_then(|c| c.key.as_ref()),
        ),
        (
            "local",
            "local.api_key_slot",
            "local.base_url",
            plan.local.as_ref().and_then(|c| c.key.as_ref()),
        ),
    ] {
        if let Some(KeySource::Pasted(secret)) = key {
            let url = changes
                .iter()
                .find(|(k, _)| *k == url_key)
                .and_then(|(_, v)| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("missing {role} endpoint"))?;
            let slot = uuid::Uuid::new_v4().simple().to_string();
            let path = crate::credentials::slot_path(&cfg.owner_path, role, url, &slot)?;
            let key = secret.expose().trim();
            anyhow::ensure!(
                !key.is_empty() && key.len() <= 65536,
                "invalid {role} key length"
            );
            staged.push((path, key));
            changes.push((slot_key, Value::String(slot)));
        }
    }
    let mut written = Vec::new();
    let published = settings::commit(cfg, audit, &changes, true, || {
        for (path, key) in &staged {
            for dir in path
                .ancestors()
                .skip(1)
                .take(3)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
            {
                declass_fs::private::ensure_private_dir(dir).map_err(|e| e.to_string())?;
            }
            declass_fs::private::write_private(path, key.as_bytes()).map_err(|e| e.to_string())?;
            written.push(path);
        }
        Ok(())
    });
    let published = published.map_err(|e| {
        for path in written {
            let _ = std::fs::remove_file(path);
        }
        anyhow::anyhow!(e)
    })?;
    let mut lines = published
        .changes
        .into_iter()
        .filter(|c| !c.key.ends_with(".api_key_slot"))
        .map(|c| format!("{} = {}", c.key, c.new))
        .collect::<Vec<_>>();
    if let Some(warning) = published.warning {
        lines.insert(0, warning);
    }
    Ok(lines)
}

/// The key itself: a pasted one, the variable `$NAME` names, or (none given)
/// the provider's own variable `fallback`.
fn key_value(key: Option<&KeySource>, fallback: &str) -> Result<String, String> {
    match key {
        Some(KeySource::Pasted(secret)) => Ok(secret.expose().trim().to_owned()),
        Some(KeySource::Env(name)) => {
            std::env::var(name).map_err(|_| format!("${name} is not set"))
        }
        None => std::env::var(fallback).map_err(|_| format!("${fallback} is not set")),
    }
}

/// The owner settings that carry out `plan`.
fn changes(
    cfg: &Config,
    plan: &Plan,
    listings: &HashMap<String, serde_json::Value>,
) -> Result<Vec<(&'static str, Value)>> {
    let mut out: Vec<(&'static str, Value)> = Vec::new();
    let text = |s: &str| Value::String(s.to_owned());
    match &plan.cloud {
        Some(choice) => {
            let p = backends::frontier_preset(&choice.provider)
                .ok_or_else(|| anyhow::anyhow!("unknown provider {}", choice.provider))?;
            let vision = listings
                .get(p.name)
                .and_then(|l| backends::model_vision_capability(l, &choice.model))
                .unwrap_or(choice.model == p.model && p.vision);
            let (key_env, saved) = match (&choice.key, p.auth) {
                (_, "chatgpt") => (String::new(), false),
                (Some(KeySource::Pasted(_)), _) => (String::new(), true),
                (Some(KeySource::Env(name)), _) => (name.clone(), false),
                (None, _) => (p.api_key_env.to_owned(), false),
            };
            out.extend([
                ("frontier.base_url", text(p.base_url)),
                ("frontier.model", text(&choice.model)),
                ("frontier.api_key_env", text(&key_env)),
                ("frontier.api_key_saved", Value::Boolean(saved)),
                ("frontier.dialect", text(p.dialect)),
                ("frontier.vision", Value::Boolean(vision)),
                ("frontier.auth", text(p.auth)),
            ]);
            // An earlier setup without a cloud model made every session
            // local-only. Lifted only when the operator saved with `y` on a
            // review that said so, and only the owner's own requirement.
            if plan.lift_top && owner_requires_top(cfg) {
                out.push(("clearance.required", text("standard")));
            }
        }
        // No cloud model: every session and run is top clearance.
        None => out.push(("clearance.required", text("top"))),
    }
    match &plan.local {
        Some(choice) => {
            if !cfg.bool("local.enabled")? {
                out.push(("local.enabled", Value::Boolean(true)));
            }
            out.extend([
                ("local.base_url", text(&choice.base_url)),
                ("local.model", text(&choice.model)),
                (
                    "local.api_key_env",
                    text(match &choice.key {
                        Some(KeySource::Env(name)) => name,
                        _ => "",
                    }),
                ),
                (
                    "local.api_key_saved",
                    Value::Boolean(matches!(choice.key, Some(KeySource::Pasted(_)))),
                ),
            ]);
            if let Some(host) = &choice.allow_host {
                let mut allow = cfg.list("local.allowlist")?;
                if !allow.contains(host) {
                    allow.push(host.clone());
                }
                out.push((
                    "local.allowlist",
                    Value::Array(allow.into_iter().map(Value::String).collect()),
                ));
            }
            if choice.plaintext {
                out.push(("local.allow_plaintext", Value::Boolean(true)));
            }
        }
        None => out.push(("local.enabled", Value::Boolean(false))),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> (tempfile::TempDir, Config) {
        let d = tempfile::tempdir().unwrap();
        let owner = d.path().join("config.toml");
        let cfg = Config::load(&owner, None).unwrap();
        (d, cfg)
    }

    #[test]
    fn a_plan_becomes_owner_settings_and_skips_are_explicit() {
        let (_d, cfg) = config();
        let plan = Plan {
            cloud: Some(declass_tui::setup::CloudChoice {
                provider: "anthropic".into(),
                label: "Anthropic".into(),
                model: "claude-x".into(),
                key: None,
            }),
            local: None,
            lift_top: false,
        };
        let c = changes(&cfg, &plan, &HashMap::new()).unwrap();
        let get = |k: &str| c.iter().find(|(key, _)| *key == k).map(|(_, v)| v.clone());
        assert_eq!(
            get("frontier.model"),
            Some(Value::String("claude-x".into()))
        );
        assert_eq!(
            get("frontier.api_key_env"),
            Some(Value::String("ANTHROPIC_API_KEY".into()))
        );
        assert_eq!(get("local.enabled"), Some(Value::Boolean(false)));
        let plan = Plan {
            cloud: None,
            local: Some(LocalChoice {
                base_url: "http://192.0.2.7:8080/v1".into(),
                model: "m".into(),
                key: Some(KeySource::Env("PATH".into())),
                allow_host: Some("192.0.2.7:8080".into()),
                plaintext: true,
            }),
            lift_top: false,
        };
        let c = changes(&cfg, &plan, &HashMap::new()).unwrap();
        let get = |k: &str| c.iter().find(|(key, _)| *key == k).map(|(_, v)| v.clone());
        assert_eq!(get("clearance.required"), Some(Value::String("top".into())));
        assert_eq!(
            get("local.allowlist"),
            Some(Value::Array(vec![Value::String("192.0.2.7:8080".into())]))
        );
        assert_eq!(get("local.allow_plaintext"), Some(Value::Boolean(true)));
    }

    #[test]
    fn a_confirmed_lift_ends_the_owners_own_top_clearance_but_not_a_projects() {
        let d = tempfile::tempdir().unwrap();
        let (owner, project) = (d.path().join("config.toml"), d.path().join("project.toml"));
        std::fs::write(&owner, "[clearance]\nrequired = \"top\"\n").unwrap();
        let plan = Plan {
            cloud: Some(declass_tui::setup::CloudChoice {
                provider: "anthropic".into(),
                label: "Anthropic".into(),
                model: "claude-x".into(),
                key: None,
            }),
            local: None,
            lift_top: true,
        };
        let get = |c: &[(&str, Value)], k: &str| {
            c.iter().find(|(key, _)| *key == k).map(|(_, v)| v.clone())
        };
        let cfg = Config::load(&owner, None).unwrap();
        assert!(owner_requires_top(&cfg));
        let c = changes(&cfg, &plan, &HashMap::new()).unwrap();
        assert_eq!(
            get(&c, "clearance.required"),
            Some(Value::String("standard".into()))
        );
        // Not confirmed on the review (saved with Enter): never lifted.
        let unconfirmed = Plan {
            lift_top: false,
            ..plan.clone()
        };
        let c = changes(&cfg, &unconfirmed, &HashMap::new()).unwrap();
        assert_eq!(get(&c, "clearance.required"), None);
        // Without a cloud model it stays.
        let local_only = Plan {
            cloud: None,
            ..plan.clone()
        };
        let c = changes(&cfg, &local_only, &HashMap::new()).unwrap();
        assert_eq!(
            get(&c, "clearance.required"),
            Some(Value::String("top".into()))
        );
        // A repository's requirement is not the owner's to lift here.
        std::fs::write(&owner, "").unwrap();
        std::fs::write(&project, "[clearance]\nrequired = \"top\"\n").unwrap();
        let cfg = Config::load(&owner, Some(&project)).unwrap();
        assert!(!owner_requires_top(&cfg));
        let c = changes(&cfg, &plan, &HashMap::new()).unwrap();
        assert_eq!(get(&c, "clearance.required"), None);
    }

    #[test]
    fn provider_rotation_never_retargets_a_running_client_or_leaks_keys() {
        use declass_provider::saved_key::SavedKey;
        use declass_tui::setup::{CloudChoice, Secret};
        let (dir, mut cfg) = config();
        let audit = dir.path().join("audit.jsonl");
        let mut plan = Plan {
            cloud: Some(CloudChoice {
                provider: "anthropic".into(),
                label: "Anthropic".into(),
                model: "claude-x".into(),
                key: Some(KeySource::Pasted(Secret::new("first-test-secret"))),
            }),
            local: None,
            lift_top: false,
        };
        save_plan(&mut cfg, &plan, &HashMap::new(), &audit).unwrap();
        let original = crate::credentials::saved_key_path(&cfg, "frontier").unwrap();
        let original = SavedKey::new(original);
        assert_eq!(original.read().unwrap(), "first-test-secret");
        let old_url = cfg.str("frontier.base_url").unwrap();
        let cloud = plan.cloud.as_mut().unwrap();
        cloud.provider = "openai".into();
        cloud.key = Some(KeySource::Pasted(Secret::new("second-test-secret")));
        let lines = save_plan(&mut cfg, &plan, &HashMap::new(), &audit).unwrap();
        assert_eq!(original.read().unwrap(), "first-test-secret");
        assert!(crate::credentials::check_frontier(&cfg, &old_url).is_err());
        assert_eq!(
            crate::credentials::listing_key(&cfg, "frontier")
                .unwrap()
                .unwrap(),
            "second-test-secret"
        );
        for text in [
            lines.join(" "),
            std::fs::read_to_string(&audit).unwrap(),
            std::fs::read_to_string(&cfg.owner_path).unwrap(),
        ] {
            assert!(!text.contains("test-secret"));
        }
        // A failed later key write leaves the selected slot unchanged.
        let before = std::fs::read(&cfg.owner_path).unwrap();
        std::fs::write(dir.path().join("credentials/local"), "occupied").unwrap();
        plan.local = Some(LocalChoice {
            base_url: "http://127.0.0.1:8080/v1".into(),
            model: "local".into(),
            key: Some(KeySource::Pasted(Secret::new("third-test-secret"))),
            ..Default::default()
        });
        assert!(save_plan(&mut cfg, &plan, &HashMap::new(), &audit).is_err());
        assert_eq!(std::fs::read(&cfg.owner_path).unwrap(), before);
        assert_eq!(
            crate::credentials::listing_key(&cfg, "frontier")
                .unwrap()
                .unwrap(),
            "second-test-secret"
        );
    }

    #[test]
    fn suggested_models_come_first() {
        let ids = vec!["b-preview".into(), "a".into(), "coder-x".into()];
        assert_eq!(ranked(ids.clone(), Some("a"))[0], "a");
        assert_eq!(ranked(ids, None)[0], "coder-x");
    }
}
