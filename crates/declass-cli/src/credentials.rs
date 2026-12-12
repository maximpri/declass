// SPDX-License-Identifier: GPL-3.0-or-later
//! Bind each source of credentials to the recipient selected by the owner.
//! The manifest records only identities. A workspace cannot select a key file
//! or an arbitrary environment variable.

use crate::{LocalOverride, Mode, RunManifest};
use anyhow::{Result, ensure};
use declass_config::Config;
use declass_provider::{ProviderConfig, Role, endpoint::ApprovedEndpoint, saved_key::SavedKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn normalize(url: &str) -> Result<String> {
    // The same parser as the transport. Local trust is checked separately.
    Ok(ApprovedEndpoint::new(url, &Role::Frontier)
        .map_err(|e| anyhow::anyhow!(e.message))?
        .as_str()
        .to_owned())
}

pub fn same_endpoint(a: &str, b: &str) -> bool {
    matches!((normalize(a), normalize(b)), (Ok(a), Ok(b)) if a == b)
}

/// An immutable slot per save, so even a running client that reads a token on
/// each request cannot pick up a replacement intended for another endpoint.
pub fn slot_path(owner: &Path, role: &str, url: &str, slot: &str) -> Result<PathBuf> {
    ensure!(
        matches!(role, "frontier" | "local"),
        "unknown provider role"
    );
    ensure!(
        slot.len() == 32 && slot.bytes().all(|c| c.is_ascii_hexdigit()),
        "the saved {role} key has no verified endpoint binding. Run declass setup to save it again"
    );
    Ok(owner
        .with_file_name("credentials")
        .join(role)
        .join(declass_fs::sha256_hex(normalize(url)?.as_bytes()))
        .join(slot))
}

pub fn saved_key_path(cfg: &Config, role: &str) -> Result<PathBuf> {
    slot_path(
        &cfg.owner_path,
        role,
        &cfg.str(&format!("{role}.base_url"))?,
        &cfg.str(&format!("{role}.api_key_slot"))?,
    )
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    None,
    Environment(String),
    Saved,
    Chatgpt,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Binding {
    endpoint: String,
    source: Source,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Bindings {
    frontier: Option<Binding>,
    local: Option<Binding>,
}

pub fn discovered_env(local: &LocalOverride) -> Result<Option<String>> {
    if let Some(name) = &local.api_key_env {
        ensure!(
            declass_provider::backends::discovery_key_env(&local.base_url) == Some(name.as_str()),
            "the discovered local credential cannot be verified for this endpoint. Run declass setup and start a new session"
        );
    }
    Ok(local.api_key_env.clone())
}

fn source(cfg: &Config, role: &str, url: &str) -> Result<Source> {
    if role == "frontier" && crate::chatgpt_plan(cfg)? {
        ensure!(
            url == declass_provider::chatgpt::API_BASE,
            "frontier.auth = \"chatgpt\" sends the ChatGPT sign-in only to {} with frontier.dialect responses. Run declass config preset chatgpt --confirm",
            declass_provider::chatgpt::API_BASE
        );
        return Ok(Source::Chatgpt);
    }
    let env = cfg.str(&format!("{role}.api_key_env"))?;
    let saved = cfg.bool(&format!("{role}.api_key_saved"))?;
    if !saved && env.is_empty() {
        return Ok(Source::None);
    }
    let key = format!("{role}.base_url");
    ensure!(
        same_endpoint(url, &cfg.str(&key)?) && !cfg.policy_overrides().contains(&key),
        "the {role} credential belongs to a different endpoint. Run declass setup to configure this provider before using it"
    );
    if saved {
        saved_key_path(cfg, role)?;
        Ok(Source::Saved)
    } else {
        Ok(Source::Environment(env))
    }
}

pub fn check_frontier(cfg: &Config, url: &str) -> Result<()> {
    normalize(url)?;
    source(cfg, "frontier", url)?;
    Ok(())
}

pub fn attach(cfg: &Config, role: &str, pc: &mut ProviderConfig) -> Result<()> {
    match source(cfg, role, &pc.base_url)? {
        Source::Saved => {
            pc.api_key_env = None;
            pc.token = Some(Arc::new(SavedKey::new(saved_key_path(cfg, role)?)));
        }
        Source::Environment(name) => pc.api_key_env = Some(name),
        Source::None => pc.api_key_env = None,
        Source::Chatgpt => unreachable!("ChatGPT uses a dedicated sign-in flow"),
    }
    Ok(())
}

/// Model listing takes a string rather than a TokenSource. It must agree with
/// the model client, including refusal of an unbound or absent saved key.
pub fn listing_key(cfg: &Config, role: &str) -> Result<Option<String>> {
    match source(cfg, role, &cfg.str(&format!("{role}.base_url"))?)? {
        Source::Saved => Ok(Some(SavedKey::new(saved_key_path(cfg, role)?).read()?)),
        Source::Environment(name) => Ok(std::env::var(name).ok().filter(|k| !k.is_empty())),
        Source::None | Source::Chatgpt => Ok(None),
    }
}

fn bindings(cfg: &Config, m: &RunManifest) -> Result<Bindings> {
    let frontier = if m.mode == Mode::TopClearance || m.frontier_url.is_empty() {
        None
    } else {
        Some(Binding {
            endpoint: normalize(&m.frontier_url)?,
            source: source(cfg, "frontier", &m.frontier_url)?,
        })
    };
    let local = if m.mode == Mode::Passthrough || !crate::local_enabled(cfg, m.mode)? {
        None
    } else if let Some(local) = &m.local {
        Some(Binding {
            endpoint: normalize(&local.base_url)?,
            source: discovered_env(local)?.map_or(Source::None, Source::Environment),
        })
    } else {
        let url = cfg.str("local.base_url")?;
        if url.is_empty() {
            None
        } else {
            Some(Binding {
                endpoint: normalize(&url)?,
                source: source(cfg, "local", &url)?,
            })
        }
    };
    Ok(Bindings { frontier, local })
}

impl RunManifest {
    pub(crate) fn bind(mut self, cfg: &Config) -> Result<Self> {
        self.providers = Some(bindings(cfg, &self)?);
        Ok(self)
    }
}

pub(crate) fn verify(cfg: &Config, m: &RunManifest) -> Result<()> {
    let current = bindings(cfg, m)?;
    if let Some(saved) = &m.providers {
        ensure!(
            saved == &current,
            "the session's original provider or credential source has changed. Restore its settings with declass setup or start a new session"
        );
    } else if m.local.is_none() && current.local.is_some_and(|b| b.source != Source::None) {
        anyhow::bail!(
            "this older session did not record its local endpoint. Its credential cannot be verified. Start a new session to use the configured local credential"
        );
    }
    Ok(())
}
