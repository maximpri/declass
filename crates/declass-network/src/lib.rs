// SPDX-License-Identifier: GPL-3.0-or-later
//! Outbound policy shared by model clients, checked HTTP and the command
//! proxy. The CLI seals the process before dispatch. All tasks (including
//! retries and background workers) share a pinned policy source. Unmanaged owner lists are read at decision time.
mod dns;
pub mod guard;
pub use dns::Resolver;

use declass_fs::private;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Channel {
    Frontier,
    Local,
    Web,
    Commands,
    Mcp,
    Advisories,
}

impl Channel {
    pub const ALL: [Self; 6] = [
        Self::Frontier,
        Self::Local,
        Self::Web,
        Self::Commands,
        Self::Mcp,
        Self::Advisories,
    ];
    pub fn key(self) -> &'static str {
        match self {
            Self::Frontier => "network.frontier.allow",
            Self::Local => "network.local.allow",
            Self::Web => "network.web.allow",
            Self::Commands => "network.commands.allow",
            Self::Mcp => "network.mcp.allow",
            Self::Advisories => "network.advisories.allow",
        }
    }
}

/// Same URL parser and effective ports for offline reports and requests.
pub fn authority(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    Some(format!(
        "{}:{}",
        url.host_str()?,
        url.port_or_known_default()?
    ))
}

/// Require canonical, exact host:port entries. Reject URL syntax, wildcard
/// names, shorthand IPs, whitespace and port zero instead of normalizing
/// surprising input into a permission.
pub fn valid(entry: &str) -> bool {
    let Some((host, port)) = entry.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port.parse::<u16>() else {
        return false;
    };
    if port == 0 || !entry.is_ascii() || host.len() > 253 || guard::is_metadata_name(host) {
        return false;
    }
    let Ok(url) = Url::parse(&format!("https://{entry}/")) else {
        return false;
    };
    let Some(parsed) = url.host_str() else {
        return false;
    };
    if !format!("{parsed}:{port}").eq_ignore_ascii_case(entry) {
        return false;
    }
    match url.host() {
        Some(url::Host::Domain(name)) => name.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }),
        Some(url::Host::Ipv4(ip)) => literal_ok(ip.into()),
        Some(url::Host::Ipv6(ip)) => literal_ok(ip.into()),
        None => false,
    }
}

fn literal_ok(ip: std::net::IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_unspecified()
        && !ip.is_multicast()
        && guard::refusal(ip, &guard::Allowlist::default(), true).is_none()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    grants: BTreeMap<Channel, BTreeSet<String>>,
    state: PathBuf,
    policy_sha256: Option<String>,
    validity: Option<(i64, i64)>,
}

impl Policy {
    /// Bind the process to the configuration policy and enforce its time
    /// window on new decisions even while an interactive session stays open.
    pub fn bind(&mut self, digest: &str, validity: Option<(i64, i64)>) {
        self.policy_sha256 = Some(digest.to_owned());
        self.validity = validity;
    }

    pub fn new(state: PathBuf) -> Self {
        Self {
            state,
            ..Self::default()
        }
    }

    pub fn set(&mut self, channel: Channel, entries: Vec<String>) -> Result<(), String> {
        if !entries.iter().all(|e| valid(e)) {
            return Err(format!(
                "{} requires exact host:port entries",
                channel.key()
            ));
        }
        self.grants.insert(
            channel,
            entries
                .into_iter()
                .map(|e| e.to_ascii_lowercase())
                .collect(),
        );
        Ok(())
    }

    fn decide(&self, channel: Channel, host: &str, port: u16, stage: &str) -> Result<(), String> {
        let failure =
            |_| "outbound request refused: cannot write the network audit log".to_string();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let active = self.validity.is_none_or(|(start, end)| {
            now.as_ref()
                .is_ok_and(|d| (start..end).contains(&(d.as_secs() as i64)))
        });
        let target = format!("{}:{port}", host.to_ascii_lowercase());
        let allowed = active
            && self
                .grants
                .get(&channel)
                .is_some_and(|g| g.contains(&target));
        // A denied host can contain untrusted data. Only owner-approved names
        // appear verbatim. Never write paths, credentials, headers or queries.
        let destination = if allowed {
            target
        } else {
            format!("sha256:{}", declass_fs::sha256_hex(target.as_bytes()))
        };
        let line = serde_json::json!({
            "time_ms": now.unwrap_or_default().as_millis(),
            "policy_sha256": self.policy_sha256, "policy_active": active,
            "pid": std::process::id(), "channel": channel.key(), "stage": stage,
            "destination": destination, "port": port, "allowed": allowed,
        });
        if let Some(receipt) = MANDATORY.get() {
            receipt(channel, allowed)?;
        } else {
            private::ensure_private_dir(&self.state).map_err(failure)?;
            let lock =
                private::open_lock(&self.state.join("network-audit.lock")).map_err(failure)?;
            lock.lock()
                .map_err(|_| "cannot lock the network audit log")?;
            private::append_line(&self.state.join("network-audit.jsonl"), &line.to_string())
                .map_err(failure)?;
        }
        if !active {
            return Err("outbound request refused: policy expired or not yet valid".into());
        }
        if !allowed {
            return Err(format!(
                "outbound destination denied by {} (owner must grant the exact host:port)",
                channel.key()
            ));
        }
        Ok(())
    }
}

// Raw transport tests run against scripted fixtures with no application
// configuration. A production build starts sealed. main_with additionally
// seals the CLI even when Cargo unifies the dev dependencies during tests.
static REQUIRED: AtomicBool = AtomicBool::new(!cfg!(feature = "test-support"));
struct Active {
    initial: Policy,
    owner: Option<Owner>,
}

struct Owner {
    path: PathBuf,
    read: Box<dyn Fn() -> Result<Policy, String> + Send + Sync>,
}

impl Active {
    fn decide(&self, channel: Channel, host: &str, port: u16, stage: &str) -> Result<(), String> {
        let Some(owner) = &self.owner else {
            return self.initial.decide(channel, host, port, stage);
        };
        match (owner.read)() {
            Ok(policy) if policy.state == self.initial.state && policy.policy_sha256.is_none() => {
                policy.decide(channel, host, port, stage)
            }
            _ => {
                // Record a denial even when the new snapshot cannot be validated.
                let deny = Policy::new(self.initial.state.clone());
                let _ = deny.decide(channel, host, port, stage);
                Err("outbound request refused: cannot validate owner network policy".into())
            }
        }
    }
}

static POLICY: OnceLock<Active> = OnceLock::new();
type Receipt = Box<dyn Fn(Channel, bool) -> Result<(), String> + Send + Sync>;
static MANDATORY: OnceLock<Receipt> = OnceLock::new();

/// Install once before policy activation. No untrusted destination strings
/// cross this boundary, including when a request is denied.
pub fn require_receipts(receipt: Receipt) -> Result<(), String> {
    if POLICY.get().is_some() {
        return Err("network policy already active".into());
    }
    MANDATORY
        .set(receipt)
        .map_err(|_| "mandatory network audit already active".into())
}

/// Called by main_with before creating the runtime. Standalone library
/// consumers supply their own policy via install; the CLI never runs unsealed.
pub fn require_policy() {
    REQUIRED.store(true, Ordering::Release);
}

pub fn install(policy: Policy) -> Result<(), String> {
    let active = POLICY.get_or_init(|| Active {
        initial: policy.clone(),
        owner: None,
    });
    if active.owner.is_some() || active.initial != policy {
        return Err("network policy changed during this process; restart Declass".into());
    }
    Ok(())
}

/// Pin one unmanaged owner source. Repeated config loads can never replace
/// the reader, change audit roots or downgrade a signed or receipt-bound policy.
pub fn install_owner(
    initial: Policy,
    path: PathBuf,
    read: impl Fn() -> Result<Policy, String> + Send + Sync + 'static,
) -> Result<(), String> {
    if initial.policy_sha256.is_some() || MANDATORY.get().is_some() {
        return Err("managed network policy cannot use owner reload".into());
    }
    let active = POLICY.get_or_init(|| Active {
        initial: initial.clone(),
        owner: Some(Owner {
            path: path.clone(),
            read: Box::new(read),
        }),
    });
    if active.initial.state != initial.state
        || active.owner.as_ref().map(|o| &o.path) != Some(&path)
    {
        return Err("network policy source changed; restart Declass".into());
    }
    Ok(())
}

pub fn check(channel: Channel, host: &str, port: u16, stage: &str) -> Result<(), String> {
    match POLICY.get() {
        Some(p) => p.decide(channel, host, port, stage),
        #[cfg(feature = "test-support")]
        None if !REQUIRED.load(Ordering::Acquire) => Ok(()),
        None => Err("outbound network policy unavailable".into()),
    }
}

pub fn check_url(channel: Channel, url: &Url, stage: &str) -> Result<(), String> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err("invalid outbound scheme".into());
    }
    check(
        channel,
        url.host_str().ok_or("missing host")?,
        url.port_or_known_default().ok_or("missing port")?,
        stage,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_window_applies_to_every_new_decision_and_is_audited() {
        let state = tempfile::tempdir().unwrap();
        let mut policy = Policy::new(state.path().to_owned());
        let digest = declass_fs::sha256_hex(b"test-policy");
        for channel in Channel::ALL {
            policy
                .set(channel, vec!["approved.test:443".into()])
                .unwrap();
            policy.bind(&digest, Some((0, i64::MAX)));
            assert!(
                policy
                    .decide(channel, "approved.test", 443, "request")
                    .is_ok()
            );
            for window in [(0, 1), (i64::MAX - 1, i64::MAX)] {
                policy.bind(&digest, Some(window));
                let err = policy
                    .decide(channel, "approved.test", 443, "request")
                    .unwrap_err();
                assert!(err.contains("expired or not yet valid"));
            }
        }
        let log = std::fs::read_to_string(state.path().join("network-audit.jsonl")).unwrap();
        assert_eq!(log.lines().count(), Channel::ALL.len() * 3);
        for (i, line) in log.lines().enumerate() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["policy_sha256"], digest);
            assert_eq!(v["policy_active"], i % 3 == 0);
            assert_eq!(v["allowed"], i % 3 == 0);
            assert_eq!(line.contains("approved.test"), i % 3 == 0);
        }
    }

    #[test]
    fn sealed_process_denies_every_channel_until_installed() {
        require_policy();
        for channel in Channel::ALL {
            assert!(check(channel, "localhost", 443, "request").is_err());
        }
    }

    #[test]
    fn only_canonical_authorities_are_grantable() {
        for good in ["example.org:443", "127.0.0.1:8080", "[::1]:80"] {
            assert!(valid(good));
        }
        for bad in [
            "[::ffff:a9fe:a9fe]:80",
            "0x7f000001:80",
            "*:443",
            "host:443/",
            "host.:443",
            "example.org:00080",
            "host:65536",
        ] {
            assert!(!valid(bad), "{bad}");
        }
    }
}
