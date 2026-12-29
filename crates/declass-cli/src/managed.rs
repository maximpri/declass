// SPDX-License-Identifier: GPL-3.0-or-later
//! Machine enrollment is independent of the workspace, HOME and owner config.
//! The candidate checker has no path to install a policy or start a session.
use anyhow::{Context, Result, bail, ensure};
use declass_config::{Policy, PolicyError, PolicyMeta, PolicySource};
use declass_integrity::sshsig::{self, PublicKey};
use declass_network::Channel;
use rustix::fs::{Mode, OFlags};
use serde::Deserialize;
use serde_json::json;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const SYSTEM: &str = "/etc/declass";
const NAMESPACE: &str = "declass-policy-v1";
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    schema: u32,
    name: String,
    minimum_version: u64,
    profile: Profile,
    quorum: usize,
    signers: Vec<String>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Profile {
    Bounded,
    RestrictedLocal,
}

pub(crate) struct Directory {
    root: File,
    system: bool,
}

fn protected(file: &File) -> Result<()> {
    let m = file.metadata()?;
    ensure!(
        m.uid() == 0 && m.mode() & 0o022 == 0,
        "machine policy directory and files must be root-owned without group or other write access"
    );
    Ok(())
}

impl Directory {
    pub(crate) fn open(path: &Path, system: bool) -> Result<Option<Self>> {
        let root: File = match rustix::fs::open(path, READ | OFlags::DIRECTORY, Mode::empty()) {
            Ok(fd) => fd.into(),
            Err(rustix::io::Errno::NOENT) if system => return Ok(None),
            Err(_) => bail!("cannot open policy directory safely"),
        };
        if system {
            protected(&root)?;
        }
        Ok(Some(Self { root, system }))
    }

    pub(crate) fn read(&self, name: &str, limit: u64) -> Result<String> {
        let file: File = rustix::fs::openat(&self.root, name, READ, Mode::empty())
            .with_context(|| format!("cannot open {name} safely"))?
            .into();
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.nlink() == 1 && meta.len() <= limit,
            "{name} must be a regular, single-link file within its size limit"
        );
        if self.system {
            protected(&file)?;
        }
        let mut text = String::new();
        file.take(limit + 1)
            .read_to_string(&mut text)
            .with_context(|| format!("cannot read {name} as UTF-8"))?;
        ensure!(text.len() as u64 <= limit, "{name} exceeds its size limit");
        Ok(text)
    }

    pub(crate) fn restricted_identity(&self) -> Result<(String, String)> {
        let v = self.verify()?;
        ensure!(
            v.profile == Profile::RestrictedLocal,
            "restricted-local enrollment required"
        );
        Ok((v.trust_sha256, v.policy.meta().sha256.clone()))
    }

    fn verify(&self) -> Result<Verified> {
        let trust_text = self.read("trust.toml", 16384)?;
        let trust: Trust = toml::from_str(&trust_text)
            .map_err(|_| anyhow::anyhow!("invalid trust.toml schema or fields"))?;
        ensure!(
            trust.schema == 1
                && trust.minimum_version > 0
                && (1..=64).contains(&trust.name.len())
                && trust
                    .name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
            "invalid trust schema, policy name or minimum version"
        );
        ensure!(
            trust.signers.len() <= 16 && (1..=trust.signers.len()).contains(&trust.quorum),
            "quorum must be between one and the number of trusted keys (up to 16)"
        );
        let mut keys = Vec::new();
        for entry in &trust.signers {
            let key = PublicKey::parse(entry).context("invalid Ed25519 policy key")?;
            ensure!(
                key.openssh() == *entry && !keys.contains(&key),
                "use distinct OpenSSH Ed25519 public keys without comments"
            );
            keys.push(key);
        }
        let text = self.read("policy.toml", 256 * 1024)?;
        let mut meta = PolicyMeta::new(
            if self.system { SYSTEM } else { "candidate" },
            format!("OpenSSH Ed25519, {} distinct signing key(s)", trust.quorum),
        );
        for n in 1..=trust.quorum {
            let file = format!("policy.toml.sig.{n}");
            let sig = self.read(&file, 4096)?;
            let signer = sshsig::verify(&sig, text.as_bytes(), NAMESPACE)
                .map_err(|_| anyhow::anyhow!("invalid {file} for {NAMESPACE}"))?;
            let index = keys
                .iter()
                .position(|k| *k == signer)
                .with_context(|| format!("untrusted or repeated signer for {file}"))?;
            keys.swap_remove(index);
            meta.signer_sha256.push(declass_fs::sha256_hex(&signer.0));
        }
        meta.signer_sha256.sort();
        // Use the runtime parser on the exact authenticated bytes. Never print
        // TOML error snippets (they can contain endpoint or setting values).
        let policy = Policy::parse(&text, meta).map_err(|_| {
            anyhow::anyhow!("invalid policy settings or dates, expired or not yet valid")
        })?;
        validate(&trust, &policy)?;
        Ok(Verified {
            text,
            policy,
            trust_sha256: declass_fs::sha256_hex(trust_text.as_bytes()),
            profile: trust.profile,
        })
    }
}

struct Verified {
    text: String,
    policy: Policy,
    trust_sha256: String,
    profile: Profile,
}

impl PolicySource for Directory {
    fn load(&self) -> Result<Option<(String, PolicyMeta)>, PolicyError> {
        let verified = self
            .verify()
            .map_err(|_| PolicyError::new(SYSTEM, "verification failed"))?;
        if verified.profile != Profile::RestrictedLocal {
            return Err(PolicyError::new(SYSTEM, "restricted-local required"));
        }
        Ok(Some((verified.text, verified.policy.meta().clone())))
    }
}

fn validate(trust: &Trust, policy: &Policy) -> Result<()> {
    let meta = policy.meta();
    ensure!(
        meta.name == trust.name,
        "policy name does not match enrollment"
    );
    let version = meta.version.parse::<u64>().ok();
    ensure!(
        version.is_some_and(|v| v >= trust.minimum_version && v.to_string() == meta.version),
        "policy version must be a positive decimal string at or above the enrollment minimum"
    );
    ensure!(
        meta.valid_from.is_some() && meta.expires_at.is_some(),
        "policy requires valid_from and expires_at"
    );
    ensure!(
        policy.value("frontier.allow_passthrough") == Some(&false.into()),
        "managed policy must disable frontier.allow_passthrough"
    );
    // Grants are a ceiling. In particular a signed file cannot grant access
    // to a recipient the owner has not approved independently.
    for channel in Channel::ALL {
        let key = channel.key();
        ensure!(
            policy.value(key).is_some() && !policy.fixes(key),
            "set {key} explicitly as a ceiling, outside policy.required"
        );
    }
    if trust.profile == Profile::RestrictedLocal {
        restricted(policy)?;
    }
    Ok(())
}

fn restricted(policy: &Policy) -> Result<()> {
    ensure!(
        policy.meta().signer_sha256.len() >= 2,
        "restricted-local requires at least two distinct signing keys"
    );
    for (key, value) in [
        ("clearance.required", "top"),
        ("sandbox.network", "off"),
        ("oversight.approve", "all"),
        ("oversight.autorun_triggers", "ask"),
        ("oversight.build_triggers", "ask"),
        ("git.commit", "off"),
    ] {
        ensure!(
            policy.value(key).and_then(toml::Value::as_str) == Some(value),
            "restricted-local requires {key} = {value}"
        );
    }
    for (key, value) in [
        ("web.enabled", false),
        ("mcp.enabled", false),
        ("lsp.enabled", false),
        ("extensions.skills_enabled", false),
        ("extensions.plugins_enabled", false),
        ("subagents.enabled", false),
        ("review.external", false),
        ("review.enabled", true),
        ("review.block_high", true),
        ("review.block_incomplete", true),
        ("sensitivity.detect_secrets", true),
        ("sensitivity.detect_pii", true),
        ("sensitivity.detect_entropy", true),
    ] {
        ensure!(
            policy.value(key).and_then(toml::Value::as_bool) == Some(value),
            "restricted-local requires {key} = {value}"
        );
    }
    ensure!(
        policy
            .value("local.model")
            .and_then(toml::Value::as_str)
            .is_some_and(|m| !m.trim().is_empty()),
        "restricted-local requires a pinned local.model"
    );
    let url = policy
        .value("local.base_url")
        .and_then(toml::Value::as_str)
        .context("restricted-local requires local.base_url")?;
    declass_provider::endpoint::ApprovedEndpoint::new(
        url,
        &declass_provider::Role::Local {
            allowlist: Vec::new(),
            allow_plaintext: false,
        },
    )
    .map_err(|_| anyhow::anyhow!("restricted-local requires a valid loopback endpoint"))?;
    let authority = declass_network::authority(url).context("invalid local.base_url")?;
    ensure!(
        authority.starts_with("127.0.0.1:") || authority.starts_with("[::1]:"),
        "restricted-local requires an IP loopback local.base_url"
    );
    for channel in Channel::ALL {
        let key = channel.key();
        let grants = policy
            .value(key)
            .and_then(toml::Value::as_array)
            .with_context(|| format!("missing {key}"))?;
        let valid = if channel == Channel::Local {
            grants.len() == 1 && grants[0].as_str() == Some(&authority)
        } else {
            grants.is_empty()
        };
        ensure!(
            valid,
            "restricted-local allows only the pinned local model in {key}"
        );
    }
    Ok(())
}

/// Pin enrollment and policy identity across reloads. A previously enrolled
/// process must never revert to unmanaged operation when files disappear.
#[derive(Default)]
pub(crate) struct Machine {
    identity: OnceLock<Option<(String, String)>>,
}

impl Machine {
    fn current(&self) -> Result<Option<(String, PolicyMeta)>> {
        let verified = Directory::open(Path::new(SYSTEM), true)?
            .map(|dir| dir.verify())
            .transpose()?;
        self.pin(verified)
    }

    fn pin(&self, verified: Option<Verified>) -> Result<Option<(String, PolicyMeta)>> {
        let identity = verified
            .as_ref()
            .map(|v| (v.trust_sha256.clone(), v.policy.meta().sha256.clone()));
        ensure!(
            self.identity.get_or_init(|| identity.clone()) == &identity,
            "machine policy changed during this process, restart Declass"
        );
        Ok(verified.map(|v| (v.text, v.policy.meta().clone())))
    }
}

impl PolicySource for Machine {
    fn load(&self) -> Result<Option<(String, PolicyMeta)>, PolicyError> {
        self.current()
            .map_err(|e| PolicyError::new(SYSTEM, e.to_string()))
    }
}

pub(crate) fn record(
    cfg: &declass_config::Config,
    audit: &declass_boundary::audit::AuditHandle,
) -> Result<()> {
    let Some(meta) = cfg.policy().map(Policy::meta) else {
        return Ok(());
    };
    if !meta.signer_sha256.is_empty()
        && let Some((valid_from, expires_at)) = meta.valid_from.zip(meta.expires_at)
    {
        audit
            .try_record(declass_boundary::audit::AuditEvent::MachinePolicy {
                policy_sha256: meta.sha256.clone(),
                signer_sha256: meta.signer_sha256.clone(),
                valid_from,
                expires_at,
            })
            .context("cannot record the signed policy in the run audit")?;
    }
    Ok(())
}

#[derive(clap::Subcommand)]
pub(crate) enum Action {
    /// Verify installed policy or inspect a staged candidate offline. No owner or project settings.
    Check {
        /// Check a candidate directory only. This never changes the machine policy.
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Require the restricted-local enrollment profile.
        #[arg(long)]
        require_local: bool,
        /// Require an exact SHA-256 digest of policy.toml.
        #[arg(long)]
        expect_sha256: Option<String>,
        /// Pin the administrator's trust.toml independently of the signed settings.
        #[arg(long)]
        expect_trust_sha256: Option<String>,
        /// Machine-readable evidence without settings, destinations or key material.
        #[arg(long)]
        json: bool,
    },
}

pub(crate) fn run(action: Action) -> Result<i32> {
    let Action::Check {
        bundle,
        require_local,
        expect_sha256,
        expect_trust_sha256,
        json,
    } = action;
    let system = bundle.is_none();
    let scope = if system { "machine" } else { "candidate" };
    let check = || -> Result<Verified> {
        let dir = Directory::open(bundle.as_deref().unwrap_or(Path::new(SYSTEM)), system)?
            .context("no machine policy installed")?;
        let v = dir.verify()?;
        ensure!(
            !require_local || v.profile == Profile::RestrictedLocal,
            "restricted-local enrollment required"
        );
        if let Some(expected) = expect_sha256 {
            ensure!(
                expected == v.policy.meta().sha256,
                "policy SHA-256 mismatch"
            );
        }
        if let Some(expected) = expect_trust_sha256 {
            ensure!(expected == v.trust_sha256, "trust SHA-256 mismatch");
        }
        Ok(v)
    };
    let result = check();
    let mut report = json!({"schema_version":1, "kind":"declass_policy_check",
        "scope":scope,"verified":result.is_ok()});
    match &result {
        Ok(v) => {
            let m = v.policy.meta();
            report["policy_sha256"] = json!(m.sha256);
            report["trust_sha256"] = json!(v.trust_sha256);
            report["version"] = json!(m.version);
            report["valid_from"] = json!(m.valid_from);
            report["expires_at"] = json!(m.expires_at);
            report["signer_sha256"] = json!(m.signer_sha256);
            report["restricted_local"] = json!(v.profile == Profile::RestrictedLocal);
            if !json {
                println!(
                    "Verified {scope} policy {} v{}\n{}\nSHA-256 {}",
                    m.name, m.version, m.verified_by, m.sha256
                );
            }
        }
        Err(e) => {
            report["error"] = json!(e.to_string());
            if !json {
                eprintln!("{scope} policy check failed. {e}");
            }
        }
    }
    if json {
        println!("{report}");
    }
    Ok(if result.is_ok() { 0 } else { 2 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use declass_boundary::audit::{self, AuditHandle, AuditLog};
    use declass_config::{Config, Target};
    use std::fs;

    const TRUST: &str = include_str!("../tests/fixtures/managed/trust.toml");

    fn example() -> String {
        include_str!("../../../examples/managed/policy.toml")
            .replace("REPLACE_START_UTC", "2020-01-01T00:00:00Z")
            .replace("REPLACE_END_UTC", "2100-01-01T00:00:00Z")
    }

    fn signed(dir: &Path) -> Verified {
        for (name, content) in [
            ("trust.toml", TRUST),
            (
                "policy.toml.sig.1",
                include_str!("../tests/fixtures/managed/policy.toml.sig.1"),
            ),
            (
                "policy.toml.sig.2",
                include_str!("../tests/fixtures/managed/policy.toml.sig.2"),
            ),
        ] {
            fs::write(dir.join(name), content).unwrap();
        }
        fs::write(dir.join("policy.toml"), example()).unwrap();
        Directory::open(dir, false)
            .unwrap()
            .unwrap()
            .verify()
            .unwrap()
    }

    struct Fixture(String, PolicyMeta);
    impl PolicySource for Fixture {
        fn load(&self) -> Result<Option<(String, PolicyMeta)>, PolicyError> {
            Ok(Some((self.0.clone(), self.1.clone())))
        }
    }

    #[test]
    fn signed_limits_survive_owner_changes_and_are_in_audit() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let v = signed(root);
        let source = Fixture(v.text, v.policy.meta().clone());
        let owner = root.join("config.toml");
        let changes = [
            ("clearance.required", "'standard'"),
            ("git.commit", "'allow'"),
            ("frontier.allow_passthrough", "true"),
            ("oversight.approve", "'off'"),
            ("network.web.allow", "['example.org:443']"),
            ("network.commands.allow", "['example.org:443']"),
            ("network.mcp.allow", "['example.org:443']"),
            ("network.advisories.allow", "['example.org:443']"),
            ("network.frontier.allow", "['example.org:443']"),
            ("network.local.allow", "['example.org:443']"),
            ("local.model", "'other'"),
            ("local.base_url", "'http://127.0.0.1:9999/v1'"),
            ("sandbox.network", "'all'"),
            ("mcp.enabled", "true"),
            ("extensions.plugins_enabled", "true"),
            ("extensions.skills_enabled", "true"),
            ("subagents.enabled", "true"),
            ("lsp.enabled", "true"),
            ("web.enabled", "true"),
            ("review.enabled", "false"),
            ("review.external", "true"),
            ("review.block_high", "false"),
            ("review.block_incomplete", "false"),
            ("sensitivity.detect_secrets", "false"),
            ("sensitivity.detect_pii", "false"),
            ("sensitivity.detect_entropy", "false"),
        ];
        let mut input = String::new();
        for (key, value) in changes {
            input.push_str(&format!("{key} = {value}\n"));
        }
        input.push_str(
            "mcp.servers.test.command='/bin/cat'\nreview.scanners.test.command='invalid'\n",
        );
        fs::write(&owner, &input).unwrap();
        let plain = Config::load(&owner, None).unwrap();
        let mut cfg = Config::load_with(&owner, None, Some(&source)).unwrap();
        for (key, raw) in changes {
            let proposed = declass_config::parse_value(raw).unwrap();
            assert_eq!(plain.value(key).unwrap(), &proposed);
            assert_ne!(cfg.value(key).unwrap(), &proposed, "{key}");
            assert!(
                cfg.apply(Target::Owner, key, proposed, true).is_err(),
                "{key}"
            );
        }
        assert_eq!(fs::read_to_string(&owner).unwrap(), input);
        assert!(crate::overrides::mode_allowed(&cfg, crate::Mode::Hybrid).is_err());
        assert!(crate::overrides::mode_allowed(&cfg, crate::Mode::Passthrough).is_err());
        assert!(crate::overrides::mode_allowed(&cfg, crate::Mode::TopClearance).is_ok());
        assert!(crate::mcp::for_run(&cfg).unwrap().is_empty());
        let review = crate::security_review::settings(&cfg, root, None).unwrap();
        assert!(
            review.enabled
                && review.block_high
                && review.block_incomplete
                && review.scanners.is_empty()
        );
        // A ceiling does not authorize even the approved endpoint on its own.
        assert!(cfg.list("network.local.allow").unwrap().is_empty());
        let another = root.join("alternate.toml");
        fs::write(
            &another,
            "network.local.allow=['127.0.0.1:11434','127.0.0.1:9999']",
        )
        .unwrap();
        let other = Config::load_with(&another, None, Some(&source)).unwrap();
        assert_eq!(
            other.list("network.local.allow").unwrap(),
            ["127.0.0.1:11434"]
        );
        let path = root.join("events.jsonl");
        let audit = AuditHandle::new(AuditLog::open(&path).unwrap());
        record(&cfg, &audit).unwrap();
        let lines = audit::read(&path).unwrap();
        let disclosure = declass_agent::disclosure::Disclosure::build(&lines, None);
        assert!(disclosure.machine_policies.contains(&source.1.sha256));
        let event = fs::read_to_string(path).unwrap();
        assert!(event.contains("machine_policy") && !event.contains("127.0.0.1"));
    }

    #[test]
    fn time_bounds_channel_coverage_and_profile_are_mandatory() {
        let trust: Trust = toml::from_str(TRUST).unwrap();
        let d = tempfile::tempdir().unwrap();
        let v = signed(d.path());
        for text in [
            example().replace("2020-01-01", "2110-01-01"),
            example().replace("2020-01-01", "2099-01-01"),
            example().replace("2100-01-01", "2021-01-01"),
            example().replace("2100-01-01", "yesterday"),
            example().replace("allow_passthrough = false", "allow_passthrough = true"),
            example().replace("web.allow = []", "web.allow = ['example.org:443']"),
            example().replace("advisories.allow = []", ""),
            example().replace("127.0.0.1", "192.0.2.1"),
            example().replace("http://127.0.0.1", "http://name@127.0.0.1"),
            example().replace("block_high = true", "block_high = false"),
            example().replace("block_incomplete = true", "block_incomplete = false"),
            example().replace("approve = \"all\"", "approve = \"off\""),
            example().replace("[policy]", "[policy]\nrequired = ['network.local.allow']"),
            example().replace("[network]", "[network]\n\"local.allow\" = []"),
            example()
                .lines()
                .filter(|l| !l.starts_with("valid_from") && !l.starts_with("expires_at"))
                .collect::<Vec<_>>()
                .join("\n"),
        ] {
            let mut meta = PolicyMeta::new("test", "test");
            meta.signer_sha256 = v.policy.meta().signer_sha256.clone();
            if let Ok(p) = Policy::parse(&text, meta) {
                assert!(validate(&trust, &p).is_err(), "{text}");
            }
        }
    }

    #[test]
    fn a_process_cannot_drop_enrollment_or_switch_trust_roots() {
        let d = tempfile::tempdir().unwrap();
        let machine = Machine::default();
        machine.pin(Some(signed(d.path()))).unwrap();
        machine.pin(Some(signed(d.path()))).unwrap();
        assert!(machine.pin(None).is_err());
        let mut v = signed(d.path());
        v.trust_sha256 = "changed".to_string();
        assert!(machine.pin(Some(v)).is_err());
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o770)).unwrap();
        assert!(Directory::open(d.path(), true).is_err());
    }
}
