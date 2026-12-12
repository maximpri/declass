// SPDX-License-Identifier: GPL-3.0-or-later
//! Owner updates serialize on the owner file and on the shared audit log.
//! Publishing one complete config atomically selects any staged key files.
//! A private intent survives interruption between publication and the last
//! audit event. Recovery compares both config digests and the audit prefix.

use super::{AuditEvent, AuditLog, Line, Verification};
use declass_config::{Change, Config, Target};
use declass_fs::{FsError, private, sha256_hex};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};
use toml::Value;

pub(super) fn lock(path: &Path) -> Result<fs::File, FsError> {
    if let Some(parent) = path.parent() {
        private::ensure_private_dir(parent)?;
    }
    let file = private::open_lock(&path.with_extension("lock"))?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
        .map_err(|e| FsError::io("lock", path, e))?;
    Ok(file)
}

#[derive(Serialize, Deserialize)]
struct Pending {
    before: Option<String>,
    after: String,
    seq: u64,
    prev: String,
    events: Vec<AuditEvent>,
}

pub struct Published {
    pub changes: Vec<Change>,
    pub warning: Option<String>,
}

type Error = Box<dyn std::error::Error>;
fn digest(path: &Path) -> Result<Option<String>, Error> {
    match fs::read(path) {
        Ok(data) => Ok(Some(sha256_hex(&data))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn open_log(path: &Path) -> Result<AuditLog, Error> {
    let log = AuditLog::open(path)?;
    if path.try_exists()?
        && let Verification::Broken { at_seq, reason } = super::verify(path)?
    {
        return Err(format!("config audit broken at record {at_seq}: {reason}").into());
    }
    Ok(log)
}

/// Replay only missing records. The caller holds both locks.
fn reconcile(owner: &Path, log: &mut AuditLog) -> Result<(), Error> {
    let marker = owner.with_extension("pending");
    if !marker.try_exists()? {
        return Ok(());
    }
    let intent: Pending = serde_json::from_slice(&fs::read(&marker)?)?;
    let current = digest(owner)?;
    if current.as_ref() == Some(&intent.after) {
        let lines = if log.seq == 0 {
            Vec::new()
        } else {
            super::read(&log.path)?
        };
        let tail = lines
            .get(intent.seq as usize..)
            .ok_or("config audit truncated during setup")?;
        let prev = tail.first().map_or(log.prev.as_str(), Line::prev);
        if prev != intent.prev {
            return Err("config audit changed during setup".into());
        }
        // A project edit committed after an interruption may also appear
        // here. Its event has a different target and cannot satisfy this batch.
        let mut remaining = intent.events.into_iter().peekable();
        for line in tail {
            if let Line::Event(event) = line
                && remaining.peek() == Some(&event.event)
            {
                remaining.next();
            }
        }
        for event in remaining {
            log.event(event)?;
        }
    } else if current != intent.before {
        return Err(format!(
            "owner config changed during an unfinished update. Review {} and {}",
            owner.display(),
            marker.display()
        )
        .into());
    }
    fs::remove_file(marker)?;
    Ok(())
}

/// Completes a committed update after an interruption. Uncommitted intent is
/// discarded, leaving the old configuration and credentials active.
pub fn recover(owner: &Path, audit: &Path) -> Result<(), String> {
    let recover = || -> Result<(), Error> {
        if !owner.with_extension("pending").try_exists()? {
            return Ok(());
        }
        let _owner = lock(owner)?;
        let _audit = lock(audit)?;
        reconcile(owner, &mut open_log(audit)?)
    };
    recover().map_err(|e| e.to_string())
}

fn expanded<'a>(
    cfg: &Config,
    proposed: &[(&'a str, Value)],
) -> Result<Vec<(&'a str, Value)>, Error> {
    use declass_provider::{Role, endpoint::ApprovedEndpoint};
    let mut changes = proposed.to_vec();
    let value = |key: &str| proposed.iter().find(|(k, _)| *k == key).map(|(_, v)| v);
    for (url, env, saved, slot) in [
        (
            "frontier.base_url",
            "frontier.api_key_env",
            "frontier.api_key_saved",
            "frontier.api_key_slot",
        ),
        (
            "local.base_url",
            "local.api_key_env",
            "local.api_key_saved",
            "local.api_key_slot",
        ),
    ] {
        let new_url = value(url).and_then(Value::as_str);
        let normalize = |s: &str| {
            ApprovedEndpoint::new(s, &Role::Frontier)
                .ok()
                .map(|e| e.as_str().to_owned())
        };
        let changed = if let Some(new) = new_url {
            let old = cfg.str(url)?;
            new != old && (normalize(new).is_none() || normalize(new) != normalize(&old))
        } else {
            false
        };
        let auth_changed = url == "frontier.base_url"
            && value("frontier.auth").is_some_and(|v| cfg.value("frontier.auth").ok() != Some(v));
        if (changed || auth_changed) && value(env).is_none() && !cfg.str(env)?.is_empty() {
            changes.push((env, Value::String(String::new())));
        }
        // A preset or an explicit key variable replaces a pasted key, even
        // when the replacement is "no credential" on the same endpoint.
        if changed
            || auth_changed
            || value(env).is_some()
            || value(saved) == Some(&Value::Boolean(false))
        {
            if value(saved).is_none() && cfg.bool(saved)? {
                changes.push((saved, Value::Boolean(false)));
            }
            if value(slot).is_none() && !cfg.str(slot)?.is_empty() {
                changes.push((slot, Value::String(String::new())));
            }
        }
    }
    Ok(changes)
}

/// Stage immutable credential files only after all values pass validation.
/// An error means nothing was published. After publication, even a failed
/// append returns a Published result so the UI cannot report cancellation.
pub fn commit(
    cfg: &mut Config,
    audit: &Path,
    proposed: &[(&str, Value)],
    confirmed: bool,
    stage: impl FnOnce() -> Result<(), String>,
) -> Result<Published, String> {
    let update = || -> Result<Published, Error> {
        let _owner = lock(&cfg.owner_path)?;
        let _audit = lock(audit)?;
        let mut log = open_log(audit)?;
        reconcile(&cfg.owner_path, &mut log)?;
        let batch = cfg.prepare_owner(&expanded(cfg, proposed)?, confirmed)?;
        let changes = batch.changes().to_vec();
        let marker = cfg.owner_path.with_extension("pending");
        let intent = Pending {
            before: digest(&cfg.owner_path)?,
            after: batch.digest(),
            seq: log.seq,
            prev: log.prev.clone(),
            events: changes
                .iter()
                .map(|c| super::config_change(c, Target::Owner, confirmed))
                .collect(),
        };
        stage()?;
        private::write_private(&marker, &serde_json::to_vec(&intent)?)?;
        if let Err(e) = cfg.publish_owner(batch) {
            let _ = fs::remove_file(marker);
            return Err(e.into());
        }
        let finish = || -> Result<(), Error> {
            for event in intent.events {
                log.event(event)?;
            }
            fs::remove_file(&marker)?;
            Ok(())
        };
        let warning = finish().err().map(|e| {
            format!("Settings saved. Config audit pending in {}. The next configuration update will retry it. {e}",marker.display())
        });
        Ok(Published { changes, warning })
    };
    update().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use declass_fs::fault::{Fault, inject};

    fn full() -> Fault {
        Fault {
            after_bytes: 3,
            errno: rustix::io::Errno::NOSPC,
        }
    }

    #[test]
    fn failed_batches_do_not_publish_partial_owner_settings() {
        let dir = tempfile::tempdir().unwrap();
        let owner = dir.path().join("config.toml");
        let audit = dir.path().join("audit.jsonl");
        fs::write(&owner, b"[local]\nmodel = 'old'\n").unwrap();
        let mut cfg = Config::load(&owner, None).unwrap();
        let changes = [("local.model", Value::String("new".into()))];
        let invalid = [changes[0].clone(), ("frontier.vision", Value::Integer(9))];
        assert!(
            commit(&mut cfg, &audit, &invalid, true, || panic!(
                "validation must precede staging"
            ))
            .is_err()
        );
        assert!(
            commit(&mut cfg, &audit, &changes, true, || Err(
                "cannot stage key".into()
            ))
            .is_err()
        );
        let guard = inject(&owner, |op, _| (op == "write").then(full));
        assert!(commit(&mut cfg, &audit, &changes, true, || Ok(())).is_err());
        drop(guard);
        assert_eq!(cfg.str("local.model").unwrap(), "old");
        assert_eq!(
            fs::read_to_string(&owner).unwrap(),
            "[local]\nmodel = 'old'\n"
        );
        assert!(!owner.with_extension("pending").exists());
        assert!(!audit.exists());
        fs::write(&owner, "[local]\nmodel='another operator'\n").unwrap();
        assert!(
            commit(&mut cfg, &audit, &changes, true, || panic!(
                "stale snapshot"
            ))
            .is_err()
        );
        assert_eq!(
            Config::load(&owner, None)
                .unwrap()
                .str("local.model")
                .unwrap(),
            "another operator"
        );
    }

    #[test]
    fn interrupted_audit_replays_only_the_missing_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let owner = dir.path().join("config.toml");
        let audit = dir.path().join("audit.jsonl");
        let mut cfg = Config::load(&owner, None).unwrap();
        let mut calls = 0;
        let guard = inject(&audit, move |op, _| {
            if op == "append" {
                calls += 1;
            }
            (calls == 2).then(full)
        });
        let changed = [
            ("local.model", Value::String("a".into())),
            ("frontier.model", Value::String("b".into())),
        ];
        let result = commit(&mut cfg, &audit, &changed, true, || Ok(())).unwrap();
        drop(guard);
        assert!(result.warning.unwrap().contains("Settings saved"));
        assert!(owner.with_extension("pending").exists());
        assert_eq!(
            Config::load(&owner, None)
                .unwrap()
                .str("frontier.model")
                .unwrap(),
            "b"
        );
        assert_eq!(super::super::read(&audit).unwrap().len(), 1);
        recover(&owner, &audit).unwrap();
        recover(&owner, &audit).unwrap();
        assert!(!owner.with_extension("pending").exists());
        assert!(matches!(
            super::super::verify(&audit).unwrap(),
            Verification::Intact { records: 2 }
        ));
    }
}
