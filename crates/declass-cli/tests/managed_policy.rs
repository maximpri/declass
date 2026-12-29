// SPDX-License-Identifier: GPL-3.0-or-later
//! Detached signatures generated once with two throwaway OpenSSH Ed25519
//! keys, namespace declass-policy-v1. Only public material is checked in.
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;

const TRUST: &str = include_str!("fixtures/managed/trust.toml");
const FIRST: &str = include_str!("fixtures/managed/policy.toml.sig.1");
const SECOND: &str = include_str!("fixtures/managed/policy.toml.sig.2");

fn bundle(root: &Path) -> String {
    let policy = include_str!("../../../examples/managed/policy.toml")
        .replace("REPLACE_START_UTC", "2020-01-01T00:00:00Z")
        .replace("REPLACE_END_UTC", "2100-01-01T00:00:00Z");
    for (file, data) in [
        ("trust.toml", TRUST),
        ("policy.toml", policy.as_str()),
        ("policy.toml.sig.1", FIRST),
        ("policy.toml.sig.2", SECOND),
    ] {
        fs::write(root.join(file), data).unwrap();
    }
    policy
}

fn check(dir: &Path, extra: &[&str], valid: bool) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_declass"))
        .current_dir(dir)
        .env("DECLASS_CONFIG_HOME", dir)
        .args(["policy", "check", "--bundle", ".", "--json"])
        .args(extra)
        .output()
        .unwrap();
    let body = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        out.status.code(),
        Some(if valid { 0 } else { 2 }),
        "{body} {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    for private in [
        "127.0.0.1",
        "approved-local-coder",
        "ssh-ed25519",
        "sensitive-fixture",
        dir.to_str().unwrap(),
    ] {
        assert!(!body.contains(private), "{body}");
    }
    let result: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(result["verified"], valid);
    assert_eq!(result["scope"], "candidate");
    result
}

#[test]
fn offline_candidate_check_is_distinct_from_machine_enrollment() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let policy = bundle(root);
    fs::write(root.join("config.toml"), "sensitive-fixture = [").unwrap();
    let digest = declass_fs::sha256_hex(policy.as_bytes());
    let trust = declass_fs::sha256_hex(TRUST.as_bytes());
    let v = check(
        root,
        &[
            "--require-local",
            "--expect-sha256",
            &digest,
            "--expect-trust-sha256",
            &trust,
        ],
        true,
    );
    assert_eq!(v["policy_sha256"], digest);
    assert_eq!(v["trust_sha256"], trust);
    assert_eq!(v["signer_sha256"].as_array().unwrap().len(), 2);
    assert_eq!(v["restricted_local"], true);
    check(root, &["--expect-sha256", "obsolete"], false);
    check(root, &["--expect-trust-sha256", "obsolete"], false);
    assert!(!root.join("state").exists() && !root.join(".declass").exists());
    // The candidate path is unavailable on commands which could use a policy.
    let run = Command::new(env!("CARGO_BIN_EXE_declass"))
        .current_dir(root)
        .args(["run", "--bundle", ".", "task"])
        .output()
        .unwrap();
    assert!(!run.status.success());
    assert!(String::from_utf8_lossy(&run.stderr).contains("--bundle"));
}

#[test]
fn a_bad_bundle_never_becomes_an_unmanaged_success() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let text = bundle(root);
    let first = TRUST.lines().find(|s| s.contains("ssh-ed25519")).unwrap();
    let second = TRUST.lines().rfind(|s| s.contains("ssh-ed25519")).unwrap();
    for (file, data) in [
        ("policy.toml", format!("{text}\n# sensitive-fixture\n")),
        ("policy.toml.sig.2", FIRST.into()),
        ("policy.toml.sig.1", "sensitive-fixture".into()),
        ("trust.toml", TRUST.replace(second, first)),
        ("trust.toml", TRUST.replace("quorum = 2", "quorum = 1")),
        (
            "trust.toml",
            TRUST.replace("minimum_version = 1", "minimum_version = 2"),
        ),
        (
            "trust.toml",
            TRUST.replace("restricted-workstation", "another-group"),
        ),
        (
            "trust.toml",
            format!("{TRUST}\nunrecognized = 'sensitive-fixture'"),
        ),
        ("policy.toml", "x".repeat(256 * 1024 + 1)),
    ] {
        fs::write(root.join(file), data).unwrap();
        check(root, &[], false);
        bundle(root);
    }
    fs::remove_file(root.join("policy.toml.sig.2")).unwrap();
    check(root, &[], false);
    fs::rename(root.join("policy.toml.sig.1"), root.join("saved")).unwrap();
    fs::write(root.join("policy.toml.sig.2"), SECOND).unwrap();
    std::os::unix::fs::symlink(root.join("saved"), root.join("policy.toml.sig.1")).unwrap();
    check(root, &[], false);
}

#[test]
fn bounded_enrollment_cannot_claim_the_restricted_profile() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    bundle(root);
    fs::write(
        root.join("trust.toml"),
        TRUST.replace("restricted-local", "bounded"),
    )
    .unwrap();
    let result = check(root, &[], true);
    assert_eq!(result["restricted_local"], false);
    check(root, &["--require-local"], false);
}
