// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use declass_boundary::audit::AuditEvent;
use ring::signature::{Ed25519KeyPair, KeyPair};

#[test]
fn limited_surface_rejects_alternate_entrypoints_and_arbitrary_bundles() {
    for cmd in [
        "history",
        "resume",
        "setup",
        "login",
        "acp",
        "purge",
        "recover",
        "plugins",
        "config",
        "--no-privacy",
    ] {
        assert!(Options::try_parse_from(["enterprise", cmd]).is_err());
    }
    assert!(Options::try_parse_from(["enterprise", "policy", "check", "--bundle", "."]).is_err());
    assert!(Options::try_parse_from(["enterprise", "scan", "--worker", "a"]).is_err());
    assert!(Options::try_parse_from(["enterprise", "run", "private prompt"]).is_err());
    for command in [
        "compliance evidence",
        "policy check",
        "retention status",
        "identity status",
        "audit health",
        "audit verify",
        "doctor",
        "scan",
    ] {
        assert!(
            Options::try_parse_from(format!("enterprise {command} --json").split_whitespace())
                .is_ok()
        );
    }
}

#[test]
fn receipts_bind_request_expiry_and_customer_key() {
    let key = Ed25519KeyPair::from_seed_unchecked(&[4; 32]).unwrap();
    let request = b"request-with-fresh-challenge";
    let body=json!({"schema":1,"request_sha256":digest(request),"principal":{"organization":"o","device":"d","actor":"a","role":"developer"},"expires":1010,"head":"0".repeat(64),"data":{}}).to_string();
    let bytes = serde_json::to_vec(&Envelope {
        signature: hex::encode(key.sign(body.as_bytes()).as_ref()),
        body,
    })
    .unwrap();
    let public = key.public_key().as_ref();
    assert!(verify(&bytes, request, public, 1000).is_ok());
    assert!(verify(&bytes, b"another", public, 1000).is_err());
    assert!(verify(&bytes, request, public, 1010).is_err());
    assert!(verify(&bytes, request, &[1; 32], 1000).is_err());
    assert!(verify(&bytes, request, public, 1).is_err());
}

#[derive(Default)]
struct Sink(Mutex<Vec<(&'static str, u64)>>);
impl RequiredAudit for Sink {
    fn accept(&self, kind: &'static str, value: u64) -> Result<(), String> {
        self.0.lock().unwrap().push((kind, value));
        if kind == "approval" {
            Err("service unavailable".into())
        } else {
            Ok(())
        }
    }
}

#[test]
fn no_payload_reaches_mandatory_log_and_failure_is_sticky() {
    let sink = Arc::new(Sink::default());
    let audit = AuditHandle::new(AuditLog::minimized(sink.clone()));
    let private = "fictional_marker";
    let record = audit
        .append(
            private,
            private,
            json!({"input":private}),
            vec![private.into()],
        )
        .unwrap();
    assert!(!serde_json::to_string(&record).unwrap().contains(private));
    assert!(
        audit
            .try_record(AuditEvent::Approval {
                tool: private.into(),
                risk: private.into(),
                path: Some(private.into()),
                approved: true,
                decided_by: private.into()
            })
            .is_err()
    );
    assert!(audit.checkpoint("tool_authorized", 1).is_err());
    assert!(audit.append(private, private, json!({}), vec![]).is_err());
    assert_eq!(
        *sink.0.lock().unwrap(),
        [("model_request", 1), ("approval", 1)]
    );
}

#[test]
fn seal_is_exclusive_and_retention_only_removes_selected_archives() {
    let temp = tempfile::tempdir().unwrap();
    let ws = temp.path();
    let _lock = declass_fs::lock::WorkspaceLock::acquire(ws).unwrap();
    let id = "1".repeat(32);
    let active = storage::begin(ws, &id).unwrap();
    let marker = "SYNTHETIC_ARCHIVE_VALUE";
    fs::write(active.join("private-file-name"), marker).unwrap();
    assert!(storage::begin(ws, &id).is_err());
    storage::seal(&active, &id, &"ab".repeat(32)).unwrap();
    assert!(!active.exists());
    let archive = ws.join(format!(".declass/enterprise/sealed/{id}.dce"));
    let bytes = fs::read(&archive).unwrap();
    assert!(bytes.starts_with(b"DCE1"));
    for text in [marker, "private-file-name"] {
        assert!(!bytes.windows(text.len()).any(|w| w == text.as_bytes()));
    }
    assert!(storage::remove_expired(ws, &["../".into()]).is_err());
    assert_eq!(storage::remove_expired(ws, &["2".repeat(32)]).unwrap(), 0);
    assert!(archive.exists());
    assert_eq!(storage::remove_expired(ws, &[id]).unwrap(), 1);
    assert!(!archive.exists());
}

#[tokio::test]
async fn mandatory_review_blocks_exclusions_without_persisting_private_reports() {
    let ws = tempfile::tempdir().unwrap();
    fs::write(ws.path().join("test.rs"), "fn main() {}").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let scan = || async {
        let audit = AuditHandle::new(AuditLog::minimized(Arc::new(Sink::default())));
        let settings = declass_agent::review::Settings {
            enabled: true,
            block_incomplete: true,
            block_high: true,
            rules_only: true,
            ..Default::default()
        };
        declass_agent::review::repository(
            ws.path(),
            dir.path(),
            settings,
            &PassThrough { max_bytes: 60000 },
            &audit,
            || false,
        )
        .await
        .unwrap()
    };
    assert!(!scan().await.blocked);
    fs::create_dir(ws.path().join("vendor")).unwrap();
    let blocked = scan().await;
    assert!(
        blocked.blocked
            && blocked.incomplete
            && blocked.coverage_gaps.contains("excluded_directories")
    );
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "disposable signed deployment provisioned by tools/enterprise/smoke.py"]
async fn fixture() {
    let path = PathBuf::from(std::env::var_os("DECLASS_TEST_ROOT").unwrap());
    let opts = Options::parse_from(std::iter::once("enterprise".to_owned()).chain(
        serde_json::from_str::<Vec<String>>(&std::env::var("DECLASS_TEST_ARGS").unwrap()).unwrap(),
    ));
    let result = dispatch(
        opts,
        Installation {
            path,
            fixture: true,
        },
    )
    .await;
    println!("FIXTURE_EXIT={}", result.unwrap());
}

#[test]
fn human_output_is_explicit_and_does_not_render_receipt_contents() {
    let parse = |args: &str| Options::try_parse_from(args.split_whitespace());
    assert!(!parse("enterprise scan").unwrap().human);
    assert!(parse("enterprise scan --human").unwrap().human);
    assert!(parse("enterprise scan --human --json").is_err());
    let r = Envelope {
        body: "PRIVATE_BODY".into(),
        signature: "PRIVATE_SIGNATURE".into(),
    };
    let text = summary(
        Command::Scan.title(),
        "Blocked",
        "Check enrollment.",
        Some(&r),
    );
    assert!(text.contains("Repository scan") && text.contains("Receipt reference"));
    assert!(!text.contains("PRIVATE"));
    assert!(!summary("Test", "Denied", "Check enrollment.", None).contains("reference"));
}
