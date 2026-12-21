// SPDX-License-Identifier: GPL-3.0-or-later
//! Black-box egress checks. Every target is a dedicated loopback recorder.
use declass_provider::mock_http::MockServer;
use serde_json::Value;
use std::process::{Command, Output};

struct Fixture(tempfile::TempDir);
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("owner")).unwrap();
        std::fs::create_dir(dir.path().join("repo")).unwrap();
        Self(dir)
    }
    fn configure(&self, raw: &str) {
        std::fs::write(self.0.path().join("owner/config.toml"), raw).unwrap();
    }
    fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_declass"))
            .env("DECLASS_CONFIG_HOME", self.0.path().join("owner"))
            .env("TEST_NETWORK_KEY", "fictional-sensitive-credential")
            .current_dir(self.0.path().join("repo"))
            .args(args)
            .output()
            .unwrap()
    }
    fn events(&self) -> Vec<Value> {
        let text =
            std::fs::read_to_string(self.0.path().join("owner/state/network-audit.jsonl")).unwrap();
        for secret in [
            "fictional-sensitive",
            "private-path",
            "/v1",
            "/models",
            "search?q",
        ] {
            assert!(!text.contains(secret), "{text}");
        }
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

#[test]
fn channels_are_separate_and_empty_defaults_deny_even_loopback() {
    let f = Fixture::new();
    let server = MockServer::start(&[("GET /v1/models", 200, r#"{"data":[{"id":"coder"}]}"#)]);
    let base = server.base_url();
    let authority = format!("127.0.0.1:{}", server.port);
    let cfg = format!(
        r#"
[frontier]
base_url="{base}"
api_key_env="TEST_NETWORK_KEY"
model="coder"
[local]
base_url="{base}"
model="coder"
[web.search]
backend="searxng"
searxng_url="{base}"
[mcp.servers.notes]
url="{base}/private-path"
[extensions]
advisory_urls=["{base}/private-path"]
[sandbox]
network="all"
"#
    );
    f.configure(&cfg);
    let preview = f.cli(&["privacy", "--json"]);
    let v: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(v["web_enabled"], false);
    assert_eq!(v["command_network"], "off");
    assert_eq!(v["mcp"][0]["enabled"], false);
    assert!(
        v["destinations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["admitted"] == false)
    );
    f.cli(&["doctor", "--online"]);
    f.cli(&["extensions", "advisories", "update"]);
    assert!(server.seen().is_empty());
    let events = f.events();
    for key in [
        "network.local.allow",
        "network.frontier.allow",
        "network.mcp.allow",
        "network.advisories.allow",
    ] {
        assert!(
            events
                .iter()
                .any(|e| e["channel"] == key && e["allowed"] == false),
            "{key}: {events:?}"
        );
    }
    assert!(
        events
            .iter()
            .all(|e| e["destination"].as_str().unwrap().starts_with("sha256:"))
    );
    f.configure(&format!(
        "{cfg}\n[network.frontier]\nallow=['{authority}']\n"
    ));
    f.cli(&["doctor", "--online"]);
    assert!(!server.seen().is_empty());
    assert!(
        f.events()
            .iter()
            .filter(|e| e["allowed"] == true)
            .all(|e| e["channel"] == "network.frontier.allow" && e["destination"] == authority)
    );
}

#[test]
fn grants_require_confirmation_and_cannot_be_added_by_a_project() {
    let f = Fixture::new();
    let key = "network.web.allow";
    let pair = r#"["example.org:443"]"#;
    let set = ["config", "set", key, pair];
    assert!(!f.cli(&set).status.success());
    assert!(
        !f.cli(&["config", "set", "--project", key, pair, "--confirm"])
            .status
            .success()
    );
    assert!(
        f.cli(&["config", "set", key, pair, "--confirm"])
            .status
            .success()
    );
    assert!(f.cli(&["config", "set", key, "[]"]).status.success());
    for bad in [
        "*.example.org:443",
        "example.org",
        "example.org:0",
        "user@example.org:443",
        "example.org:443/a",
        "metadata:443",
        "169.254.169.254:80",
        "127.1:443",
    ] {
        assert!(
            !f.cli(&["config", "set", key, &format!("['{bad}']"), "--confirm"])
                .status
                .success(),
            "{bad}"
        );
    }
    for (key, value) in [("network.default", "'allow'"), ("network.audit", "false")] {
        assert!(
            !f.cli(&["config", "set", key, value, "--confirm"])
                .status
                .success()
        );
    }
}

#[test]
fn audit_failure_blocks_even_an_approved_recipient() {
    let f = Fixture::new();
    let server = MockServer::start(&[("GET /private-path", 200, "[]")]);
    let port = server.port;
    f.configure(&format!("[extensions]\nadvisory_urls=['http://127.0.0.1:{port}/private-path']\n[network.advisories]\nallow=['127.0.0.1:{port}']"));
    std::fs::create_dir_all(f.0.path().join("owner/state/network-audit.jsonl")).unwrap();
    let output = f.cli(&["extensions", "advisories", "update"]);
    assert!(!output.status.success());
    assert!(server.seen().is_empty());
    std::fs::remove_dir(f.0.path().join("owner/state/network-audit.jsonl")).unwrap();
    f.cli(&["extensions", "advisories", "update"]);
    assert_eq!(server.seen().len(), 1);
    assert_eq!(f.events()[0]["allowed"], true);
}

/// Separate from CLI subprocesses. This is the only test installing a
/// process-wide transport policy in this binary.
#[tokio::test]
async fn redirects_and_proxy_requests_are_checked_before_dns() {
    use declass_boundary::view::{PassThrough, Presenter};
    use declass_network::{Channel, Policy};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct NoDns;
    impl declass_net::Resolve for NoDns {
        fn resolve(
            &self,
            _: String,
            _: u16,
        ) -> futures_util::future::BoxFuture<'static, std::io::Result<Vec<std::net::SocketAddr>>>
        {
            panic!("denied destination was resolved")
        }
    }
    let origin = MockServer::start_with_headers(
        &[("GET /redirect", 302, "")],
        &[("Location", "https://unapproved.invalid/private-path")],
    );
    let tmp = tempfile::tempdir().unwrap();
    let mut policy = Policy::new(tmp.path().to_owned());
    policy
        .set(
            Channel::Web,
            vec![format!("127.0.0.1:{}", origin.port), "crates.io:443".into()],
        )
        .unwrap();
    declass_network::install(policy).unwrap();
    let guard = PassThrough { max_bytes: 4096 }.outbound_guard();
    let web = declass_web::Web::new(declass_web::WebConfig {
        max_bytes: 4096,
        timeout: std::time::Duration::from_secs(3),
        allowlist: declass_web::guard::Allowlist::parse(&["127.0.0.1".into()]).unwrap(),
        search: None,
    })
    .with_resolver(Arc::new(NoDns));
    let address = format!("http://127.0.0.1:{}/redirect", origin.port);
    assert!(web.fetch(&guard, &address).await.is_err());
    assert_eq!(origin.seen().len(), 1);

    let proxy = declass_egress::Proxy::new(
        declass_egress::Rules::new(declass_egress::Hosts::parse(&["crates.io".into()]).unwrap()),
        Arc::new(NoDns),
        Arc::new(|_| {}),
        guard,
    );
    let (mut client, server) = tokio::io::duplex(4096);
    client
        .write_all(b"CONNECT crates.io:443 HTTP/1.1\r\nHost: crates.io:443\r\n\r\n")
        .await
        .unwrap();
    proxy
        .serve(server, &declass_egress::Refusals::default())
        .await;
    let mut reply = String::new();
    client.read_to_string(&mut reply).await.unwrap();
    assert!(
        reply.contains("403") && reply.contains("network.commands.allow"),
        "{reply}"
    );
    let log = std::fs::read_to_string(tmp.path().join("network-audit.jsonl")).unwrap();
    assert!(!log.contains("unapproved.invalid") && !log.contains("private-path"));
    assert!(
        log.lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .any(|e| e["stage"] == "resolve" && e["allowed"] == false)
    );
}
