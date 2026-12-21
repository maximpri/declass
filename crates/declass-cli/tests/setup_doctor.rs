// SPDX-License-Identifier: GPL-3.0-or-later
//! `declass doctor`, `declass config preset` and the no-config bootstrap through the
//! binary, against a scripted loopback server. No test calls a real model: the
//! scripted servers answer model listings and, for the online cache check, a
//! canned stream. Runs without a usable frontier fail before starting.

use declass_boundary::audit::{AuditEvent, AuditLog, Verification, run_anchors, verify};
use declass_provider::mock_http::MockServer;
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

struct Env {
    _dir: tempfile::TempDir,
    home: PathBuf,
    ws: PathBuf,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let (home, ws) = (root.join("owner"), root.join("ws"));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();
    let git = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&ws)
        .status()
        .unwrap();
    assert!(git.success());
    Env {
        _dir: dir,
        home,
        ws,
    }
}

fn declass_with(e: &Env, args: &[&str], vars: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_declass"));
    c.args(args)
        .arg("--workspace")
        .arg(&e.ws)
        .env("DECLASS_CONFIG_HOME", &e.home)
        .env_remove("ZAI_API_KEY")
        .env_remove("DECLASS_LOCAL_PORTS");
    for (k, v) in vars {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn declass(e: &Env, args: &[&str]) -> Output {
    declass_with(e, args, &[])
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn owner_config(e: &Env, toml: &str) {
    std::fs::write(e.home.join("config.toml"), toml).unwrap();
}

/// `declass doctor --json` and the status of each named check.
fn doctor(e: &Env, args: &[&str], vars: &[(&str, &str)]) -> (i32, Value) {
    let mut all = vec!["doctor", "--json"];
    all.extend_from_slice(args);
    let o = declass_with(e, &all, vars);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("{}", text(&o)));
    (o.status.code().unwrap(), v)
}

fn status<'a>(report: &'a Value, name: &str) -> &'a str {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no check {name}: {report}"))["status"]
        .as_str()
        .unwrap()
}

fn configured(e: &Env, server: &MockServer, model: &str) {
    owner_config(
        e,
        &format!(
            "[network]\nfrontier.allow=['127.0.0.1:{port}']\nlocal.allow=['127.0.0.1:{port}']\nweb.allow=['127.0.0.1:{port}']\n[frontier]\nbase_url = \"{u}\"\nmodel = \"glm-5.3-flash\"\napi_key_env = \"ZAI_API_KEY\"\n[local]\nbase_url = \"{u}\"\nmodel = \"{model}\"\n",
            u = server.base_url(),
            port = server.port
        ),
    );
}

const LISTING: &str = r#"{"data":[{"id":"coder","max_model_len":65536},{"id":"glm-5.3-flash"}]}"#;

/// A Chat Completions stream whose usage reports `cached` cached prompt tokens.
fn chat_reply(cached: u64) -> String {
    let usage = serde_json::json!({"choices": [], "usage": {"prompt_tokens": 5200,
        "completion_tokens": 1, "prompt_tokens_details": {"cached_tokens": cached}}});
    format!(
        "data: {}\n\ndata: {usage}\n\ndata: [DONE]\n\n",
        serde_json::json!({"choices": [{"delta": {"content": "ok"}, "finish_reason": "stop"}]})
    )
}

fn detail<'a>(report: &'a Value, name: &str) -> &'a str {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no check {name}: {report}"))["detail"]
        .as_str()
        .unwrap()
}

#[test]
fn offline_doctor_uses_no_network_and_never_prints_the_key() {
    let e = env();
    let server = MockServer::start(&[("GET /v1/models", 200, LISTING)]);
    configured(&e, &server, "coder");
    let (code, report) = doctor(&e, &[], &[]);
    assert_eq!(status(&report, "frontier key"), "fail", "{report}");
    assert_eq!(code, 2);
    assert_eq!(status(&report, "local endpoint"), "pass");
    assert_eq!(status(&report, "local server"), "skip");
    assert_eq!(status(&report, "frontier model"), "skip");
    assert_eq!(status(&report, "frontier cache"), "skip");
    assert_eq!(status(&report, "local cache"), "skip");
    assert_eq!(status(&report, "sandbox"), "pass");
    assert_eq!(status(&report, "git"), "pass");
    assert_eq!(status(&report, "audit"), "pass");

    let secret = "sk-doctor-test-4f9a1c";
    let (_, report) = doctor(&e, &[], &[("ZAI_API_KEY", secret)]);
    assert_eq!(status(&report, "frontier key"), "pass");
    let o = declass_with(&e, &["doctor"], &[("ZAI_API_KEY", secret)]);
    assert!(!text(&o).contains(secret) && !report.to_string().contains(secret));
    assert!(text(&o).contains("PASS  frontier key"), "{}", text(&o));
    assert!(
        server.seen().is_empty(),
        "offline doctor contacted {:?}",
        server.seen()
    );
    assert!(
        !e.ws.join(".declass").exists(),
        "doctor wrote workspace state"
    );
}

#[test]
fn online_doctor_lists_models_context_and_cache_reuse() {
    let e = env();
    let reply = chat_reply(4800);
    let server = MockServer::start(&[
        ("GET /v1/models", 200, LISTING),
        ("POST /v1/chat/completions", 200, &reply),
    ]);
    configured(&e, &server, "coder");
    let (code, report) = doctor(&e, &["--online"], &[("ZAI_API_KEY", "k")]);
    for (name, want) in [
        ("frontier model", "pass"),
        ("frontier cache", "pass"),
        ("local server", "pass"),
        ("local context", "pass"),
        ("local cache", "pass"),
        // The mock answers "ok" to the test images: it does not read them,
        // and local.vision is false, as it should be. The frontier is not
        // shown images while frontier.vision is false.
        ("local vision", "pass"),
        ("frontier vision", "skip"),
    ] {
        assert_eq!(status(&report, name), want, "{name}: {report}");
    }
    assert!(
        detail(&report, "frontier cache").contains("read 4800 of 5200 input tokens"),
        "{report}"
    );
    assert!(
        detail(&report, "local vision").contains("does not read images"),
        "{report}"
    );
    // Loopback plain HTTP to the frontier is allowed; nothing else warns.
    assert!(code <= 1, "{report}");
    let seen = server.seen();
    // Model calls: two identical prompts each to the frontier and the local
    // model, and two generated images to the local model.
    let posts: Vec<_> = seen.iter().filter(|r| r.method == "POST").collect();
    assert_eq!(posts.len(), 6, "{seen:?}");
    assert!(posts.iter().all(|r| r.path == "/v1/chat/completions"));
    assert!(seen.iter().any(|r| r.path == "/v1/models" && r.bearer));

    // No cached tokens on the repeat: a warning with the fix.
    let uncached = chat_reply(0);
    let cold = MockServer::start(&[
        ("GET /v1/models", 200, LISTING),
        ("POST /v1/chat/completions", 200, &uncached),
    ]);
    configured(&e, &cold, "coder");
    let (code, report) = doctor(&e, &["--online"], &[("ZAI_API_KEY", "k")]);
    assert_eq!(status(&report, "frontier cache"), "warn", "{report}");
    assert_eq!(status(&report, "local cache"), "warn", "{report}");
    assert_eq!(code, 1);
    configured(&e, &server, "coder");

    // A model the server does not list fails with the fix naming one it does.
    configured(&e, &server, "missing");
    let (code, report) = doctor(&e, &["--online"], &[("ZAI_API_KEY", "k")]);
    assert_eq!(code, 2);
    assert_eq!(status(&report, "local server"), "fail");
    let check = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "local server")
        .unwrap();
    assert!(check["fix"].as_str().unwrap().contains("coder"), "{check}");
}

#[test]
fn doctor_fails_a_refused_local_endpoint_and_does_not_contact_it() {
    let e = env();
    // TEST-NET-1 (never routed), allowlisted but plain HTTP without the opt-in.
    owner_config(
        &e,
        "[local]\nbase_url = \"http://192.0.2.1:9/v1\"\nallowlist = [\"192.0.2.1:9\"]\n",
    );
    let (code, report) = doctor(&e, &["--online"], &[]);
    assert_eq!(code, 2);
    assert_eq!(status(&report, "local endpoint"), "fail");
    assert_eq!(status(&report, "local server"), "skip");
    let o = declass(&e, &["doctor"]);
    assert!(
        text(&o).contains("local.allow_plaintext = true"),
        "{}",
        text(&o)
    );
}

#[test]
fn setup_validates_an_existing_local_endpoint_before_sending_its_key() {
    let e = env();
    let proxy = MockServer::start(&[("GET http://192.0.2.1:9/v1/models", 200, LISTING)]);
    let proxy_url = format!("http://127.0.0.1:{}", proxy.port);
    for (policy, refusal) in [
        ("", "neither loopback nor allowlisted"),
        (
            "allowlist = [\"192.0.2.1:9\"]\n",
            "remote host over plain HTTP",
        ),
    ] {
        let config = format!(
            "[frontier]\nbase_url = {:?}\n[local]\nbase_url = \"http://192.0.2.1:9/v1\"\napi_key_env = \"DECLASS_SETUP_TEST_KEY\"\n{policy}",
            proxy.base_url()
        );
        owner_config(&e, &config);
        let output = declass_with(
            &e,
            &["setup", "--local-model", "coder", "--yes"],
            &[
                ("HTTP_PROXY", &proxy_url),
                ("http_proxy", &proxy_url),
                ("NO_PROXY", ""),
                ("no_proxy", ""),
                ("DECLASS_SETUP_TEST_KEY", "local-setup-key-must-not-leave"),
            ],
        );
        assert!(!output.status.success(), "{}", text(&output));
        assert!(text(&output).contains(refusal), "{}", text(&output));
        assert!(!text(&output).contains("local-setup-key-must-not-leave"));
        assert!(proxy.seen().is_empty(), "refused endpoint was contacted");
        assert_eq!(
            std::fs::read_to_string(e.home.join("config.toml")).unwrap(),
            config,
            "refused setup changed owner settings"
        );
    }
}

#[test]
fn doctor_verifies_recent_audit_logs_and_anchors() {
    let e = env();
    let write = |id: &str, anchored: bool| {
        let log = e.ws.join(".declass/audit").join(format!("{id}.jsonl"));
        let mut a = if anchored {
            AuditLog::open_anchored(&log, &run_anchors(&e.home.join("state"), &e.ws, id)).unwrap()
        } else {
            AuditLog::open(&log).unwrap()
        };
        a.event(AuditEvent::RunStart {
            mode: "hybrid".into(),
            boundary: true,
        })
        .unwrap();
        a.append("https://f/v1", "m", serde_json::json!({"n": 1}), vec![])
            .unwrap();
        log
    };
    let log = write("r1", true);
    assert_eq!(status(&doctor(&e, &[], &[]).1, "audit"), "pass");
    write("r2", false);
    assert_eq!(status(&doctor(&e, &[], &[]).1, "audit"), "warn");
    // An edited record breaks the chain.
    let edited = std::fs::read_to_string(&log)
        .unwrap()
        .replace("\"n\":1", "\"n\":2");
    std::fs::write(&log, edited).unwrap();
    let (code, report) = doctor(&e, &[], &[]);
    assert_eq!(status(&report, "audit"), "fail", "{report}");
    assert_eq!(code, 2);
}

#[test]
fn online_doctor_speaks_the_frontier_dialect() {
    let e = env();
    let stream: String = [
        r#"{"type":"message_start","message":{"id":"m","model":"claude-opus-5-5","usage":{"input_tokens":20,"cache_read_input_tokens":5100,"cache_creation_input_tokens":0,"output_tokens":1}}}"#,
        r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"ok"}}"#,
        r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}"#,
        r#"{"type":"message_stop"}"#,
    ]
    .iter()
    .map(|d| format!("data: {d}\n\n"))
    .collect();
    let server = MockServer::start(&[
        (
            "GET /v1/models",
            200,
            r#"{"data":[{"id":"claude-opus-5-5","type":"model"}],"has_more":false}"#,
        ),
        ("POST /v1/messages", 200, &stream),
    ]);
    owner_config(
        &e,
        &format!(
            "[network.frontier]\nallow=['127.0.0.1:{1}']\n[frontier]\nbase_url = \"{}\"\nmodel = \"claude-opus-5-5\"\ndialect = \"anthropic\"\n",
            server.base_url(),
            server.port
        ),
    );
    let (_, report) = doctor(&e, &["--online"], &[("ZAI_API_KEY", "k")]);
    assert!(
        detail(&report, "frontier").contains("dialect anthropic"),
        "{report}"
    );
    assert_eq!(status(&report, "frontier model"), "pass", "{report}");
    assert_eq!(status(&report, "frontier cache"), "pass", "{report}");
    assert!(
        detail(&report, "frontier cache").contains("read 5100 of 5120"),
        "{report}"
    );
    let seen = server.seen();
    assert_eq!(
        seen.iter().filter(|r| r.path == "/v1/messages").count(),
        2,
        "{seen:?}"
    );
    // Anthropic takes the key in x-api-key, never as a bearer token.
    assert!(seen.iter().all(|r| !r.bearer), "{seen:?}");

    // frontier.vision on, and a model that does not read the test images
    // (it answers "ok"): the setting fails with the fix.
    owner_config(
        &e,
        &format!(
            "[network.frontier]\nallow=['127.0.0.1:{1}']\n[frontier]\nbase_url = \"{}\"\nmodel = \"claude-opus-5-5\"\ndialect = \"anthropic\"\nvision = true\n",
            server.base_url(),
            server.port
        ),
    );
    let (code, report) = doctor(&e, &["--online"], &[("ZAI_API_KEY", "k")]);
    assert_eq!(status(&report, "frontier vision"), "fail", "{report}");
    assert!(
        detail(&report, "frontier vision").contains("did not read the test images"),
        "{report}"
    );
    assert_eq!(code, 2);
    assert_eq!(
        server
            .seen()
            .iter()
            .filter(|r| r.path == "/v1/messages")
            .count(),
        6
    );
}

#[test]
fn frontier_presets_set_endpoint_model_key_and_dialect_through_the_audited_path() {
    let e = env();
    let list = declass(&e, &["config", "preset"]);
    for name in [
        "zai",
        "anthropic",
        "openai",
        "https://api.anthropic.com/v1",
        "responses",
    ] {
        assert!(text(&list).contains(name), "{name}: {}", text(&list));
    }
    // A new endpoint loosens privacy: refused without --confirm, nothing written.
    let refused = declass(&e, &["config", "preset", "anthropic"]);
    assert_eq!(refused.status.code(), Some(2), "{}", text(&refused));
    assert!(!e.home.join("config.toml").exists());
    let ported = declass(
        &e,
        &["config", "preset", "openai", "--port", "1", "--confirm"],
    );
    assert!(!ported.status.success());

    let applied = declass_with(
        &e,
        &["config", "preset", "anthropic", "--confirm"],
        &[("ANTHROPIC_API_KEY", "")],
    );
    assert!(applied.status.success(), "{}", text(&applied));
    assert!(
        text(&applied).contains("ANTHROPIC_API_KEY is not set"),
        "{}",
        text(&applied)
    );
    for (key, want) in [
        ("frontier.base_url", "\"https://api.anthropic.com/v1\""),
        ("frontier.model", "\"claude-sonnet-5-5\""),
        ("frontier.api_key_env", "\"ANTHROPIC_API_KEY\""),
        ("frontier.dialect", "\"anthropic\""),
        ("frontier.vision", "true"),
        ("frontier.auth", "\"api_key\""),
    ] {
        assert_eq!(
            text(&declass(&e, &["config", "get", key])).trim(),
            want,
            "{key}"
        );
    }
    // One audited record per setting the preset writes.
    let log = e.home.join("state/config-audit.jsonl");
    assert_eq!(verify(&log).unwrap(), Verification::Intact { records: 6 });

    // --model replaces the preset's model.
    let openai = declass(
        &e,
        &[
            "config",
            "preset",
            "openai",
            "--model",
            "gpt-5.4",
            "--confirm",
        ],
    );
    assert!(openai.status.success(), "{}", text(&openai));
    assert_eq!(
        text(&declass(&e, &["config", "get", "frontier.model"])).trim(),
        "\"gpt-5.4\""
    );
    assert_eq!(
        text(&declass(&e, &["config", "get", "frontier.dialect"])).trim(),
        "\"responses\""
    );
    // A project may not choose the frontier's dialect.
    std::fs::create_dir_all(e.ws.join(".declass")).unwrap();
    std::fs::write(
        e.ws.join(".declass/config.toml"),
        "[frontier]\ndialect = \"chat\"\n",
    )
    .unwrap();
    assert!(!declass(&e, &["config", "list"]).status.success());
}

#[test]
fn a_preset_goes_through_the_audited_loosening_path() {
    let e = env();
    let list = declass(&e, &["config", "preset"]);
    assert!(list.status.success());
    for name in ["ollama", "lmstudio", "llamacpp", "vllm", "omlx", "mlx"] {
        assert!(text(&list).contains(name), "{name}");
    }
    assert!(!declass(&e, &["config", "preset", "nope"]).status.success());

    // Changing the endpoint loosens privacy: shown, refused, nothing written.
    let refused = declass(&e, &["config", "preset", "ollama", "--model", "qwen3:8b"]);
    assert_eq!(refused.status.code(), Some(2), "{}", text(&refused));
    assert!(text(&refused).contains("+ \"http://127.0.0.1:11434/v1\""));
    assert!(!e.home.join("config.toml").exists());

    let applied = declass(
        &e,
        &[
            "config",
            "preset",
            "ollama",
            "--model",
            "qwen3:8b",
            "--confirm",
        ],
    );
    assert!(applied.status.success(), "{}", text(&applied));
    let owner = std::fs::read_to_string(e.home.join("config.toml")).unwrap();
    assert!(owner.contains("http://127.0.0.1:11434/v1") && owner.contains("qwen3:8b"));
    let log = e.home.join("state/config-audit.jsonl");
    assert_eq!(verify(&log).unwrap(), Verification::Intact { records: 3 });
    // Local presets also set the backend's key variable (empty for Ollama),
    // so each of the three configuration writes must be confirmed and audited.
    let records: Vec<Value> = std::fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for (record, (key, new)) in records.iter().zip([
        ("local.base_url", "\"http://127.0.0.1:11434/v1\""),
        ("local.api_key_env", "\"\""),
        ("local.model", "\"qwen3:8b\""),
    ]) {
        assert_eq!(record["event"]["key"], key);
        assert_eq!(record["event"]["new"], new);
        assert_eq!(record["event"]["file"], "owner");
        assert_eq!(record["event"]["confirmed"], true);
    }

    let ported = declass(
        &e,
        &[
            "config",
            "preset",
            "llamacpp",
            "--port",
            "9090",
            "--confirm",
        ],
    );
    assert!(ported.status.success(), "{}", text(&ported));
    assert!(text(&ported).contains("local.model is still \"qwen3:8b\""));
    let get = declass(&e, &["config", "get", "local.base_url"]);
    assert_eq!(text(&get).trim(), "\"http://127.0.0.1:9090/v1\"");
}

#[test]
fn bootstrap_asks_when_the_choice_is_ambiguous_or_empty() {
    let e = env();
    // A cloud model is set up (a closed loopback port); a local model is not.
    let frontier = "[frontier]\nbase_url = \"http://127.0.0.1:9/v1\"\nmodel = \"m\"\n";
    let two = MockServer::start(&[("GET /v1/models", 200, r#"{"data":[{"id":"a"},{"id":"b"}]}"#)]);
    let port = two.port.to_string();
    let frontier = format!("[network.local]\nallow=['127.0.0.1:{port}']\n{frontier}");
    owner_config(&e, &frontier);
    let o = declass_with(&e, &["run", "task"], &[("DECLASS_LOCAL_PORTS", &port)]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let out = text(&o);
    for shown in [
        "no local model endpoint is configured",
        "found OpenAI-compatible server",
        &format!(
            "declass config set local.base_url '\"{}\"' --confirm",
            two.base_url()
        ),
        "declass config set local.model '\"b\"'",
    ] {
        assert!(out.contains(shown), "{shown}: {out}");
    }
    assert_eq!(
        std::fs::read_to_string(e.home.join("config.toml")).unwrap(),
        frontier,
        "bootstrap wrote config"
    );
    assert!(!e.ws.join(".declass").exists(), "a run started");

    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
        .to_string();
    let o = declass_with(&e, &["run", "task"], &[("DECLASS_LOCAL_PORTS", &closed)]);
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o).contains("declass config preset"), "{}", text(&o));
    assert!(text(&o).contains("`declass setup`"), "{}", text(&o));

    // A configured endpoint is used as configured: no probing.
    owner_config(
        &e,
        &format!("{frontier}[local]\nbase_url = \"http://192.0.2.1:9/v1\"\n"),
    );
    let o = declass_with(&e, &["run", "task"], &[("DECLASS_LOCAL_PORTS", &port)]);
    assert!(
        !text(&o).contains("looking for a local server"),
        "{}",
        text(&o)
    );
}

#[test]
fn without_a_usable_cloud_model_nothing_is_probed_or_recorded() {
    let e = env();
    // Where bootstrap would find a local server.
    let trap = MockServer::start(&[("GET /v1/models", 200, r#"{"data":[{"id":"solo"}]}"#)]);
    let port = trap.port.to_string();
    let vars = [("DECLASS_LOCAL_PORTS", port.as_str())];
    // A fresh install: one message says what to do, for a run and a session
    // without a terminal alike.
    for args in [&["run", "task"][..], &["task"]] {
        let o = declass_with(&e, args, &vars);
        let out = text(&o);
        assert_eq!(o.status.code(), Some(1), "{out}");
        assert!(
            out.contains("no cloud model is set up: run `declass setup`"),
            "{out}"
        );
        assert!(out.contains("`--mode local-only`"), "{out}");
        assert!(!out.contains("looking for a local server"), "{out}");
    }
    // A cloud model whose key variable this environment does not set.
    owner_config(
        &e,
        "[frontier]\nbase_url = \"http://127.0.0.1:9/v1\"\nmodel = \"m\"\napi_key_env = \"DECLASS_TEST_UNSET_FRONTIER_KEY\"\n",
    );
    let o = declass_with(&e, &["run", "task"], &vars);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(
        text(&o).contains("DECLASS_TEST_UNSET_FRONTIER_KEY is not set in this environment"),
        "{}",
        text(&o)
    );
    assert!(trap.seen().is_empty(), "{:?}", trap.seen());
    assert!(!e.ws.join(".declass").exists(), "a run was recorded");
}

#[test]
fn a_setup_that_finds_nothing_says_so_and_fails() {
    let e = env();
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
        .to_string();
    // No provider key in the environment (an empty variable is none), no local server.
    let mut vars = vec![("DECLASS_LOCAL_PORTS", closed.as_str())];
    for key in [
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "OPENROUTER_API_KEY",
        "DEEPSEEK_API_KEY",
        "XAI_API_KEY",
        "MISTRAL_API_KEY",
        "GROQ_API_KEY",
        "CEREBRAS_API_KEY",
        "TOGETHER_API_KEY",
        "FIREWORKS_API_KEY",
        "DASHSCOPE_API_KEY",
    ] {
        vars.push((key, ""));
    }
    let o = declass_with(&e, &["setup", "--yes"], &vars);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(
        text(&o).contains("Declass is not set up yet"),
        "{}",
        text(&o)
    );
    assert!(!text(&o).contains("no settings to change"), "{}", text(&o));
    assert!(!e.home.join("config.toml").exists());
}

#[test]
fn bootstrap_uses_a_single_server_for_this_run_only() {
    let e = env();
    let one = MockServer::start(&[("GET /v1/models", 200, r#"{"data":[{"id":"solo"}]}"#)]);
    // A rejected address, which could contain a secret, must never reach
    // the run manifest, nor should a failed preflight probe the local model.
    owner_config(
        &e,
        "[frontier]\nbase_url='http://127.0.0.1:9/v1?refused'\nmodel='m'\n",
    );
    let port = one.port.to_string();
    let o = declass_with(&e, &["run", "task"], &[("DECLASS_LOCAL_PORTS", &port)]);
    assert!(!o.status.success());
    assert!(
        text(&o)
            .contains("model endpoint must be HTTP(S), without URL credentials, query or fragment")
    );
    assert!(one.seen().is_empty());
    assert!(!e.ws.join(".declass/runs").exists());

    // With a valid frontier bootstrap succeeds. Stop on its first model
    // request so the test needs no scripted conversation.
    let frontier = MockServer::start(&[("POST /v1/chat/completions", 401, "{}")]);
    owner_config(
        &e,
        &format!(
            "[network]\nfrontier.allow=['127.0.0.1:{1}']\nlocal.allow=['127.0.0.1:{port}']\n[frontier]\nbase_url='{}'\nmodel='m'\n",
            frontier.base_url(),
            frontier.port
        ),
    );
    let o = declass_with(&e, &["run", "task"], &[("DECLASS_LOCAL_PORTS", &port)]);
    let out = text(&o);
    assert!(
        out.contains(&format!(
            "using solo at {} for this run only",
            one.base_url()
        )),
        "{out}"
    );
    assert!(!o.status.success(), "{out}");
    let owner = std::fs::read_to_string(e.home.join("config.toml")).unwrap();
    assert!(!owner.contains("solo"), "bootstrap wrote config");
    let run = std::fs::read_dir(e.ws.join(".declass/runs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(run.join("run.json")).unwrap()).unwrap();
    assert_eq!(manifest["local"]["base_url"], one.base_url());
    assert_eq!(manifest["local"]["model"], "solo");
    assert_eq!(manifest["providers"]["local"]["endpoint"], one.base_url());
    assert_eq!(
        manifest["providers"]["frontier"]["endpoint"],
        frontier.base_url()
    );
}

fn check<'a>(report: &'a Value, name: &str) -> &'a Value {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no check {name}: {report}"))
}

#[test]
fn doctor_shows_the_approval_mode_and_notes_release_keys_in_a_development_build() {
    let e = env();
    let (_, report) = doctor(&e, &[], &[]);
    let approval = check(&report, "approval");
    assert_eq!(approval["status"], "pass");
    assert!(approval["detail"].as_str().unwrap().starts_with("off"));
    // A development build: no release has been published, so no warning.
    let keys = check(&report, "release keys");
    assert_eq!(keys["status"], "skip", "{keys}");
    assert!(
        keys["detail"]
            .as_str()
            .unwrap()
            .contains("development build")
    );
    assert!(keys["fix"].as_str().unwrap().contains("verify-release.sh"));
    assert!(
        check(&report, "version")["detail"]
            .as_str()
            .unwrap()
            .contains("development build")
    );

    owner_config(&e, "[oversight]\napprove = \"risky\"\n");
    std::fs::write(
        e.home.join("allowed_signers"),
        "# release signers\nrelease@declass namespaces=\"declass-release\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n",
    )
    .unwrap();
    let (_, report) = doctor(&e, &[], &[]);
    assert!(
        check(&report, "approval")["detail"]
            .as_str()
            .unwrap()
            .starts_with("risky")
    );
    let keys = check(&report, "release keys");
    assert_eq!(keys["status"], "pass", "{keys}");
    assert!(
        keys["detail"]
            .as_str()
            .unwrap()
            .starts_with("1 release signer")
    );
}

#[test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn doctor_starts_configured_mcp_servers_and_config_lists_them() {
    let e = env();
    let mut servers = toml::Table::new();
    let mut add = |name: &str, fields: &[(&str, toml::Value)]| {
        servers.insert(
            name.into(),
            toml::Value::Table(
                fields
                    .iter()
                    .map(|(k, v)| ((*k).into(), v.clone()))
                    .collect(),
            ),
        );
    };
    let s = |t: &str| toml::Value::String(t.into());
    add(
        "sh",
        &[
            ("command", s("/bin/sh")),
            (
                "args",
                toml::Value::Array(vec![s("-c"), s(declass_mcp::mock::SH_SERVER)]),
            ),
        ],
    );
    add("broken", &[("command", s("/nonexistent/mcp-server"))]);
    add("remote", &[("url", s("https://mcp.example.com/mcp"))]);
    add(
        "off",
        &[
            ("command", s("x")),
            ("enabled", toml::Value::Boolean(false)),
        ],
    );
    add("plain", &[("url", s("http://mcp.example.com/mcp"))]);
    let mut mcp = toml::Table::new();
    mcp.insert("servers".into(), toml::Value::Table(servers));
    let mut root = toml::Table::new();
    root.insert("mcp".into(), toml::Value::Table(mcp));
    owner_config(&e, &toml::to_string(&root).unwrap());

    let (code, report) = doctor(&e, &[], &[]);
    let mcp: Vec<(String, String)> = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["name"] == "mcp")
        .map(|c| {
            (
                c["status"].as_str().unwrap().to_owned(),
                c["detail"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let find = |server: &str| {
        mcp.iter()
            .find(|(_, d)| d.contains(&format!("`{server}`")))
            .unwrap_or_else(|| panic!("{server}: {mcp:?}"))
            .clone()
    };
    assert_eq!(
        find("sh"),
        (
            "pass".into(),
            "server `sh` (stdio): started, 4 tool(s)".into()
        )
    );
    assert_eq!(find("broken").0, "warn");
    assert!(
        find("remote").1.contains("not contacted offline"),
        "{mcp:?}"
    );
    assert!(find("off").1.contains("disabled"), "{mcp:?}");
    let plain = find("plain");
    assert!(
        plain.0 == "fail" && plain.1.contains("loopback"),
        "{plain:?}"
    );
    assert_eq!(code, 2);

    let list = text(&declass(&e, &["config", "list"]));
    assert!(
        list.contains("mcp.servers.sh.command = \"/bin/sh\"  (owner;"),
        "{list}"
    );
    assert!(
        list.contains("mcp.servers.sh.approve = \"writes\"  (default;"),
        "{list}"
    );
}

#[test]
fn the_searxng_preset_sets_up_private_search_and_starts_nothing() {
    let e = env();
    assert!(text(&declass(&e, &["config", "preset"])).contains("searxng"));
    // The instance's URL is a confirmed setting: refused, nothing written.
    let refused = declass(&e, &["config", "preset", "searxng"]);
    assert_eq!(refused.status.code(), Some(2), "{}", text(&refused));
    assert!(!e.home.join("config.toml").exists() && !e.home.join("searxng").exists());
    assert!(
        !declass(
            &e,
            &["config", "preset", "searxng", "--model", "x", "--confirm"]
        )
        .status
        .success()
    );

    let applied = declass(&e, &["config", "preset", "searxng", "--confirm"]);
    assert!(applied.status.success(), "{}", text(&applied));
    let out = text(&applied);
    for want in [
        "Declass does not start containers",
        "docker run -d --name declass-searxng",
        "-p 127.0.0.1:8888:8080",
        "declass doctor --online",
    ] {
        assert!(out.contains(want), "{want}: {out}");
    }
    assert_eq!(
        text(&declass(&e, &["config", "get", "web.search.backend"])).trim(),
        "\"searxng\""
    );
    assert_eq!(
        text(&declass(&e, &["config", "get", "web.search.searxng_url"])).trim(),
        "\"http://127.0.0.1:8888\""
    );
    let settings_path = e.home.join("searxng/settings.yml");
    let settings = std::fs::read_to_string(&settings_path).unwrap();
    assert!(settings.contains("use_default_settings: true"));
    assert!(settings.contains("    - json"), "{settings}");
    let secret = settings
        .lines()
        .find_map(|l| l.trim().strip_prefix("secret_key: "))
        .unwrap()
        .trim_matches('"')
        .to_owned();
    assert!(secret.len() == 64 && secret.bytes().all(|b| b.is_ascii_hexdigit()));
    // Applying it again (another port) keeps the settings file.
    let again = declass(
        &e,
        &["config", "preset", "searxng", "--port", "8899", "--confirm"],
    );
    assert!(text(&again).contains("kept"), "{}", text(&again));
    assert_eq!(std::fs::read_to_string(&settings_path).unwrap(), settings);
    // Both applications recorded both settings.
    let log = e.home.join("state/config-audit.jsonl");
    assert_eq!(verify(&log).unwrap(), Verification::Intact { records: 4 });

    let grant = declass(
        &e,
        &[
            "config",
            "set",
            "network.web.allow",
            r#"["127.0.0.1:8899"]"#,
            "--confirm",
        ],
    );
    assert!(grant.status.success(), "{}", text(&grant));
    // Offline, doctor names the instance without contacting it.
    let (_, report) = doctor(&e, &[], &[]);
    assert_eq!(status(&report, "web search"), "pass", "{report}");
    let d = detail(&report, "web search");
    assert!(
        d.contains("searxng at http://127.0.0.1:8899") && d.contains("not contacted"),
        "{d}"
    );
}

#[test]
fn doctor_names_the_search_backend_and_who_receives_the_queries() {
    let e = env();
    let no_brave = ("BRAVE_API_KEY", "");
    let backend_config = |e: &Env, config: &str| {
        owner_config(
            e,
            &format!(
                "[network.web]\nallow=['api.stackexchange.com:443','en.wikipedia.org:443','api.github.com:443','crates.io:443','api.z.ai:443']\n{config}"
            ),
        );
    };
    backend_config(&e, "");
    // The native backend, whose every source receives
    // the queries; the workspace's Cargo.toml adds crates.io.
    std::fs::write(e.ws.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
    let (_, report) = doctor(&e, &[], &[no_brave]);
    assert_eq!(status(&report, "web search"), "pass", "{report}");
    let d = detail(&report, "web search");
    for want in [
        "native: this machine asks public sources directly, no search provider in between",
        "each source asked receives the query",
        "stackoverflow, wikipedia, github, crates (api.stackexchange.com, en.wikipedia.org, api.github.com, crates.io)",
        "when the frontier names them",
    ] {
        assert!(d.contains(want), "{want}: {d}");
    }
    // A Z.ai frontier with its key: `auto` is Z.ai's own search.
    backend_config(
        &e,
        "[frontier]\nbase_url = \"https://api.z.ai/api/coding/paas/v4\"\nmodel = \"glm-5.3-flash\"\napi_key_env = \"ZAI_API_KEY\"\n",
    );
    let (_, report) = doctor(&e, &[], &[no_brave, ("ZAI_API_KEY", "zk-doctor-1")]);
    let d = detail(&report, "web search");
    assert!(
        d.starts_with("zai:") && d.contains("[auto: the frontier's own search"),
        "{d}"
    );
    assert!(!report.to_string().contains("zk-doctor-1"));
    // Z.ai by name: the plan's search, and who receives the queries.
    backend_config(
        &e,
        "[frontier]\nbase_url = \"https://api.z.ai/api/coding/paas/v4\"\nmodel = \"glm-5.3-flash\"\napi_key_env = \"ZAI_API_KEY\"\n[web.search]\nbackend = \"zai\"\n",
    );
    let (_, report) = doctor(&e, &[], &[no_brave, ("ZAI_API_KEY", "zk-doctor-1")]);
    let d = detail(&report, "web search");
    assert!(
        d.contains("GLM Coding Plan") && d.contains("already receives the run"),
        "{d}"
    );
    // An explicit backend without its key warns with a fix; `none` skips.
    backend_config(&e, "[web.search]\nbackend = \"brave\"\n");
    let (_, report) = doctor(&e, &[], &[no_brave]);
    assert_eq!(status(&report, "web search"), "warn", "{report}");
    assert!(detail(&report, "web search").contains("$BRAVE_API_KEY is not set"));
    // An unknown source fails with a fix.
    backend_config(&e, "[web.search]\nsources = [\"google\"]\n");
    let (_, report) = doctor(&e, &[], &[no_brave]);
    assert_eq!(status(&report, "web search"), "fail", "{report}");
    assert!(detail(&report, "web search").contains("unknown source \"google\""));
    backend_config(&e, "[web.search]\nbackend = \"none\"\n");
    let (_, report) = doctor(&e, &[], &[]);
    assert_eq!(status(&report, "web search"), "skip", "{report}");
    backend_config(&e, "[web]\nenabled = false\n");
    let (_, report) = doctor(&e, &[], &[]);
    assert_eq!(status(&report, "web search"), "skip", "{report}");
}

#[test]
fn online_doctor_asks_the_owners_searxng_for_json() {
    let e = env();
    let reply = chat_reply(4800);
    let results = r#"{"query":"declass","results":[{"title":"Declass","url":"https://example.org/","content":"x"}]}"#;
    let server = MockServer::start(&[
        ("GET /v1/models", 200, LISTING),
        ("POST /v1/chat/completions", 200, &reply),
        ("GET /search?q=declass&format=json", 200, results),
    ]);
    let searx = |url: &str| {
        owner_config(
            &e,
            &format!(
                "[network]\nfrontier.allow=['127.0.0.1:{port}']\nlocal.allow=['127.0.0.1:{port}']\nweb.allow=['127.0.0.1:{port}']\n[frontier]\nbase_url = \"{u}\"\n[local]\nbase_url = \"{u}\"\nmodel = \"coder\"\n\
[web.search]\nbackend = \"searxng\"\nsearxng_url = \"{url}\"\n",
                u = server.base_url(),
                port = server.port
            ),
        )
    };
    searx(&format!("http://127.0.0.1:{}", server.port));
    let (_, report) = doctor(&e, &["--online"], &[("ZAI_API_KEY", "k")]);
    assert_eq!(status(&report, "web search"), "pass", "{report}");
    assert!(detail(&report, "web search").contains("answered a test query (1 results)"));
    // An instance without the JSON format answers 403 (here: 404).
    searx(&format!("http://127.0.0.1:{}/nojson", server.port));
    let (_, report) = doctor(&e, &["--online"], &[("ZAI_API_KEY", "k")]);
    assert_eq!(status(&report, "web search"), "warn", "{report}");
}

#[test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn even_online_doctor_does_not_start_stdio_servers_with_network() {
    let e = env();
    let frontier = MockServer::start(&[("GET /v1/models", 200, LISTING)]);
    let mut config = format!(
        "[frontier]\nbase_url = {:?}\n[local]\nenabled = false\n",
        frontier.base_url()
    );
    for trust in ["public", "sensitive"] {
        let script = format!(
            "printf started > networked-{trust}-started\n{}",
            declass_mcp::mock::SH_SERVER
        );
        config.push_str(&format!(
            "[mcp.servers.{trust}]\ncommand = \"/bin/sh\"\nargs = [\"-c\", {}]\ntrust = \"{trust}\"\nnetwork = true\n",
            toml::Value::String(script)
        ));
    }
    owner_config(&e, &config);

    for online in [false, true] {
        let args: &[&str] = if online { &["--online"] } else { &[] };
        let (_, report) = doctor(&e, args, &[]);
        for trust in ["public", "sensitive"] {
            assert!(!e.ws.join(format!("networked-{trust}-started")).exists());
            let expected = "warn";
            assert!(
                report["checks"].as_array().unwrap().iter().any(|c| {
                    c["name"] == "mcp"
                        && c["status"] == expected
                        && c["detail"]
                            .as_str()
                            .unwrap()
                            .contains(&format!("server `{trust}` (stdio)"))
                }),
                "{report}"
            );
        }
        if !online {
            assert!(frontier.seen().is_empty(), "offline model request");
        }
    }
}

#[test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn doctor_warns_about_a_sensitive_stdio_server_with_network() {
    let e = env();
    let server = |trust: &str, network: bool| {
        format!(
            "command = \"/bin/sh\"\nargs = [\"-c\", {}]\ntrust = \"{trust}\"\nnetwork = {network}\n",
            toml::Value::String(declass_mcp::mock::SH_SERVER.into())
        )
    };
    owner_config(
        &e,
        &format!(
            "[mcp.servers.vault]\n{}\n[mcp.servers.local]\n{}\n[mcp.servers.open]\n{}",
            server("sensitive", true),
            server("sensitive", false),
            server("public", true)
        ),
    );
    let (_, report) = doctor(&e, &[], &[]);
    let warnings: Vec<String> = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["name"] == "mcp" && c["status"] == "warn")
        .map(|c| c["detail"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        warnings.iter().any(|d| d.contains("`vault`")
            && d.contains("network = true")
            && d.contains("blocked")),
        "{warnings:?}"
    );
    assert!(warnings.iter().any(|d| d.contains("`open`")));
    assert!(!warnings.iter().any(|d| d.contains("`local`")));
}

#[test]
fn provider_changes_drop_legacy_saved_keys_and_refuse_cross_provider_environment_credentials() {
    let e = env();
    let a = MockServer::start(&[]);
    let b = MockServer::start(&[("POST /v1/chat/completions", 401, "{}")]);
    owner_config(
        &e,
        &format!(
            "[frontier]\nbase_url='{}'\nmodel='m'\napi_key_env='TEST_FRONTIER'\n",
            a.base_url()
        ),
    );
    let out = declass_with(
        &e,
        &[
            "run",
            "--mode",
            "passthrough",
            "--no-privacy",
            "--frontier-url",
            &b.base_url(),
            "hello",
        ],
        &[("TEST_FRONTIER", "test-only-secret")],
    );
    assert!(!out.status.success());
    assert!(text(&out).contains("different endpoint"), "{}", text(&out));
    assert!(b.seen().is_empty(), "wrong provider contacted");
    assert!(!text(&out).contains("test-only-secret"));
    owner_config(
        &e,
        "[frontier]\napi_key_saved=true\n[local]\napi_key_saved=true\n",
    );
    for (role, preset) in [("frontier", "openai"), ("local", "ollama")] {
        let out = declass(&e, &["config", "preset", preset, "--confirm"]);
        assert!(out.status.success(), "{}", text(&out));
        let get = declass(&e, &["config", "get", &format!("{role}.api_key_saved")]);
        assert_eq!(String::from_utf8_lossy(&get.stdout).trim(), "false");
    }
}

#[test]
fn legacy_unbound_keys_are_preserved_and_require_explicit_reconfiguration() {
    let e = env();
    let server = MockServer::start(&[]);
    let dir = e.home.join("credentials/frontier");
    std::fs::create_dir_all(&dir).unwrap();
    let old = dir.join("api_key");
    declass_fs::private::write_private(&old, b"legacy-test-secret").unwrap();
    owner_config(
        &e,
        &format!(
            "[frontier]\nbase_url='{}'\nmodel='m'\napi_key_saved=true\n[local]\nenabled=false\n",
            server.base_url()
        ),
    );
    let (_, report) = doctor(&e, &["--online"], &[]);
    assert_eq!(status(&report, "frontier key"), "fail");
    assert!(report.to_string().contains("declass setup"));
    assert!(!report.to_string().contains("legacy-test-secret"));
    let out = declass(
        &e,
        &["run", "--mode", "passthrough", "--no-privacy", "hello"],
    );
    assert!(!out.status.success());
    assert!(text(&out).contains("declass setup"), "{}", text(&out));
    assert!(server.seen().is_empty());
    assert_eq!(std::fs::read_to_string(&old).unwrap(), "legacy-test-secret");

    // A valid slot name is no proof the key exists. In particular, never
    // fall back to the unbound file that still exists next to the slots.
    owner_config(
        &e,
        &format!(
            "[frontier]\nbase_url='{}'\nmodel='m'\napi_key_saved=true\napi_key_slot='0123456789abcdef0123456789abcdef'\n[local]\nenabled=false\n",
            server.base_url()
        ),
    );
    let (_, report) = doctor(&e, &["--online"], &[]);
    assert_eq!(status(&report, "frontier key"), "fail");
    assert!(report.to_string().contains("cannot be read"));
    assert!(!report.to_string().contains("legacy-test-secret"));
    assert!(server.seen().is_empty());
}
