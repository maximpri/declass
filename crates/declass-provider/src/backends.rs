// SPDX-License-Identifier: GPL-3.0-or-later
//! Local backend presets and loopback discovery, and the frontier presets.
//!
//! Every local preset speaks OpenAI-compatible Chat Completions under `/v1`; they
//! differ in default port and in how they report models and context length.
//! Discovery only ever contacts `127.0.0.1` on the preset ports: it never scans
//! other hosts. It lists models (`GET /v1/models`) and tells servers apart by
//! their documented native endpoints; it never calls a model.

use crate::endpoint::ApprovedEndpoint;
use serde::Serialize;
use serde_json::Value;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Preset {
    /// The name `declass config preset` takes.
    pub name: &'static str,
    pub label: &'static str,
    pub port: u16,
    /// Path of the OpenAI-compatible API on the server.
    pub base_path: &'static str,
    /// Where the server lists its models.
    pub models: &'static str,
    /// Where the server reports a model's context window.
    pub context: &'static str,
    /// A model id of the form the server expects (shown in hints only).
    pub example_model: &'static str,
}

impl Preset {
    /// The loopback `local.base_url` for this backend.
    pub fn base_url(&self, port: Option<u16>) -> String {
        format!(
            "http://127.0.0.1:{}{}",
            port.unwrap_or(self.port),
            self.base_path
        )
    }
}

pub const PRESETS: &[Preset] = &[
    Preset {
        name: "ollama",
        label: "Ollama",
        port: 11434,
        base_path: "/v1",
        models: "GET /v1/models; native GET /api/tags",
        context: "POST /api/show: num_ctx in parameters when set, else model_info.<arch>.context_length (the model's maximum; the served window is num_ctx or OLLAMA_CONTEXT_LENGTH)",
        example_model: "qwen3-coder:30b",
    },
    Preset {
        name: "lmstudio",
        label: "LM Studio",
        port: 1234,
        base_path: "/v1",
        models: "GET /v1/models; native GET /api/v0/models",
        context: "GET /api/v0/models/<id>: loaded_context_length when loaded, else max_context_length",
        example_model: "qwen/qwen3-coder-30b",
    },
    Preset {
        name: "llamacpp",
        label: "llama.cpp server",
        port: 8080,
        base_path: "/v1",
        models: "GET /v1/models (the one loaded model)",
        context: "GET /props: default_generation_settings.n_ctx (the served window)",
        example_model: "the alias given with --alias, or the model file name",
    },
    Preset {
        name: "vllm",
        label: "vLLM",
        port: 8000,
        base_path: "/v1",
        models: "GET /v1/models",
        context: "GET /v1/models: max_model_len",
        example_model: "Qwen/Qwen3-Coder-30B-A3B-Instruct",
    },
    Preset {
        name: "omlx",
        label: "oMLX",
        port: 8000,
        base_path: "/v1",
        models: "GET /v1/models",
        context: "GET /v1/models: max_model_len or context_length when reported, else context.window_tokens",
        example_model: "the model directory name, e.g. omlx-coding",
    },
    Preset {
        name: "mlx",
        label: "MLX (mlx_lm.server)",
        port: 8080,
        base_path: "/v1",
        models: "GET /v1/models",
        context: "not reported over HTTP",
        example_model: "mlx-community/Qwen3-Coder-30B-A3B-Instruct-4bit",
    },
    Preset {
        name: "jan",
        label: "Jan local API",
        port: 1337,
        base_path: "/v1",
        models: "GET /v1/models (requires Jan's local API key)",
        context: "check the model's loaded context in Jan",
        example_model: "the model id shown by Jan",
    },
    Preset {
        name: "gpt4all",
        label: "GPT4All",
        port: 4891,
        base_path: "/v1",
        models: "GET /v1/models",
        context: "check the model's context in GPT4All",
        example_model: "the model name shown by GPT4All",
    },
    Preset {
        name: "koboldcpp",
        label: "KoboldCpp",
        port: 5001,
        base_path: "/v1",
        models: "GET /v1/models",
        context: "GET /api/extra/true_max_context_length",
        example_model: "the loaded model id",
    },
    Preset {
        name: "localai",
        label: "LocalAI",
        port: 8080,
        base_path: "/v1",
        models: "GET /v1/models",
        context: "check the served model's context in LocalAI",
        example_model: "the served model id",
    },
    Preset {
        name: "litellm",
        label: "LiteLLM proxy",
        port: 4000,
        base_path: "/v1",
        models: "GET /v1/models (may require a proxy key)",
        context: "depends on the model behind the proxy",
        example_model: "the configured model alias",
    },
    Preset {
        name: "sglang",
        label: "SGLang",
        port: 30000,
        base_path: "/v1",
        models: "GET /v1/models",
        context: "GET /v1/models: max_model_len",
        example_model: "Qwen/Qwen3-Coder-30B-A3B-Instruct",
    },
    Preset {
        name: "lmdeploy",
        label: "LMDeploy",
        port: 23333,
        base_path: "/v1",
        models: "GET /v1/models",
        context: "the --session-len the server was started with",
        example_model: "the served model name",
    },
    Preset {
        name: "docker",
        label: "Docker Model Runner",
        port: 12434,
        base_path: "/engines/v1",
        models: "GET /engines/v1/models (enable host-side TCP in Docker Desktop)",
        context: "`docker model inspect <model>`",
        example_model: "ai/qwen3-coder",
    },
    Preset {
        name: "lemonade",
        label: "Lemonade",
        port: 13305,
        base_path: "/v1",
        models: "GET /v1/models",
        context: "GET /v1/health: all_models_loaded[].max_context_window",
        example_model: "the model name shown by Lemonade",
    },
    Preset {
        name: "exo",
        label: "exo",
        port: 52415,
        base_path: "/v1",
        models: "GET /v1/models",
        context: "check the model's context in exo",
        example_model: "the model id shown by exo",
    },
    Preset {
        name: "mlxserve",
        label: "mlx-serve",
        port: 11234,
        base_path: "/v1",
        models: "GET /v1/models",
        context: "check the model's context in mlx-serve",
        example_model: "the loaded model id",
    },
    Preset {
        name: "tabbyapi",
        label: "TabbyAPI",
        port: 5000,
        base_path: "/v1",
        models: "GET /v1/models",
        context: "the max_seq_len the model was loaded with",
        example_model: "the loaded model's folder name",
    },
];

/// A known frontier provider: endpoint, a default model, the key variable and
/// the dialect its endpoint speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FrontierPreset {
    /// The name `declass config preset` takes.
    pub name: &'static str,
    pub label: &'static str,
    pub base_url: &'static str,
    pub model: &'static str,
    pub api_key_env: &'static str,
    /// A `frontier.dialect` value.
    pub dialect: &'static str,
    /// Whether the preset's default model accepts images (`frontier.vision`).
    pub vision: bool,
    /// A `frontier.auth` value: `api_key` (the variable `api_key_env` names)
    /// or `chatgpt` (ChatGPT plan usage after `declass login chatgpt`).
    pub auth: &'static str,
}

pub const FRONTIER_PRESETS: &[FrontierPreset] = &[
    FrontierPreset {
        name: "zai",
        label: "z.ai GLM (coding plan)",
        base_url: "https://api.z.ai/api/coding/paas/v4",
        model: "glm-5.3-flash",
        api_key_env: "ZAI_API_KEY",
        dialect: "chat",
        vision: false,
        auth: "api_key",
    },
    FrontierPreset {
        name: "anthropic",
        label: "Anthropic (Messages API)",
        base_url: "https://api.anthropic.com/v1",
        model: "claude-sonnet-5-5",
        api_key_env: "ANTHROPIC_API_KEY",
        dialect: "anthropic",
        vision: true,
        auth: "api_key",
    },
    FrontierPreset {
        name: "openai",
        label: "OpenAI (Responses API)",
        base_url: "https://api.openai.com/v1",
        model: "gpt-6.1-sol",
        api_key_env: "OPENAI_API_KEY",
        dialect: "responses",
        vision: true,
        auth: "api_key",
    },
    FrontierPreset {
        name: "chatgpt",
        label: "ChatGPT plan (sign-in)",
        base_url: crate::chatgpt::API_BASE,
        model: "gpt-6.1-sol",
        api_key_env: "",
        dialect: "responses",
        vision: true,
        auth: "chatgpt",
    },
    FrontierPreset {
        name: "gemini",
        label: "Google Gemini",
        base_url: "https://generativelanguage.googleapis.com/v1beta/openai",
        model: "gemini-3.8-flash",
        api_key_env: "GEMINI_API_KEY",
        dialect: "chat",
        vision: true,
        auth: "api_key",
    },
    FrontierPreset {
        name: "openrouter",
        label: "OpenRouter",
        base_url: "https://openrouter.ai/api/v1",
        model: "z-ai/glm-5.3-flash",
        api_key_env: "OPENROUTER_API_KEY",
        dialect: "chat",
        vision: false,
        auth: "api_key",
    },
    FrontierPreset {
        name: "deepseek",
        label: "DeepSeek",
        base_url: "https://api.deepseek.com",
        model: "deepseek-v4-pro",
        api_key_env: "DEEPSEEK_API_KEY",
        dialect: "chat",
        vision: false,
        auth: "api_key",
    },
    FrontierPreset {
        name: "xai",
        label: "xAI",
        base_url: "https://api.x.ai/v1",
        model: "grok-4.7",
        api_key_env: "XAI_API_KEY",
        dialect: "chat",
        vision: true,
        auth: "api_key",
    },
    FrontierPreset {
        name: "mistral",
        label: "Mistral AI",
        base_url: "https://api.mistral.ai/v1",
        model: "",
        api_key_env: "MISTRAL_API_KEY",
        dialect: "chat",
        vision: false,
        auth: "api_key",
    },
    FrontierPreset {
        name: "groq",
        label: "GroqCloud",
        base_url: "https://api.groq.com/openai/v1",
        model: "openai/gpt-oss-120b",
        api_key_env: "GROQ_API_KEY",
        dialect: "chat",
        vision: false,
        auth: "api_key",
    },
    FrontierPreset {
        name: "cerebras",
        label: "Cerebras Inference",
        base_url: "https://api.cerebras.ai/v1",
        model: "gpt-oss-120b",
        api_key_env: "CEREBRAS_API_KEY",
        dialect: "chat",
        vision: false,
        auth: "api_key",
    },
    FrontierPreset {
        name: "together",
        label: "Together AI",
        base_url: "https://api.together.ai/v1",
        model: "",
        api_key_env: "TOGETHER_API_KEY",
        dialect: "chat",
        vision: false,
        auth: "api_key",
    },
    FrontierPreset {
        name: "fireworks",
        label: "Fireworks AI",
        base_url: "https://api.fireworks.ai/inference/v1",
        model: "",
        api_key_env: "FIREWORKS_API_KEY",
        dialect: "chat",
        vision: false,
        auth: "api_key",
    },
    FrontierPreset {
        name: "qwen",
        label: "Alibaba Qwen (Singapore)",
        base_url: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        model: "qwen-plus",
        api_key_env: "DASHSCOPE_API_KEY",
        dialect: "chat",
        vision: false,
        auth: "api_key",
    },
];

pub fn frontier_preset(name: &str) -> Option<&'static FrontierPreset> {
    FRONTIER_PRESETS
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(name))
}

pub fn preset(name: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.name.eq_ignore_ascii_case(name))
}

/// The distinct preset ports, in preset order, then the other ports
/// runtimes default to.
pub fn loopback_ports() -> Vec<u16> {
    let mut ports = Vec::new();
    for p in PRESETS {
        if !ports.contains(&p.port) {
            ports.push(p.port);
        }
    }
    // Jan CLI serves on 6767 (Jan Desktop on 1337); llama-server builds since
    // 2026-10 default to 9931 (8080 before); a bare `strata serve` to 8095.
    ports.extend([6767, 9931, 8095]);
    ports
}

/// The API base paths to try on `port`: those of the presets that use it,
/// else `/v1`.
fn base_paths(port: u16) -> Vec<&'static str> {
    let mut paths: Vec<&'static str> = Vec::new();
    for p in PRESETS.iter().filter(|p| p.port == port) {
        if !paths.contains(&p.base_path) {
            paths.push(p.base_path);
        }
    }
    if paths.is_empty() {
        paths.push("/v1");
    }
    paths
}

/// The API base path of the runtime named `label` (a preset's label), else `/v1`.
fn runtime_base_path(label: &str) -> &'static str {
    PRESETS
        .iter()
        .find(|p| p.label == label)
        .map_or("/v1", |p| p.base_path)
}

/// A server that answered on a loopback port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Server {
    pub base_url: String,
    /// The identified backend (preset label), or `None` for a generic
    /// OpenAI-compatible server (oMLX, mlx_lm.server and others look alike).
    pub backend: Option<&'static str>,
    pub models: Vec<String>,
    /// Environment variable used for discovery and later model requests.
    pub api_key_env: Option<&'static str>,
    /// It answered HTTP 401 or 403: it serves models only with an API key,
    /// so `models` is empty until one is given.
    pub needs_key: bool,
}

const MAX_LISTING_BYTES: usize = 4 * 1024 * 1024;

fn client(endpoint: &ApprovedEndpoint, timeout: Duration) -> Option<crate::http::Client> {
    crate::http::client(
        endpoint,
        timeout.min(Duration::from_millis(500)),
        Some(timeout),
    )
    .ok()
}

fn root(base_url: &str) -> &str {
    let base = base_url.trim_end_matches('/');
    base.strip_suffix("/v1").unwrap_or(base)
}

async fn get_json(
    client: &crate::http::Client,
    url: &str,
    bearer: Option<&str>,
) -> Result<Value, String> {
    let headers = bearer
        .map(|k| crate::Dialect::Chat.auth_headers(k))
        .unwrap_or_default();
    get_json_with(client, url, &headers).await
}

async fn get_json_with(
    client: &crate::http::Client,
    url: &str,
    headers: &[(String, String)],
) -> Result<Value, String> {
    let mut rb = client.get(url).map_err(|e| e.to_string())?;
    for (k, v) in headers {
        rb = rb.header(k, v);
    }
    let mut resp = rb.send().await.map_err(|e| {
        if e.is_timeout() {
            "timed out".to_owned()
        } else if e.is_connect() {
            "connection refused".to_owned()
        } else {
            e.to_string()
        }
    })?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    let body = read_body(&mut resp, MAX_LISTING_BYTES).await?;
    serde_json::from_slice(&body).map_err(|_| "reply is not JSON".to_owned())
}

async fn read_body(resp: &mut reqwest::Response, limit: usize) -> Result<Vec<u8>, String> {
    if resp.content_length().is_some_and(|n| n > limit as u64) {
        return Err("model listing exceeds size limit".into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| "model listing read failed")?
    {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err("model listing exceeds size limit".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// What a discovery probe of `<base_url>/models` found.
enum Probe {
    Listing(Value),
    /// HTTP 401 or 403; `json`: with a JSON body, as OpenAI-compatible
    /// servers refuse. Other services answer 403 too (macOS's AirPlay
    /// receiver on port 5000), with no JSON.
    Refused {
        json: bool,
    },
    Nothing,
}

async fn probe_listing(
    endpoint: &ApprovedEndpoint,
    bearer: Option<&str>,
    timeout: Duration,
) -> Probe {
    let Some(client) = client(endpoint, timeout) else {
        return Probe::Nothing;
    };
    let url = format!("{}/models", endpoint.as_str().trim_end_matches('/'));
    let Ok(mut rb) = client.get(&url) else {
        return Probe::Nothing;
    };
    for (k, v) in bearer
        .map(|k| crate::Dialect::Chat.auth_headers(k))
        .unwrap_or_default()
    {
        rb = rb.header(&k, &v);
    }
    let Ok(mut resp) = rb.send().await else {
        return Probe::Nothing;
    };
    let status = resp.status().as_u16();
    match status {
        200..=299 => match read_body(&mut resp, MAX_LISTING_BYTES).await {
            Ok(body) => serde_json::from_slice(&body).map_or(Probe::Nothing, Probe::Listing),
            Err(_) => Probe::Nothing,
        },
        401 | 403 => {
            let json = read_body(&mut resp, 64 * 1024)
                .await
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .is_some_and(|v| v.is_object());
            Probe::Refused { json }
        }
        _ => Probe::Nothing,
    }
}

/// Model ids in an OpenAI-style `/models` listing.
pub fn model_ids(listing: &Value) -> Vec<String> {
    listing
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| listing.as_array())
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

/// Models suitable for Declass's tool-driven text work, when a provider exposes
/// capability metadata. Unknown capabilities are left for an explicit choice
/// and `doctor --online` rather than guessed from a marketing label.
pub fn agent_model_ids(listing: &Value) -> Vec<String> {
    let entries = listing
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| listing.get("models").and_then(Value::as_array))
        .or_else(|| listing.as_array());
    let Some(entries) = entries else {
        return Vec::new();
    };
    let mut ids: Vec<String> = entries
        .iter()
        .filter(|m| {
            let caps = m.get("capabilities");
            !matches!(
                caps.and_then(|c| c.get("completion_chat"))
                    .and_then(Value::as_bool),
                Some(false)
            ) && !matches!(
                caps.and_then(|c| c.get("function_calling"))
                    .and_then(Value::as_bool),
                Some(false)
            ) && !matches!(
                m.get("supports_tool_calls").and_then(Value::as_bool),
                Some(false)
            )
        })
        .filter_map(|m| {
            m.get("id")
                .or_else(|| m.get("name"))
                .and_then(Value::as_str)
        })
        .filter(|id| id.len() <= 200 && !id.chars().any(char::is_control))
        .filter(|id| {
            let id = id.to_ascii_lowercase();
            ![
                "embedding",
                "embed",
                "rerank",
                "whisper",
                "transcrib",
                "tts",
                "moderation",
                "guard",
                "image-generation",
                "flux",
                "diffusion",
                "video",
                "realtime",
                "audio",
            ]
            .iter()
            .any(|word| id.contains(word))
        })
        .map(str::to_owned)
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// A model listing can advertise image input under several common schemas.
/// An explicit false overrides a preset's default capability claim.
pub fn model_vision_capability(listing: &Value, model: &str) -> Option<bool> {
    let entry = listing
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| listing.as_array())
        .into_iter()
        .flatten()
        .find(|m| m.get("id").and_then(Value::as_str) == Some(model));
    let entry = entry?;
    if let Some(vision) = entry
        .get("capabilities")
        .and_then(|v| v.get("vision"))
        .and_then(Value::as_bool)
    {
        return Some(vision);
    }
    let modalities = entry
        .get("architecture")
        .and_then(|v| v.get("input_modalities"))
        .or_else(|| entry.get("input_modalities"));
    modalities
        .and_then(Value::as_array)
        .map(|list| list.iter().any(|v| v.as_str() == Some("image")))
}

/// The models `base_url` lists (`GET <base_url>/models`), as the raw listing.
pub async fn list_models(
    endpoint: &ApprovedEndpoint,
    bearer: Option<&str>,
    timeout: Duration,
) -> Result<Value, String> {
    let client = client(endpoint, timeout).ok_or("cannot build an HTTP client")?;
    let base_url = endpoint.as_str();
    get_json(
        &client,
        &format!("{}/models", base_url.trim_end_matches('/')),
        bearer,
    )
    .await
}

/// The models a frontier endpoint lists (`GET <base_url>/models`), with the
/// credential headers of its dialect.
pub async fn list_frontier_models(
    base_url: &str,
    dialect: crate::Dialect,
    key: Option<&str>,
    timeout: Duration,
) -> Result<Value, String> {
    let endpoint =
        ApprovedEndpoint::new(base_url, &crate::Role::Frontier).map_err(|e| e.message)?;
    // Cloud DNS and TLS handshakes need more time than loopback discovery.
    let client = crate::http::client(
        &endpoint,
        timeout.min(Duration::from_secs(4)),
        Some(timeout),
    )
    .map_err(|_| "cannot build an HTTP client")?;
    let mut headers = dialect.fixed_headers();
    if let Some(k) = key {
        headers.extend(dialect.auth_headers(k));
    }
    let result = get_json_with(
        &client,
        &format!("{}/models", base_url.trim_end_matches('/')),
        &headers,
    )
    .await;
    // Fireworks publishes its model catalog through an account-scoped API,
    // separate from its OpenAI-compatible inference path.
    if base_url == "https://api.fireworks.ai/inference/v1"
        && result
            .as_ref()
            .is_err_and(|e| e != "HTTP 401" && e != "HTTP 403")
    {
        return get_json_with(
            &client,
            "https://api.fireworks.ai/v1/accounts/fireworks/models",
            &headers,
        )
        .await;
    }
    result
}

/// Which backend serves `base_url`, from its documented native endpoints
/// (and the `/models` listing already fetched). `None`: a generic server.
pub async fn identify(
    endpoint: &ApprovedEndpoint,
    listing: &Value,
    bearer: Option<&str>,
    timeout: Duration,
) -> Option<&'static str> {
    let label = |name| preset(name).map(|p| p.label);
    let owned_by_vllm = listing
        .get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|m| m.get("owned_by").and_then(Value::as_str) == Some("vllm"));
    if owned_by_vllm {
        return label("vllm");
    }
    let client = client(endpoint, timeout)?;
    let root = root(endpoint.as_str());
    if let Ok(v) = get_json(&client, &format!("{root}/api/version"), bearer).await
        && v.get("version").is_some()
    {
        return label("ollama");
    }
    if let Ok(v) = get_json(&client, &format!("{root}/api/v0/models"), bearer).await
        && v.get("data").is_some()
    {
        return label("lmstudio");
    }
    if let Ok(v) = get_json(&client, &format!("{root}/props"), bearer).await
        && v.get("default_generation_settings").is_some()
    {
        return label("llamacpp");
    }
    None
}

/// The only credentials that discovery may attach to a loopback endpoint.
/// Recheck at resume as the manifest lives in the workspace.
pub fn discovery_key_env(base_url: &str) -> Option<&'static str> {
    match base_url {
        "http://127.0.0.1:1337/v1" | "http://127.0.0.1:6767/v1" => Some("JAN_API_KEY"),
        "http://127.0.0.1:4000/v1" => Some("LITELLM_API_KEY"),
        _ => None,
    }
}

/// What discovery found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Discovery {
    pub servers: Vec<Server>,
    /// Runtimes whose processes run but that serve on no loopback port (an
    /// LM Studio with its server off), by label.
    pub idle: Vec<&'static str>,
}

/// Probes `127.0.0.1` on each of `ports` (short timeouts) and returns the
/// servers that list models, and those that refuse to without an API key
/// ([`Server::needs_key`]). Nothing but loopback is ever contacted.
pub async fn discover_loopback(ports: &[u16], timeout: Duration) -> Vec<Server> {
    discover(ports, None, timeout).await.servers
}

/// [`discover_loopback`] on `ports`, and on the ports the runtimes running
/// here listen on ([`crate::runtimes::scan`]): a server started with
/// `--port` is found, and named after its process.
pub async fn discover_local(ports: &[u16], timeout: Duration) -> Discovery {
    let scan = crate::runtimes::scan().await;
    discover(ports, scan.as_ref(), timeout).await
}

/// One address to probe, and the runtime known to listen there.
struct Target {
    base_url: String,
    runtime: Option<&'static str>,
}

/// Interactive setup runs before the operator chooses a server. Never send
/// a credential merely because an approved port is a known preset. A
/// protected API can be selected and authenticated on the key screen.
pub async fn discover_anonymous(
    ports: &[u16],
    scan: Option<&crate::runtimes::Scan>,
    timeout: Duration,
) -> Discovery {
    probe_servers(ports, scan, timeout, |_| None).await
}

async fn discover(
    ports: &[u16],
    scan: Option<&crate::runtimes::Scan>,
    timeout: Duration,
) -> Discovery {
    probe_servers(ports, scan, timeout, discovery_key_env).await
}

async fn probe_servers(
    ports: &[u16],
    scan: Option<&crate::runtimes::Scan>,
    timeout: Duration,
    key_env: fn(&str) -> Option<&'static str>,
) -> Discovery {
    let running = scan.map_or(&[][..], |s| s.running.as_slice());
    let mut targets: Vec<Target> = Vec::new();
    for r in running {
        for port in &r.ports {
            targets.push(Target {
                base_url: format!("http://127.0.0.1:{port}{}", runtime_base_path(r.label)),
                runtime: Some(r.label),
            });
        }
    }
    let owned: Vec<u16> = running
        .iter()
        .flat_map(|r| r.ports.iter().copied())
        .collect();
    for &port in ports.iter().filter(|p| !owned.contains(p)) {
        for path in base_paths(port) {
            targets.push(Target {
                base_url: format!("http://127.0.0.1:{port}{path}"),
                runtime: None,
            });
        }
    }
    let probes = targets.iter().map(|t| async move {
        let api_key_env = key_env(&t.base_url);
        let key = api_key_env
            .and_then(|name| std::env::var(name).ok())
            .filter(|s| !s.is_empty());
        let endpoint = ApprovedEndpoint::new(
            &t.base_url,
            &crate::Role::Local {
                allowlist: Vec::new(),
                allow_plaintext: false,
            },
        )
        .ok()?;
        let (listing, needs_key) = match probe_listing(&endpoint, key.as_deref(), timeout).await {
            Probe::Listing(listing) => (listing, false),
            // A server that wants a key is still a server: setup asks for
            // it. A refusal counts when it is an API's (JSON) or comes from
            // a runtime's own port.
            Probe::Refused { json } if json || t.runtime.is_some() => (Value::Null, true),
            _ => return None,
        };
        let backend = match t.runtime {
            Some(label) => Some(label),
            None => identify(&endpoint, &listing, key.as_deref(), timeout).await,
        };
        Some(Server {
            models: agent_model_ids(&listing),
            base_url: t.base_url.clone(),
            backend,
            api_key_env: key.map(|_| api_key_env.unwrap()),
            needs_key,
        })
    });
    let mut servers: Vec<Server> = Vec::new();
    for s in futures_util::future::join_all(probes)
        .await
        .into_iter()
        .flatten()
    {
        // One server per port, whichever of its paths answered first.
        let port = |url: &str| {
            url.split(':')
                .nth(2)
                .and_then(|r| r.split('/').next())
                .map(str::to_owned)
        };
        if servers
            .iter()
            .any(|o| port(&o.base_url) == port(&s.base_url))
        {
            continue;
        }
        // A runtime answering the same models on two of its ports (a helper
        // process's own): one row, on the runtime's usual port if it is one.
        let twin = servers.iter().position(|o| {
            s.backend.is_some()
                && o.backend == s.backend
                && !s.models.is_empty()
                && o.models == s.models
        });
        match twin {
            Some(i) => {
                let usual = |url: &str| {
                    PRESETS.iter().any(|p| {
                        Some(p.label) == s.backend && port(url) == Some(p.port.to_string())
                    })
                };
                if usual(&s.base_url) && !usual(&servers[i].base_url) {
                    servers[i] = s;
                }
            }
            None => servers.push(s),
        }
    }
    let mut idle = Vec::new();
    if scan.is_some_and(|s| s.ports_known) {
        for r in running {
            let serving = servers.iter().any(|s| s.backend == Some(r.label));
            if !serving && !idle.contains(&r.label) {
                idle.push(r.label);
            }
        }
    }
    Discovery { servers, idle }
}

/// What bootstrap may do with the discovered servers.
#[derive(Debug, PartialEq, Eq)]
pub enum Pick<'a> {
    /// Exactly one server and one model qualify: use them for this run.
    One { server: &'a Server, model: String },
    /// More than one choice: the owner must pick.
    Ambiguous,
    /// No server lists a model.
    Nothing,
}

/// Picks a server and model only when the choice is unambiguous: a single
/// server listing a single model, or `preferred` (a configured `local.model`)
/// listed by exactly one server.
pub fn pick<'a>(servers: &'a [Server], preferred: Option<&str>) -> Pick<'a> {
    let serving: Vec<&Server> = servers.iter().filter(|s| !s.models.is_empty()).collect();
    if let Some(want) = preferred {
        let having: Vec<&&Server> = serving
            .iter()
            .filter(|s| s.models.iter().any(|m| m == want))
            .collect();
        if let [only] = having.as_slice() {
            return Pick::One {
                server: only,
                model: want.to_owned(),
            };
        }
    }
    match serving.as_slice() {
        [] => Pick::Nothing,
        [only] if only.models.len() == 1 => Pick::One {
            server: only,
            model: only.models[0].clone(),
        },
        _ => Pick::Ambiguous,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_http::MockServer;

    const T: Duration = Duration::from_secs(2);

    #[test]
    fn frontier_presets_use_tls_known_dialects_and_distinct_names() {
        let mut names: Vec<_> = FRONTIER_PRESETS.iter().map(|p| p.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), FRONTIER_PRESETS.len());
        assert!(FRONTIER_PRESETS.len() >= 12);
        for p in FRONTIER_PRESETS {
            assert!(p.base_url.starts_with("https://"), "{}", p.name);
            assert!(crate::Dialect::parse(p.dialect).is_some(), "{}", p.name);
            assert!(
                preset(p.name).is_none(),
                "{} is also a local preset",
                p.name
            );
            assert_eq!(frontier_preset(&p.name.to_uppercase()), Some(p));
        }
        assert_eq!(frontier_preset("anthropic").unwrap().dialect, "anthropic");
        assert_eq!(frontier_preset("openai").unwrap().dialect, "responses");
        assert_eq!(frontier_preset("zai").unwrap().dialect, "chat");
        // GLM text models take no images; Claude and GPT models do.
        assert!(!frontier_preset("zai").unwrap().vision);
        assert!(frontier_preset("anthropic").unwrap().vision);
        assert!(frontier_preset("openai").unwrap().vision);
        // Only the ChatGPT plan preset signs in; every other preset names a key.
        for p in FRONTIER_PRESETS {
            assert_eq!(p.auth == "chatgpt", p.name == "chatgpt", "{}", p.name);
            assert_eq!(p.api_key_env.is_empty(), p.auth == "chatgpt", "{}", p.name);
        }
        let plan = frontier_preset("chatgpt").unwrap();
        assert_eq!(
            (plan.base_url, plan.dialect),
            (crate::chatgpt::API_BASE, "responses")
        );
    }

    #[test]
    fn presets_are_loopback_and_named_uniquely() {
        let mut names: Vec<_> = PRESETS.iter().map(|p| p.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), PRESETS.len());
        for p in PRESETS {
            let url = p.base_url(None);
            assert!(
                crate::endpoint::check_local_endpoint(&url, &[], false).is_ok(),
                "{url}"
            );
        }
        assert_eq!(
            preset("Ollama").unwrap().base_url(None),
            "http://127.0.0.1:11434/v1"
        );
        assert_eq!(
            preset("lmstudio").unwrap().base_url(Some(4321)),
            "http://127.0.0.1:4321/v1"
        );
        assert_eq!(
            loopback_ports(),
            vec![
                11434, 1234, 8080, 8000, 1337, 4891, 5001, 4000, 30000, 23333, 12434, 13305, 52415,
                11234, 5000, 6767, 9931, 8095
            ]
        );
    }

    fn server(models: &[&str]) -> Server {
        Server {
            base_url: "http://127.0.0.1:1/v1".into(),
            backend: None,
            models: models.iter().map(|m| (*m).to_owned()).collect(),
            api_key_env: None,
            needs_key: false,
        }
    }

    #[test]
    fn picks_only_unambiguous_choices() {
        assert_eq!(pick(&[], None), Pick::Nothing);
        assert_eq!(pick(&[server(&[])], None), Pick::Nothing);
        let one = [server(&["m"])];
        assert!(matches!(pick(&one, None), Pick::One { model, .. } if model == "m"));
        assert_eq!(pick(&[server(&["a", "b"])], None), Pick::Ambiguous);
        assert_eq!(
            pick(&[server(&["a"]), server(&["b"])], None),
            Pick::Ambiguous
        );
        // A configured model resolves it when exactly one server lists it.
        assert!(matches!(
            pick(&[server(&["a"]), server(&["b"])], Some("b")),
            Pick::One { model, .. } if model == "b"
        ));
        assert_eq!(
            pick(&[server(&["b"]), server(&["b"])], Some("b")),
            Pick::Ambiguous
        );
    }

    #[test]
    fn discovery_keeps_only_text_models_with_tool_use_when_known() {
        let listing = serde_json::json!({"data": [
            {"id":"coder", "capabilities":{"completion_chat":true,"function_calling":true}},
            {"id":"text-only", "capabilities":{"completion_chat":true,"function_calling":false}},
            {"id":"embed-large"}, {"id":"audio-transcription"},
            {"id":"bad\nmodel"}, {"id":"coder"}
        ]});
        assert_eq!(agent_model_ids(&listing), vec!["coder"]);
        assert_eq!(model_ids(&serde_json::json!([{"id":"one"}])), vec!["one"]);
        assert_eq!(
            model_vision_capability(
                &serde_json::json!({"data": [{"id":"vision","architecture":{"input_modalities":["text","image"]}}]}),
                "vision"
            ),
            Some(true)
        );
        assert_eq!(model_vision_capability(&listing, "coder"), None);
        assert_eq!(
            model_vision_capability(
                &serde_json::json!({"data":[{"id":"text","capabilities":{"vision":false}}]}),
                "text"
            ),
            Some(false)
        );
        assert_eq!(
            agent_model_ids(&serde_json::json!({"models": [
                {"name":"accounts/fireworks/models/qwen3-coder"},
                {"name":"accounts/fireworks/models/flux-kontext"}
            ]})),
            ["accounts/fireworks/models/qwen3-coder"]
        );
    }

    #[tokio::test]
    async fn local_discovery_reads_models_without_a_generation_call() {
        let server = MockServer::start(&[(
            "GET /v1/models",
            200,
            r#"{"data":[{"id":"qwen-coder"},{"id":"text-embedding"}]}"#,
        )]);
        let found = discover_loopback(&[server.port], T).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].models, ["qwen-coder"]);
        assert!(server.seen().iter().all(|request| request.method == "GET"));
    }

    #[tokio::test]
    async fn discovery_identifies_backends_by_native_endpoints() {
        let ollama = MockServer::start(&[
            (
                "GET /v1/models",
                200,
                r#"{"object":"list","data":[{"id":"qwen3:8b","object":"model","owned_by":"library"}]}"#,
            ),
            ("GET /api/version", 200, r#"{"version":"0.9.0"}"#),
        ]);
        let llama = MockServer::start(&[
            ("GET /v1/models", 200, r#"{"data":[{"id":"coder.gguf"}]}"#),
            (
                "GET /props",
                200,
                r#"{"default_generation_settings":{"n_ctx":32768}}"#,
            ),
        ]);
        let vllm = MockServer::start(&[(
            "GET /v1/models",
            200,
            r#"{"data":[{"id":"Q","owned_by":"vllm","max_model_len":65536}]}"#,
        )]);
        let lms = MockServer::start(&[
            ("GET /v1/models", 200, r#"{"data":[{"id":"a"},{"id":"b"}]}"#),
            ("GET /api/v0/models", 200, r#"{"data":[]}"#),
        ]);
        let generic = MockServer::start(&[("GET /v1/models", 200, r#"{"data":[{"id":"x"}]}"#)]);
        let broken = MockServer::start(&[("GET /v1/models", 500, "{}")]);
        // A port nothing listens on: bind, note it, release it.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let ports = [
            ollama.port,
            llama.port,
            vllm.port,
            lms.port,
            generic.port,
            broken.port,
            closed,
        ];
        let found = discover_loopback(&ports, T).await;
        let backends: Vec<_> = found.iter().map(|s| s.backend).collect();
        assert_eq!(
            backends,
            vec![
                Some("Ollama"),
                Some("llama.cpp server"),
                Some("vLLM"),
                Some("LM Studio"),
                None
            ]
        );
        assert_eq!(found[0].models, vec!["qwen3:8b"]);
        assert_eq!(found[3].models, vec!["a", "b"]);
        assert_eq!(pick(&found, None), Pick::Ambiguous);
        // Discovery only reads listings and native metadata.
        for s in [&ollama, &llama, &vllm, &lms, &generic] {
            assert!(
                s.seen()
                    .iter()
                    .all(|r| r.method == "GET" && !r.path.contains("chat")),
                "{:?}",
                s.seen()
            );
        }
    }

    #[tokio::test]
    async fn discovery_reports_a_server_that_needs_a_key() {
        let guarded = MockServer::start(&[("GET /v1/models", 401, r#"{"error":"no key"}"#)]);
        let forbidden = MockServer::start(&[("GET /v1/models", 403, "{}")]);
        let broken = MockServer::start(&[("GET /v1/models", 500, "{}")]);
        // Not an API: a 403 with no JSON (macOS's AirPlay receiver on 5000).
        let airplay = MockServer::start(&[("GET /v1/models", 403, "")]);
        let found = discover_loopback(
            &[guarded.port, forbidden.port, broken.port, airplay.port],
            T,
        )
        .await;
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().all(|s| s.needs_key && s.models.is_empty()));
        // A guarded server offers nothing to pick until it has a key.
        assert_eq!(pick(&found, None), Pick::Nothing);
    }

    #[test]
    fn each_port_is_tried_at_its_presets_api_path() {
        assert_eq!(base_paths(12434), ["/engines/v1"]);
        assert_eq!(base_paths(8080), ["/v1"]);
        assert_eq!(base_paths(9931), ["/v1"]);
        assert_eq!(runtime_base_path("Docker Model Runner"), "/engines/v1");
        assert_eq!(runtime_base_path("Strata"), "/v1");
    }

    #[tokio::test]
    async fn a_running_runtime_is_found_on_the_port_it_listens_on() {
        // An Ollama on a port of its own choosing, which no default lists.
        let moved =
            MockServer::start(&[("GET /v1/models", 200, r#"{"data":[{"id":"qwen3:8b"}]}"#)]);
        // A llama-server with --api-key whose 401 carries no JSON: it is a
        // runtime's own port, so it still counts as needing a key.
        let keyed = MockServer::start(&[("GET /v1/models", 401, "")]);
        let scan = crate::runtimes::Scan {
            running: vec![
                crate::runtimes::Running {
                    label: "Ollama",
                    ports: vec![moved.port],
                },
                crate::runtimes::Running {
                    label: "llama.cpp server",
                    ports: vec![keyed.port],
                },
                // Running, listening nowhere: its server is off.
                crate::runtimes::Running {
                    label: "LM Studio",
                    ports: Vec::new(),
                },
            ],
            ports_known: true,
        };
        let found = discover_anonymous(&[], Some(&scan), T).await;
        assert_eq!(found.servers.len(), 2, "{found:?}");
        assert_eq!(found.servers[0].backend, Some("Ollama"));
        assert_eq!(found.servers[0].models, ["qwen3:8b"]);
        assert_eq!(
            found.servers[0].base_url,
            format!("http://127.0.0.1:{}/v1", moved.port)
        );
        assert_eq!(found.servers[1].backend, Some("llama.cpp server"));
        assert!(found.servers[1].needs_key);
        assert_eq!(found.idle, ["LM Studio"]);
        // The same models on a second port of the same runtime: one row.
        let twin = MockServer::start(&[("GET /v1/models", 200, r#"{"data":[{"id":"qwen3:8b"}]}"#)]);
        let both = crate::runtimes::Scan {
            running: vec![crate::runtimes::Running {
                label: "Ollama",
                ports: vec![moved.port, twin.port],
            }],
            ports_known: true,
        };
        assert_eq!(discover(&[], Some(&both), T).await.servers.len(), 1);
        // Where the ports could not be read, nothing is said to be idle.
        let unknown = crate::runtimes::Scan {
            ports_known: false,
            ..scan
        };
        assert!(discover(&[], Some(&unknown), T).await.idle.is_empty());
    }
}
