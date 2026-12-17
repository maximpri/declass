// SPDX-License-Identifier: GPL-3.0-or-later
//! Sign in with ChatGPT against a scripted authorization server: registration,
//! ID-token checks, renewal, reauthorization and sign-out.

use super::*;
use serde_json::json;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::net::{TcpListener, TcpStream};

/// A 2048-bit RSA signing key generated once per test run, so no private key
/// is committed.
fn keypair() -> &'static ring::signature::RsaKeyPair {
    static KEY: OnceLock<ring::signature::RsaKeyPair> = OnceLock::new();
    KEY.get_or_init(generate_rsa_2048)
}

fn generate_rsa_2048() -> ring::signature::RsaKeyPair {
    use num_bigint::BigUint;
    let e = BigUint::from(65_537u32);
    let one = BigUint::from(1u32);
    loop {
        let (a, b) = (random_prime(1024), random_prime(1024));
        // ring wants q < p.
        let (p, q) = match a.cmp(&b) {
            std::cmp::Ordering::Greater => (a, b),
            std::cmp::Ordering::Less => (b, a),
            std::cmp::Ordering::Equal => continue,
        };
        let n = &p * &q;
        let (p1, q1) = (&p - &one, &q - &one);
        let Some(d) = e.modinv(&(&p1 * &q1)) else {
            continue;
        };
        let components = ring::rsa::KeyPairComponents {
            public_key: ring::rsa::PublicKeyComponents {
                n: n.to_bytes_be(),
                e: e.to_bytes_be(),
            },
            dP: (&d % &p1).to_bytes_be(),
            dQ: (&d % &q1).to_bytes_be(),
            qInv: q.modinv(&p).unwrap().to_bytes_be(),
            d: d.to_bytes_be(),
            p: p.to_bytes_be(),
            q: q.to_bytes_be(),
        };
        return ring::signature::RsaKeyPair::from_components(&components).unwrap();
    }
}

/// A random prime of exactly `bits` bits (top two bits set, so the product of
/// two is exactly twice as long) with `p - 1` coprime to 65537.
fn random_prime(bits: usize) -> num_bigint::BigUint {
    use ring::rand::SecureRandom;
    let small: Vec<u32> = (3..2000u32)
        .filter(|n| (2..*n).take_while(|d| d * d <= *n).all(|d| n % d != 0))
        .collect();
    let rng = ring::rand::SystemRandom::new();
    let mut bytes = vec![0u8; bits / 8];
    loop {
        rng.fill(&mut bytes).unwrap();
        bytes[0] |= 0xC0;
        bytes[bits / 8 - 1] |= 1;
        let c = num_bigint::BigUint::from_bytes_be(&bytes);
        let zero = num_bigint::BigUint::ZERO;
        if small.iter().any(|s| &c % *s == zero) || (&c - 1u32) % 65_537u32 == zero {
            continue;
        }
        if probably_prime(&c) {
            return c;
        }
    }
}

/// Miller-Rabin over the first prime bases; ample for random candidates.
fn probably_prime(n: &num_bigint::BigUint) -> bool {
    use num_bigint::BigUint;
    let one = BigUint::from(1u32);
    let n1 = n - &one;
    let s = n1.trailing_zeros().unwrap();
    let d = &n1 >> s;
    'bases: for a in [2u32, 3, 5, 7, 11, 13, 17, 19, 23, 29] {
        let mut x = BigUint::from(a).modpow(&d, n);
        if x == one || x == n1 {
            continue;
        }
        for _ in 1..s {
            x = &x * &x % n;
            if x == n1 {
                continue 'bases;
            }
        }
        return false;
    }
    true
}

fn jwks() -> Value {
    let public = ring::signature::RsaPublicKeyComponents::<Vec<u8>>::from(keypair().public());
    json!({"keys": [
        {"kty": "EC", "kid": "other", "crv": "P-256", "x": "AA", "y": "AA"},
        {"kty": "RSA", "kid": "test", "use": "sig", "alg": "RS256",
         "n": URL_SAFE_NO_PAD.encode(&public.n), "e": URL_SAFE_NO_PAD.encode(&public.e)}
    ]})
}

fn sign_jwt(header: &Value, claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let key = keypair();
    let mut sig = vec![0; key.public().modulus_len()];
    key.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &ring::rand::SystemRandom::new(),
        input.as_bytes(),
        &mut sig,
    )
    .unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

fn id_token(issuer: &str, nonce: &str, sub: &str) -> String {
    sign_jwt(
        &json!({"alg": "RS256", "kid": "test", "typ": "JWT"}),
        &json!({"iss": issuer, "aud": "oaiapp_test", "sub": sub, "email": "dev@example.com",
                "nonce": nonce, "exp": now() + 3600, "iat": now()}),
    )
}

fn expect<'a>(nonce: &'a str) -> IdExpectations<'a> {
    IdExpectations {
        issuer: "https://auth.example",
        client_id: "oaiapp_test",
        nonce,
        now: now(),
    }
}

#[test]
fn pkce_matches_the_rfc_7636_example() {
    assert_eq!(
        pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    let (a, b) = (random_value(), random_value());
    assert_ne!(a, b);
    assert!(
        a.len() >= 43
            && a.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    );
}

#[test]
fn a_valid_id_token_verifies_and_every_mismatch_is_refused() {
    let good = id_token("https://auth.example", "n1", "user-1");
    let claims = verify_id_token(&good, &jwks(), &expect("n1")).unwrap();
    assert_eq!(claims.sub, "user-1");
    assert_eq!(claims.email.as_deref(), Some("dev@example.com"));

    let refused = |token: &str, e: IdExpectations<'_>, why: &str| {
        let err = verify_id_token(token, &jwks(), &e).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Auth);
        assert!(err.message.contains(why), "{why}: {}", err.message);
    };
    refused(&good, expect("n2"), "nonce");
    refused(
        &good,
        IdExpectations {
            client_id: "oaiapp_other",
            ..expect("n1")
        },
        "different client",
    );
    refused(
        &good,
        IdExpectations {
            issuer: "https://evil.example",
            ..expect("n1")
        },
        "issuer",
    );
    refused(
        &good,
        IdExpectations {
            now: now() + 7200,
            ..expect("n1")
        },
        "expired",
    );
    // A changed payload under the original signature.
    let mut parts: Vec<&str> = good.split('.').collect();
    let forged = URL_SAFE_NO_PAD.encode(
        json!({"iss": "https://auth.example", "aud": "oaiapp_test", "sub": "admin",
               "nonce": "n1", "exp": now() + 3600})
        .to_string(),
    );
    parts[1] = &forged;
    refused(&parts.join("."), expect("n1"), "signature");
    // "none" and HMAC tokens are never accepted.
    let none = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
        good.split('.').nth(1).unwrap()
    );
    refused(&none, expect("n1"), "algorithm");
    let unknown_key = sign_jwt(
        &json!({"alg": "RS256", "kid": "rotated"}),
        &json!({"iss": "https://auth.example", "aud": "oaiapp_test", "sub": "u", "nonce": "n1", "exp": now() + 60}),
    );
    refused(&unknown_key, expect("n1"), "unknown key");
    // An audience list naming the client is accepted.
    let listed = sign_jwt(
        &json!({"alg": "RS256", "kid": "test"}),
        &json!({"iss": "https://auth.example", "aud": ["x", "oaiapp_test"], "sub": "u", "nonce": "n1", "exp": now() + 60}),
    );
    assert!(verify_id_token(&listed, &jwks(), &expect("n1")).is_ok());
}

#[test]
fn callbacks_are_matched_by_path_and_state() {
    assert!(parse_callback("/favicon.ico", "s").is_none());
    assert!(parse_callback("/callback?code=c&state=s", "s").is_none());
    assert!(
        parse_callback("/auth/callback?code=c&state=other", "s")
            .unwrap()
            .is_err()
    );
    assert!(
        parse_callback("/auth/callback?state=s", "s")
            .unwrap()
            .is_err()
    );
    assert_eq!(
        parse_callback("/auth/callback?code=c%2B1&state=s&client_id=oaiapp_x", "s")
            .unwrap()
            .unwrap(),
        Callback::Code {
            code: "c+1".into(),
            client_id: Some("oaiapp_x".into())
        }
    );
    assert_eq!(
        parse_callback("/auth/callback?error=access_denied&state=s", "s")
            .unwrap()
            .unwrap(),
        Callback::Error {
            error: "access_denied".into(),
            description: None
        }
    );
}

#[test]
fn only_listed_models_are_offered() {
    let listing = json!({"models": [
        {"slug": "gpt-6.1-sol", "display_name": "GPT-6.1 Sol", "visibility": "list"},
        {"slug": "internal", "display_name": "Hidden", "visibility": "hide"},
        {"slug": "gpt-6-luna", "visibility": "list"}
    ]});
    assert_eq!(
        plan_models(&listing),
        vec![
            PlanModel {
                slug: "gpt-6.1-sol".into(),
                display_name: "GPT-6.1 Sol".into()
            },
            PlanModel {
                slug: "gpt-6-luna".into(),
                display_name: "gpt-6-luna".into()
            },
        ]
    );
}

#[test]
fn debug_output_never_shows_tokens() {
    let account = Account {
        access_token: Some("secret-access".into()),
        refresh_token: Some("secret-refresh".into()),
        id_token: Some("secret-id".into()),
        ..Account::default()
    };
    let shown = format!("{account:?}");
    assert!(!shown.contains("secret"), "{shown}");
}

type Handler = dyn Fn(&str, &str, &str) -> (u16, String) + Send + Sync;

/// A scripted authorization server on loopback.
struct AuthServer {
    base: String,
    requests: Arc<Mutex<Vec<(String, String, String)>>>,
}

impl AuthServer {
    async fn start(handler: Arc<Handler>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let (handler, seen) = (handler.clone(), seen.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let (head, body) = loop {
                        let n = stream.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf).into_owned();
                        if let Some(end) = text.find("\r\n\r\n") {
                            let head = text[..end].to_owned();
                            let length: usize = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            if buf.len() >= end + 4 + length {
                                break (head, text[end + 4..end + 4 + length].to_owned());
                            }
                        }
                    };
                    let mut words = head.split_whitespace();
                    let (method, path) = (
                        words.next().unwrap_or("").to_owned(),
                        words.next().unwrap_or("").to_owned(),
                    );
                    seen.lock()
                        .unwrap()
                        .push((method.clone(), path.clone(), body.clone()));
                    let (status, reply) = handler(&method, &path, &body);
                    let out = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                        reply.len()
                    );
                    let _ = stream.write_all(out.as_bytes()).await;
                });
            }
        });
        Self { base, requests }
    }

    fn token_requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, path, _)| path == "/api/accounts/oauth/token")
            .map(|(_, _, body)| body.clone())
            .collect()
    }
}

fn form(body: &str) -> std::collections::HashMap<String, String> {
    reqwest::Url::parse(&format!("http://x/?{body}"))
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// The authorization server's behaviour; `nonce` is set once a sign-in starts.
fn openai_like(
    base: Arc<Mutex<String>>,
    nonce: Arc<Mutex<String>>,
    sub: &'static str,
) -> Arc<Handler> {
    Arc::new(move |method, path, body| {
        let base = base.lock().unwrap().clone();
        match (method, path) {
            ("GET", "/.well-known/openid-configuration") => (
                200,
                json!({
                "issuer": base, "jwks_uri": format!("{base}/jwks"),
                "revocation_endpoint": format!("{base}/oauth/revoke")})
                .to_string(),
            ),
            ("GET", "/jwks") => (200, jwks().to_string()),
            ("POST", "/oauth/revoke") => (200, String::new()),
            ("POST", "/api/accounts/oauth/token") => {
                let f = form(body);
                match f.get("grant_type").map(String::as_str) {
                    Some("authorization_code") if f["client_id"] == "oaiapp_test"
                        && f["code"] == "code-1" && f.contains_key("code_verifier")
                        && f["resource"] == API_BASE =>
                    {
                        (200, json!({"access_token": "at-1", "refresh_token": "rt-1",
                            "id_token": id_token(&base, &nonce.lock().unwrap(), sub),
                            "token_type": "Bearer", "expires_in": 3600,
                            "scope": "chatgpt.tokens.use.direct email offline_access openid profile resource.invoke"}).to_string())
                    }
                    Some("refresh_token") if f["refresh_token"] == "rt-1" && f["client_id"] == "oaiapp_test" => {
                        (200, json!({"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 3600,
                            "scope": "chatgpt.tokens.use.direct email offline_access openid profile resource.invoke"}).to_string())
                    }
                    _ => (400, json!({"error": "invalid_grant"}).to_string()),
                }
            }
            _ => (404, "{}".into()),
        }
    })
}

/// Plays the browser: requests the callback URL and returns the page status.
async fn browser(redirect_uri: &str, query: &str) -> u16 {
    let url = reqwest::Url::parse(redirect_uri).unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", url.port().unwrap()))
        .await
        .unwrap();
    let request = format!(
        "GET {}?{query} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        url.path()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply).await;
    reply
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn temp_store() -> (Store, PathBuf) {
    let root =
        std::env::temp_dir().join(format!("declass-chatgpt-{}", uuid::Uuid::new_v4().simple()));
    (Store::new(root.join("credentials").join("chatgpt")), root)
}

fn query(url: &str) -> std::collections::HashMap<String, String> {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

#[tokio::test]
async fn sign_in_registers_renews_reauthorizes_and_signs_out() {
    use std::os::unix::fs::PermissionsExt;
    let (base, nonce) = (
        Arc::new(Mutex::new(String::new())),
        Arc::new(Mutex::new(String::new())),
    );
    let server = AuthServer::start(openai_like(base.clone(), nonce.clone(), "user-1")).await;
    *base.lock().unwrap() = server.base.clone();
    let issuer = Issuer::at(&server.base);
    let (store, root) = temp_store();

    // First sign-in registers Declass.
    let pending = begin(&store, &issuer).await.unwrap();
    assert!(pending.registering());
    let q = query(pending.url());
    assert_eq!(q["client_id"], "dynamic_agent_client");
    assert_eq!(q["agent_name_hint"], "Declass");
    assert!(q["ext_agent_host_id"].starts_with("urn:uuid:"));
    assert!(
        q["redirect_uri"].starts_with("http://127.0.0.1:")
            && q["redirect_uri"].ends_with("/auth/callback")
    );
    assert_eq!(q["scope"], SCOPES);
    assert_eq!(q["resource"], API_BASE);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["code_challenge"], pkce_challenge(&pending.verifier));
    assert!(!q.contains_key("id_token_hint"));
    *nonce.lock().unwrap() = pending.nonce.clone();
    let (redirect, state) = (pending.redirect_uri.clone(), pending.state.clone());
    let browse = tokio::spawn(async move {
        // A stale tab is refused; the real callback completes the sign-in.
        assert_eq!(browser(&redirect, "code=old&state=stale").await, 400);
        assert_eq!(
            browser(
                &redirect,
                &format!("code=code-1&state={state}&client_id=oaiapp_test")
            )
            .await,
            200
        );
    });
    let signed = pending.finish(Duration::from_secs(10)).await.unwrap();
    browse.await.unwrap();
    assert!(signed.registered);
    assert_eq!(signed.account.client_id, "oaiapp_test");
    assert_eq!(signed.account.subject, "user-1");
    assert_eq!(signed.account.email.as_deref(), Some("dev@example.com"));
    assert!(signed.account.plan_enabled());
    let file = store.dir().join("account.json");
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(store.dir()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(!format!("{:?}", signed.account).contains("rt-1"));

    // The token is used until it is refused, then renewed once.
    let session = PlanSession::new(store.clone(), issuer.clone());
    assert_eq!(session.token().await.unwrap(), "at-1");
    session.refused("at-1").await.unwrap();
    assert_eq!(session.token().await.unwrap(), "at-2");
    let saved = store.account().unwrap().unwrap();
    assert_eq!(saved.refresh_token.as_deref(), Some("rt-2"));
    let refreshes: Vec<_> = server
        .token_requests()
        .into_iter()
        .filter(|b| b.contains("refresh_token"))
        .collect();
    assert_eq!(refreshes.len(), 1);
    assert!(!refreshes[0].contains("dynamic_agent_client") && !refreshes[0].contains("scope="));
    // Another session reads the renewed token from disk instead of refreshing.
    let other = PlanSession::new(store.clone(), issuer.clone());
    assert_eq!(other.token().await.unwrap(), "at-2");
    assert_eq!(server.token_requests().len(), 2);

    // Signing in again reuses the registration.
    let again = begin(&store, &issuer).await.unwrap();
    assert!(!again.registering());
    let q = query(again.url());
    assert_eq!(q["client_id"], "oaiapp_test");
    assert!(!q.contains_key("agent_name_hint"));
    assert_eq!(q["login_hint"], "dev@example.com");
    assert!(q.contains_key("id_token_hint"));
    assert!(!query(again.display_url()).contains_key("id_token_hint"));
    assert_eq!(q["ext_agent_host_id"], signed.account.ext_agent_host_id);
    drop(again);

    // Signing out revokes, clears the tokens and keeps the registration.
    let out = sign_out(&store, &issuer, false).await.unwrap();
    assert_eq!(
        out,
        SignedOut {
            account: Some("dev@example.com".into()),
            revoked: true
        }
    );
    let kept = store.account().unwrap().unwrap();
    assert!(!kept.signed_in() && kept.id_token.is_none());
    assert_eq!(kept.client_id, "oaiapp_test");
    let err = PlanSession::new(store.clone(), issuer.clone())
        .token()
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Auth);
    assert!(err.message.contains("declass login chatgpt"));
    let revoke = server
        .requests
        .lock()
        .unwrap()
        .iter()
        .find(|(_, p, _)| p == "/oauth/revoke")
        .cloned()
        .unwrap();
    let f = form(&revoke.2);
    assert_eq!(
        (
            f["token"].as_str(),
            f["token_type_hint"].as_str(),
            f["client_id"].as_str()
        ),
        ("rt-2", "refresh_token", "oaiapp_test")
    );
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_declined_sign_in_saves_nothing() {
    let (base, nonce) = (
        Arc::new(Mutex::new(String::new())),
        Arc::new(Mutex::new(String::new())),
    );
    let server = AuthServer::start(openai_like(base.clone(), nonce, "user-1")).await;
    *base.lock().unwrap() = server.base.clone();
    let (store, root) = temp_store();
    let pending = begin(&store, &Issuer::at(&server.base)).await.unwrap();
    let (redirect, state) = (pending.redirect_uri.clone(), pending.state.clone());
    tokio::spawn(
        async move { browser(&redirect, &format!("error=access_denied&state={state}")).await },
    );
    let err = pending.finish(Duration::from_secs(10)).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::Auth);
    assert!(err.message.contains("isn't enabled"), "{}", err.message);
    assert!(store.account().unwrap().is_none());
    assert!(server.token_requests().is_empty());
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_registration_without_an_issued_client_is_incomplete() {
    let (base, nonce) = (
        Arc::new(Mutex::new(String::new())),
        Arc::new(Mutex::new(String::new())),
    );
    let server = AuthServer::start(openai_like(base.clone(), nonce, "user-1")).await;
    *base.lock().unwrap() = server.base.clone();
    let (store, root) = temp_store();
    let pending = begin(&store, &Issuer::at(&server.base)).await.unwrap();
    let (redirect, state) = (pending.redirect_uri.clone(), pending.state.clone());
    tokio::spawn(async move { browser(&redirect, &format!("code=code-1&state={state}")).await });
    let err = pending.finish(Duration::from_secs(10)).await.unwrap_err();
    assert!(err.message.contains("issued client id"), "{}", err.message);
    assert!(server.token_requests().is_empty());
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_dead_refresh_token_ends_the_sign_in_and_a_missing_scope_blocks_use() {
    let (base, nonce) = (
        Arc::new(Mutex::new(String::new())),
        Arc::new(Mutex::new(String::new())),
    );
    let server = AuthServer::start(openai_like(base.clone(), nonce, "user-1")).await;
    *base.lock().unwrap() = server.base.clone();
    let issuer = Issuer::at(&server.base);
    let (store, root) = temp_store();
    let expired = Account {
        issuer: server.base.clone(),
        client_id: "oaiapp_test".into(),
        ext_agent_host_id: "urn:uuid:1".into(),
        subject: "user-1".into(),
        email: Some("dev@example.com".into()),
        id_token: Some("id".into()),
        access_token: Some("at-old".into()),
        refresh_token: Some("rt-revoked".into()),
        expires_at: Some(now() - 10),
        scopes: vec![PLAN_SCOPE.into()],
        saved_at: Some(now() - 4000),
    };
    store.save_account(&expired).unwrap();
    let err = PlanSession::new(store.clone(), issuer.clone())
        .token()
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Auth);
    assert!(err.message.contains("invalid_grant") && err.message.contains("declass login chatgpt"));
    let kept = store.account().unwrap().unwrap();
    assert!(!kept.signed_in());
    assert_eq!(kept.client_id, "oaiapp_test");

    let no_plan = Account {
        expires_at: Some(now() + 3600),
        refresh_token: Some("rt-1".into()),
        scopes: vec!["openid".into(), "email".into()],
        ..expired
    };
    store.save_account(&no_plan).unwrap();
    let err = PlanSession::new(store.clone(), issuer.clone())
        .token()
        .await
        .unwrap_err();
    assert!(err.message.contains("isn't enabled"), "{}", err.message);
    // Signing in again asks for consent to plan usage.
    let pending = begin(&store, &issuer).await.unwrap();
    assert_eq!(query(pending.url())["prompt"], "consent");
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_temporary_refresh_failure_keeps_the_credentials() {
    let server = AuthServer::start(Arc::new(|_: &str, _: &str, _: &str| {
        (503, "{}".to_string())
    }))
    .await;
    let issuer = Issuer::at(&server.base);
    let (store, root) = temp_store();
    let account = Account {
        issuer: server.base.clone(),
        client_id: "oaiapp_test".into(),
        subject: "user-1".into(),
        refresh_token: Some("rt-1".into()),
        access_token: Some("at-1".into()),
        expires_at: Some(now() - 1),
        scopes: vec![PLAN_SCOPE.into()],
        ..Account::default()
    };
    store.save_account(&account).unwrap();
    let err = PlanSession::new(store.clone(), issuer)
        .token()
        .await
        .unwrap_err();
    assert!(err.is_retryable(), "{err:?}");
    assert_eq!(store.account().unwrap().unwrap(), account);
    let _ = std::fs::remove_dir_all(root);
}

// ---------------------------------------------------------------------------
// Error paths, sign-out, revocation, renewal and the model listing: the
// branches the happy-path tests above do not reach.
// ---------------------------------------------------------------------------

/// An authorization server with OpenAI-like discovery/JWKS/revoke and a
/// configurable token endpoint. The `token` closure receives the form body,
/// the issuer base and the current nonce. Returns the server plus the `base`
/// and `nonce` cells the test fills in after `begin`.
async fn server_with_token(
    token: impl Fn(&std::collections::HashMap<String, String>, String, String) -> (u16, String)
    + Send
    + Sync
    + 'static,
) -> (AuthServer, Arc<Mutex<String>>, Arc<Mutex<String>>) {
    let (base, nonce) = (
        Arc::new(Mutex::new(String::new())),
        Arc::new(Mutex::new(String::new())),
    );
    let (b, n) = (base.clone(), nonce.clone());
    let server = AuthServer::start(Arc::new(move |method, path, body| {
        let base = b.lock().unwrap().clone();
        let nonce = n.lock().unwrap().clone();
        match (method, path) {
            ("GET", "/.well-known/openid-configuration") => (
                200,
                json!({
                    "issuer": base,
                    "jwks_uri": format!("{base}/jwks"),
                    "revocation_endpoint": format!("{base}/oauth/revoke")
                })
                .to_string(),
            ),
            ("GET", "/jwks") => (200, jwks().to_string()),
            ("POST", "/oauth/revoke") => (200, String::new()),
            ("POST", "/api/accounts/oauth/token") => token(&form(body), base, nonce),
            _ => (404, "{}".into()),
        }
    }))
    .await;
    (server, base, nonce)
}

/// A successful token response, optionally carrying the ID and refresh tokens.
fn ok_tokens(
    base: &str,
    nonce: &str,
    sub: &str,
    with_id: bool,
    with_refresh: bool,
) -> (u16, String) {
    let mut m = json!({
        "access_token": "at-1",
        "token_type": "Bearer",
        "expires_in": 3600,
        "scope": "chatgpt.tokens.use.direct email offline_access openid profile resource.invoke"
    });
    if with_id {
        m["id_token"] = json!(id_token(base, nonce, sub));
    }
    if with_refresh {
        m["refresh_token"] = json!("rt-1");
    }
    (200, m.to_string())
}

/// Completes a sign-in whose callback the test scripts, and returns the result.
async fn complete_sign_in(
    store: &Store,
    issuer: &Issuer,
    nonce: &Arc<Mutex<String>>,
    query: &str,
) -> Result<SignedIn, ProviderError> {
    let pending = begin(store, issuer).await.unwrap();
    *nonce.lock().unwrap() = pending.nonce.clone();
    let (redirect, state) = (pending.redirect_uri.clone(), pending.state.clone());
    let q = query.to_string();
    let browse =
        tokio::spawn(async move { browser(&redirect, &q.replace("{state}", &state)).await });
    let out = pending.finish(Duration::from_secs(10)).await;
    browse.await.unwrap();
    out
}

#[test]
fn the_openai_issuer_points_at_openai() {
    let issuer = Issuer::openai();
    assert_eq!(issuer.as_str(), ISSUER);
    assert_eq!(issuer.as_str(), "https://auth.openai.com");
}

#[tokio::test]
async fn pending_debug_does_not_leak_the_sign_in_secrets() {
    let (server, base, _n) = server_with_token(|_, _, _| (400, "{}".into())).await;
    *base.lock().unwrap() = server.base.clone();
    let (store, root) = temp_store();
    let pending = begin(&store, &Issuer::at(&server.base)).await.unwrap();
    let dbg = format!("{pending:?}");
    assert!(dbg.contains("Pending"), "{dbg}");
    assert!(!dbg.contains(&pending.state), "state leaked: {dbg}");
    assert!(!dbg.contains(&pending.nonce), "nonce leaked: {dbg}");
    assert!(!dbg.contains(&pending.verifier), "verifier leaked: {dbg}");
    drop(pending);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_unreadable_account_file_is_reported() {
    let (store, root) = temp_store();
    std::fs::create_dir_all(store.dir()).unwrap();
    std::fs::write(store.account_path(), b"not json").unwrap();
    let err = store.account().unwrap_err();
    assert_eq!(err.kind, ErrorKind::Auth);
    assert!(err.message.contains("unreadable"), "{}", err.message);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn token_errors_map_to_provider_errors() {
    let server_err = TokenError::OAuth {
        code: "boom".into(),
        status: 503,
    }
    .into_provider_error();
    assert_eq!(server_err.kind, ErrorKind::Status(503));
    assert_eq!(server_err.http_status, Some(503));
    let auth_err = TokenError::OAuth {
        code: "invalid_grant".into(),
        status: 400,
    }
    .into_provider_error();
    assert_eq!(auth_err.kind, ErrorKind::Auth);
    let other =
        TokenError::Other(ProviderError::new(ErrorKind::Transport, "x")).into_provider_error();
    assert!(matches!(other.kind, ErrorKind::Transport));
}

#[test]
fn verify_id_token_rejects_malformed_and_unexpected_tokens() {
    let jwks = jwks();
    let expect = expect("nonce-1");

    // Not a JWT at all.
    let err = verify_id_token("not-a-jwt", &jwks, &expect).unwrap_err();
    assert!(err.message.contains("not a JWT"), "{}", err.message);

    // No kid, exactly one RSA key published: that key is used.
    let no_kid = sign_jwt(
        &json!({"alg": "RS256", "typ": "JWT"}),
        &json!({"iss": "https://auth.example", "aud": "oaiapp_test", "sub": "user-1",
                "nonce": "nonce-1", "exp": now() + 3600}),
    );
    verify_id_token(&no_kid, &jwks, &expect).unwrap();

    // No kid, two RSA keys published: ambiguous, refused.
    let public = ring::signature::RsaPublicKeyComponents::<Vec<u8>>::from(keypair().public());
    let rsa = |kid: &str| {
        json!({"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
               "n": URL_SAFE_NO_PAD.encode(&public.n), "e": URL_SAFE_NO_PAD.encode(&public.e)})
    };
    let two = json!({"keys": [rsa("a"), rsa("b")]});
    let err = verify_id_token(&no_kid, &two, &expect).unwrap_err();
    assert!(err.message.contains("unknown key"), "{}", err.message);

    // `aud` as an array containing the client: accepted.
    let aud_array = sign_jwt(
        &json!({"alg": "RS256", "kid": "test"}),
        &json!({"iss": "https://auth.example", "aud": ["oaiapp_test", "other"], "sub": "user-1",
                "nonce": "nonce-1", "exp": now() + 3600}),
    );
    verify_id_token(&aud_array, &jwks, &expect).unwrap();

    // `aud` missing entirely: refused.
    let no_aud = sign_jwt(
        &json!({"alg": "RS256", "kid": "test"}),
        &json!({"iss": "https://auth.example", "sub": "user-1",
                "nonce": "nonce-1", "exp": now() + 3600}),
    );
    let err = verify_id_token(&no_aud, &jwks, &expect).unwrap_err();
    assert!(err.message.contains("different client"), "{}", err.message);
}

#[tokio::test]
async fn sign_out_without_an_account_reports_nothing() {
    let (server, _b, _n) = server_with_token(|_, _, _| (400, "{}".into())).await;
    let (store, root) = temp_store();
    let out = sign_out(&store, &Issuer::at(&server.base), false)
        .await
        .unwrap();
    assert_eq!(
        out,
        SignedOut {
            account: None,
            revoked: false
        }
    );
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn sign_out_forget_removes_the_registration() {
    let (base, nonce) = (
        Arc::new(Mutex::new(String::new())),
        Arc::new(Mutex::new(String::new())),
    );
    let server = AuthServer::start(openai_like(base.clone(), nonce.clone(), "user-1")).await;
    *base.lock().unwrap() = server.base.clone();
    let issuer = Issuer::at(&server.base);
    let (store, root) = temp_store();
    let out = complete_sign_in(
        &store,
        &issuer,
        &nonce,
        "code=code-1&state={state}&client_id=oaiapp_test",
    )
    .await
    .unwrap();
    assert!(out.registered);
    assert!(store.account_path().exists());
    let out = sign_out(&store, &issuer, true).await.unwrap();
    assert_eq!(out.account.as_deref(), Some("dev@example.com"));
    assert!(out.revoked);
    assert!(
        !store.account_path().exists(),
        "--forget removed the account file"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// An authorization server whose discovery omits the revocation endpoint and
/// whose revoke replies with `revoke_status`.
async fn revoke_server(
    revoke_status: u16,
    with_endpoint: bool,
) -> (AuthServer, Arc<Mutex<String>>) {
    let base = Arc::new(Mutex::new(String::new()));
    let b = base.clone();
    let server = AuthServer::start(Arc::new(move |method, path, _body| {
        let base = b.lock().unwrap().clone();
        let mut discovery = json!({"issuer": base, "jwks_uri": format!("{base}/jwks")});
        if with_endpoint {
            discovery["revocation_endpoint"] = json!(format!("{base}/oauth/revoke"));
        }
        match (method, path) {
            ("GET", "/.well-known/openid-configuration") => (200, discovery.to_string()),
            ("GET", "/jwks") => (200, jwks().to_string()),
            ("POST", "/oauth/revoke") => {
                (revoke_status, json!({"error": "invalid_token"}).to_string())
            }
            _ => (404, "{}".into()),
        }
    }))
    .await;
    *base.lock().unwrap() = server.base.clone();
    (server, base)
}

fn signed_in_account(issuer: &str) -> Account {
    Account {
        issuer: issuer.to_owned(),
        client_id: "oaiapp_test".into(),
        subject: "user-1".into(),
        refresh_token: Some("rt-1".into()),
        access_token: Some("at-1".into()),
        expires_at: Some(now() + 3600),
        scopes: vec![PLAN_SCOPE.into()],
        ..Account::default()
    }
}

#[tokio::test]
async fn revocation_without_a_published_endpoint_is_reported() {
    let (server, _base) = revoke_server(200, false).await;
    let issuer = Issuer::at(&server.base);
    let (store, root) = temp_store();
    store
        .save_account(&signed_in_account(&server.base))
        .unwrap();
    let out = sign_out(&store, &issuer, false).await.unwrap();
    assert!(!out.revoked, "no revocation endpoint => not revoked");
    let kept = store.account().unwrap().unwrap();
    assert!(!kept.signed_in(), "tokens are still cleared");
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_refused_revocation_is_reported() {
    let (server, _base) = revoke_server(400, true).await;
    let issuer = Issuer::at(&server.base);
    let (store, root) = temp_store();
    store
        .save_account(&signed_in_account(&server.base))
        .unwrap();
    let out = sign_out(&store, &issuer, false).await.unwrap();
    assert!(!out.revoked, "a 400 revocation is refused, not confirmed");
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_server_error_during_revocation_is_retried_then_reported() {
    let (server, _base) = revoke_server(500, true).await;
    let issuer = Issuer::at(&server.base);
    let (store, root) = temp_store();
    store
        .save_account(&signed_in_account(&server.base))
        .unwrap();
    let out = sign_out(&store, &issuer, false).await.unwrap();
    assert!(
        !out.revoked,
        "a 500 revocation is retried then reported as failed"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn finish_times_out_when_no_browser_arrives() {
    let (server, _b, _n) = server_with_token(|_, _, _| (400, "{}".into())).await;
    let (store, root) = temp_store();
    let pending = begin(&store, &Issuer::at(&server.base)).await.unwrap();
    let err = pending.finish(Duration::from_millis(50)).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::Timeout);
    assert!(err.message.contains("in time"), "{}", err.message);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_sign_in_error_other_than_denial_is_reported() {
    let (server, _b, _n) = server_with_token(|_, _, _| (400, "{}".into())).await;
    let (store, root) = temp_store();
    let pending = begin(&store, &Issuer::at(&server.base)).await.unwrap();
    let (redirect, state) = (pending.redirect_uri.clone(), pending.state.clone());
    tokio::spawn(async move {
        browser(
            &redirect,
            &format!("error=server_error&error_description=boom&state={state}"),
        )
        .await
    });
    let err = pending.finish(Duration::from_secs(10)).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::Auth);
    assert!(
        err.message.contains("sign-in failed (server_error)"),
        "{}",
        err.message
    );
    assert!(err.message.contains("boom"), "{}", err.message);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_sign_in_returning_a_different_client_is_refused() {
    let (server, base, _n) = server_with_token(|_, _, _| (400, "{}".into())).await;
    *base.lock().unwrap() = server.base.clone();
    let issuer = Issuer::at(&server.base);
    let (store, root) = temp_store();
    let mut account = signed_in_account(&server.base);
    account.access_token = None;
    account.refresh_token = None;
    account.expires_at = None;
    store.save_account(&account).unwrap();
    let pending = begin(&store, &issuer).await.unwrap();
    assert!(!pending.registering());
    let (redirect, state) = (pending.redirect_uri.clone(), pending.state.clone());
    tokio::spawn(async move {
        browser(
            &redirect,
            &format!("code=code-1&state={state}&client_id=other_client"),
        )
        .await
    });
    let err = pending.finish(Duration::from_secs(10)).await.unwrap_err();
    assert!(
        err.message.contains("different client id"),
        "{}",
        err.message
    );
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_refused_sign_in_code_is_reported() {
    let (server, base, nonce) =
        server_with_token(|_, _, _| (400, json!({"error": "invalid_grant"}).to_string())).await;
    *base.lock().unwrap() = server.base.clone();
    let (store, root) = temp_store();
    let err = complete_sign_in(
        &store,
        &Issuer::at(&server.base),
        &nonce,
        "code=code-1&state={state}&client_id=oaiapp_test",
    )
    .await
    .unwrap_err();
    assert!(
        err.message.contains("the sign-in code was refused"),
        "{}",
        err.message
    );
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_sign_in_without_an_id_token_is_refused() {
    let (server, base, nonce) =
        server_with_token(|_, _, _| ok_tokens("", "", "user-1", false, true)).await;
    *base.lock().unwrap() = server.base.clone();
    let (store, root) = temp_store();
    let err = complete_sign_in(
        &store,
        &Issuer::at(&server.base),
        &nonce,
        "code=code-1&state={state}&client_id=oaiapp_test",
    )
    .await
    .unwrap_err();
    assert!(err.message.contains("no ID token"), "{}", err.message);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_sign_in_without_a_refresh_token_is_refused() {
    let (server, base, nonce) =
        server_with_token(|_, base, nonce| ok_tokens(&base, &nonce, "user-1", true, false)).await;
    *base.lock().unwrap() = server.base.clone();
    let (store, root) = temp_store();
    let err = complete_sign_in(
        &store,
        &Issuer::at(&server.base),
        &nonce,
        "code=code-1&state={state}&client_id=oaiapp_test",
    )
    .await
    .unwrap_err();
    assert!(err.message.contains("no refresh token"), "{}", err.message);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn signing_in_as_a_different_account_is_refused() {
    let (server, base, nonce) =
        server_with_token(|_, base, nonce| ok_tokens(&base, &nonce, "user-2", true, true)).await;
    *base.lock().unwrap() = server.base.clone();
    let issuer = Issuer::at(&server.base);
    let (store, root) = temp_store();
    let mut account = signed_in_account(&server.base);
    account.subject = "user-1".into();
    account.access_token = None;
    account.refresh_token = None;
    account.expires_at = None;
    store.save_account(&account).unwrap();
    let err = complete_sign_in(
        &store,
        &issuer,
        &nonce,
        "code=code-1&state={state}&client_id=oaiapp_test",
    )
    .await
    .unwrap_err();
    assert!(
        err.message.contains("different ChatGPT account"),
        "{}",
        err.message
    );
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn a_request_to_the_wrong_path_is_answered_with_404_and_ignored() {
    let (server, base, nonce) =
        server_with_token(|_, base, nonce| ok_tokens(&base, &nonce, "user-1", true, true)).await;
    *base.lock().unwrap() = server.base.clone();
    let (store, root) = temp_store();
    let pending = begin(&store, &Issuer::at(&server.base)).await.unwrap();
    *nonce.lock().unwrap() = pending.nonce.clone();
    let (redirect, state) = (pending.redirect_uri.clone(), pending.state.clone());
    let browse = tokio::spawn(async move {
        let url = reqwest::Url::parse(&redirect).unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", url.port().unwrap()))
            .await
            .unwrap();
        stream
            .write_all(b"GET /wrong-path HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut reply = String::new();
        let _ = stream.read_to_string(&mut reply).await;
        assert!(reply.contains("404"), "{reply}");
        browser(
            &redirect,
            &format!("code=code-1&state={state}&client_id=oaiapp_test"),
        )
        .await
    });
    let signed = pending.finish(Duration::from_secs(10)).await.unwrap();
    assert_eq!(signed.account.subject, "user-1");
    browse.await.unwrap();
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn renew_returns_the_account_another_process_already_renewed() {
    let (server, base, _n) = server_with_token(|_, _, _| (400, "{}".into())).await;
    *base.lock().unwrap() = server.base.clone();
    let issuer = Issuer::at(&server.base);
    let (store, root) = temp_store();
    let stale = Account {
        access_token: Some("at-old".into()),
        expires_at: Some(now() - 10),
        ..signed_in_account(&server.base)
    };
    // Another process renews on disk while this session holds the stale copy.
    let fresh = Account {
        access_token: Some("at-fresh".into()),
        expires_at: Some(now() + 3600),
        ..stale.clone()
    };
    store.save_account(&fresh).unwrap();
    let session = PlanSession::new(store.clone(), issuer);
    let out = session.renew(&stale).await.unwrap();
    assert_eq!(out.access_token.as_deref(), Some("at-fresh"));
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn an_invalid_client_registration_is_reported_on_renewal() {
    let (server, base, _n) =
        server_with_token(|_, _, _| (400, json!({"error": "invalid_client"}).to_string())).await;
    *base.lock().unwrap() = server.base.clone();
    let issuer = Issuer::at(&server.base);
    let (store, root) = temp_store();
    let mut account = signed_in_account(&server.base);
    account.expires_at = Some(now() - 10);
    store.save_account(&account).unwrap();
    let err = PlanSession::new(store.clone(), issuer)
        .token()
        .await
        .unwrap_err();
    assert!(
        err.message.contains("OpenAI no longer accepts"),
        "{}",
        err.message
    );
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn token_request_maps_oauth_and_non_json_errors() {
    // An OAuth error code comes back as TokenError::OAuth.
    let (server, base, _n) =
        server_with_token(|_, _, _| (400, json!({"error": "invalid_grant"}).to_string())).await;
    *base.lock().unwrap() = server.base.clone();
    let issuer = Issuer::at(&server.base);
    let client = issuer.client().unwrap();
    let err = match token_request(
        &client,
        &issuer.token_url(),
        &[("grant_type", "refresh_token")],
    )
    .await
    {
        Ok(_) => panic!("expected the token endpoint to refuse"),
        Err(e) => e,
    };
    assert!(
        matches!(err, TokenError::OAuth { ref code, status: 400 } if code == "invalid_grant"),
        "{err:?}"
    );

    // A non-JSON error body falls back to the HTTP status kind.
    let (server2, base2, _n2) = server_with_token(|_, _, _| (400, "not json".to_string())).await;
    *base2.lock().unwrap() = server2.base.clone();
    let issuer2 = Issuer::at(&server2.base);
    let client2 = issuer2.client().unwrap();
    let err2 = match token_request(
        &client2,
        &issuer2.token_url(),
        &[("grant_type", "refresh_token")],
    )
    .await
    {
        Ok(_) => panic!("expected the token endpoint to refuse"),
        Err(e) => e.into_provider_error(),
    };
    assert_eq!(err2.kind, ErrorKind::Auth);
    assert!(err2.message.contains("HTTP 400"), "{}", err2.message);
}

#[tokio::test]
async fn discovery_rejects_a_different_issuer_and_get_json_reports_status() {
    let server = AuthServer::start(Arc::new(move |_method, path, _body| match path {
        "/.well-known/openid-configuration" => (
            200,
            json!({
                "issuer": "https://evil.example",
                "jwks_uri": "https://evil.example/jwks"
            })
            .to_string(),
        ),
        _ => (404, "{}".into()),
    }))
    .await;
    let issuer = Issuer::at(&server.base);
    let client = issuer.client().unwrap();
    let err = Discovery::fetch(&issuer, &client).await.unwrap_err();
    assert!(err.message.contains("different issuer"), "{}", err.message);

    // get_json on a non-2xx reports the status.
    let (server2, _b2, _n2) = server_with_token(|_, _, _| (500, "{}".into())).await;
    let issuer2 = Issuer::at(&server2.base);
    let client2 = issuer2.client().unwrap();
    let err2 = get_json::<Value>(&client2, &format!("{}/nope", server2.base))
        .await
        .unwrap_err();
    assert_eq!(err2.kind, ErrorKind::Status(404));
    assert_eq!(err2.http_status, Some(404));
}

#[tokio::test]
async fn list_models_returns_the_displayable_models() {
    let base = Arc::new(Mutex::new(String::new()));
    let server = AuthServer::start(Arc::new(move |_method, path, _body| match path {
        "/models" => (
            200,
            json!({"models": [
                {"slug": "gpt-5", "display_name": "GPT-5", "visibility": "list"},
                {"slug": "hidden", "visibility": "hidden"},
                {"slug": "no-name", "visibility": "list"}
            ]})
            .to_string(),
        ),
        _ => (404, "{}".into()),
    }))
    .await;
    *base.lock().unwrap() = server.base.clone();
    let models = list_models("at-1", &server.base).await.unwrap();
    assert_eq!(models.len(), 2, "hidden models are filtered out");
    assert_eq!(models[0].slug, "gpt-5");
    assert_eq!(models[0].display_name, "GPT-5");
    assert_eq!(models[1].slug, "no-name");
    assert_eq!(
        models[1].display_name, "no-name",
        "display_name falls back to the slug"
    );
}
