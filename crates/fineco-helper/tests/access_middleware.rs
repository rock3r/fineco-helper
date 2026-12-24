//! The gateway's Cloudflare Access middleware (M6): when Access is configured,
//! every request must carry a valid `Cf-Access-Jwt-Assertion` JWT. A missing,
//! spoofed, or invalid token is rejected with 401 before reaching the MCP
//! service; a valid owner token passes through.
//!
//! Reuses the gateway crate's offline RSA test key + JWKS fixtures.

use std::sync::Arc;
use std::time::Duration;

use fineco_gateway::Gateway;
use fineco_gateway::access::{AccessConfig, AccessVerifier};
use fineco_helper::serve::gateway_router;
use fineco_ipc::Policy;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};

const TEST_KEY_PEM: &str = include_str!("../../fineco-gateway/tests/fixtures/access-test-key.pem");
const TEST_JWKS: &str = include_str!("../../fineco-gateway/tests/fixtures/access-test-jwks.json");
const ISSUER: &str = "https://team.cloudflareaccess.com";
const AUDIENCE: &str = "test-aud-tag-0123456789abcdef";
const OWNER_EMAIL: &str = "owner@example.com";

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn valid_token() -> String {
    let claims = serde_json::json!({
        "iss": ISSUER,
        "aud": [AUDIENCE],
        "exp": now() + 3600,
        "iat": now(),
        "email": OWNER_EMAIL,
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key-1".to_string());
    let key = EncodingKey::from_rsa_pem(TEST_KEY_PEM.as_bytes()).expect("key");
    encode(&header, &claims, &key).expect("sign")
}

fn owner_policy() -> Policy {
    Policy::from_json(
        r#"{"version":1,"auth_ids":{"owner":{"capabilities":["portfolio.shareable.read"]}}}"#,
    )
    .expect("policy")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_middleware_enforces_a_valid_token() {
    let gateway = Gateway::new("/tmp/fineco-helper-access-unused.sock").with_policy(owner_policy());
    let keys: JwkSet = serde_json::from_str(TEST_JWKS).expect("jwks");
    let verifier = Arc::new(AccessVerifier::new(
        AccessConfig {
            issuer: ISSUER.to_string(),
            audience: AUDIENCE.to_string(),
            owner_email: Some(OWNER_EMAIL.to_string()),
            owner_common_name: None,
        },
        keys,
    ));
    let app = gateway_router(gateway, Some(verifier));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let base = format!("http://{addr}/");
    let token = valid_token();
    let statuses = tokio::task::spawn_blocking(move || {
        let ct = ("Content-Type", "application/json");
        let acc = ("Accept", "application/json, text/event-stream");
        // No Access header → 401.
        let missing = httptiny::post(&base, &[ct, acc], INIT)
            .expect("post")
            .status;
        // A garbage token → 401.
        let bad = httptiny::post(
            &base,
            &[ct, acc, ("Cf-Access-Jwt-Assertion", "not.a.jwt")],
            INIT,
        )
        .expect("post")
        .status;
        // A valid owner token → 200 (reaches the MCP service).
        let ok = httptiny::post(
            &base,
            &[ct, acc, ("Cf-Access-Jwt-Assertion", token.as_str())],
            INIT,
        )
        .expect("post")
        .status;
        (missing, bad, ok)
    })
    .await
    .expect("join");

    assert_eq!(statuses.0, 401, "missing Access token must be rejected");
    assert_eq!(statuses.1, 401, "an invalid Access token must be rejected");
    assert_eq!(statuses.2, 200, "a valid owner token must pass through");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_access_configured_requests_pass() {
    // Loopback-only / dev mode: no Access middleware, initialize succeeds.
    let gateway = Gateway::new("/tmp/fineco-helper-access-none.sock").with_policy(owner_policy());
    let app = gateway_router(gateway, None);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let base = format!("http://{addr}/");
    let status = tokio::task::spawn_blocking(move || {
        httptiny::post(
            &base,
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
            ],
            INIT,
        )
        .expect("post")
        .status
    })
    .await
    .expect("join");
    assert_eq!(status, 200, "no Access => initialize passes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_request_body_is_rejected() {
    // The rmcp Streamable HTTP handler buffers the whole request body before
    // parsing, so an oversized body must be rejected up front (413) rather than
    // allocated whole. Tested without Access to isolate the body-limit layer.
    let gateway =
        Gateway::new("/tmp/fineco-helper-bodylimit-unused.sock").with_policy(owner_policy());
    let app = gateway_router(gateway, None);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let base = format!("http://{addr}/");
    let outcome = tokio::task::spawn_blocking(move || {
        // A VALID initialize whose `clientInfo.name` is well over the 256 KiB cap:
        // old (unbounded) code parses it and returns 200; the cap must reject it.
        let pad = "x".repeat(512 * 1024);
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-06-18","capabilities":{{}},"clientInfo":{{"name":"{pad}","version":"0"}}}}}}"#
        );
        httptiny::post(
            &base,
            &[
                ("Content-Type", "application/json"),
                ("Accept", "application/json, text/event-stream"),
            ],
            &body,
        )
        .map(|response| response.status)
    })
    .await
    .expect("join");
    // The gateway rejects the oversized body either with a clean 413 or — because a
    // non-proxy client keeps sending after the server rejects early — a connection
    // reset. Both mean the body was NOT accepted; only the old unbounded path
    // returned 200. (In production Cloudflare fronts the origin and surfaces the
    // 413 cleanly.)
    match outcome {
        Ok(status) => assert_ne!(status, 200, "an oversized request body must be rejected"),
        Err(_) => { /* connection reset mid-body = rejected before buffering */ }
    }
}

/// A Cloudflare service-token `common_name` (no `email`) — the CLI channel.
const SERVICE_CN: &str = "78599ba946c2e172fc40b29726e4d835.access";

fn service_token() -> String {
    let claims = serde_json::json!({
        "iss": ISSUER,
        "aud": [AUDIENCE],
        "exp": now() + 3600,
        "iat": now(),
        "common_name": SERVICE_CN,
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key-1".to_string());
    let key = EncodingKey::from_rsa_pem(TEST_KEY_PEM.as_bytes()).expect("key");
    encode(&header, &claims, &key).expect("sign")
}

/// Drive the MCP Streamable HTTP handshake (initialize → initialized → tools/list)
/// with `token` and return the raw `tools/list` response body (which contains the
/// tool names as JSON strings).
fn list_tools_body(base: &str, token: &str) -> String {
    let ct = ("Content-Type", "application/json");
    let acc = ("Accept", "application/json, text/event-stream");
    let auth = ("Cf-Access-Jwt-Assertion", token);
    let init = httptiny::post(base, &[ct, acc, auth], INIT).expect("init");
    assert_eq!(init.status, 200, "initialize should pass: {}", init.body);
    let session = init
        .header("mcp-session-id")
        .expect("initialize returns a session id")
        .to_string();
    let sid = ("Mcp-Session-Id", session.as_str());
    let _ = httptiny::post(
        base,
        &[ct, acc, auth, sid],
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    );
    let list = httptiny::post(
        base,
        &[ct, acc, auth, sid],
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    )
    .expect("tools/list");
    assert_eq!(list.status, 200, "tools/list should pass: {}", list.body);
    list.body
}

fn mcp_json(body: &str) -> serde_json::Value {
    if let Ok(value) = serde_json::from_str(body) {
        return value;
    }
    let data = body
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim_start)
        .collect::<Vec<_>>()
        .join("\n");
    serde_json::from_str(data.trim()).expect("MCP response JSON")
}

/// Drive the handshake then `tools/call` `tool` (empty args) with `token`, and
/// return the raw response body.
fn call_tool_body(base: &str, token: &str, tool: &str) -> String {
    let ct = ("Content-Type", "application/json");
    let acc = ("Accept", "application/json, text/event-stream");
    let auth = ("Cf-Access-Jwt-Assertion", token);
    let init = httptiny::post(base, &[ct, acc, auth], INIT).expect("init");
    let session = init
        .header("mcp-session-id")
        .expect("session id")
        .to_string();
    let sid = ("Mcp-Session-Id", session.as_str());
    let _ = httptiny::post(
        base,
        &[ct, acc, auth, sid],
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    );
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"{tool}","arguments":{{}}}}}}"#
    );
    httptiny::post(base, &[ct, acc, auth, sid], &body)
        .expect("tools/call")
        .body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_market_mcp_schemas_are_closed() {
    let gateway = Gateway::new("/tmp/fineco-helper-schema-unused.sock")
        .with_policy(owner_policy())
        .with_connector_allowlist(
            fineco_gateway::DEFAULT_CONNECTOR_TOOLS
                .iter()
                .map(|name| name.to_string()),
        );
    let keys: JwkSet = serde_json::from_str(TEST_JWKS).expect("jwks");
    let verifier = Arc::new(AccessVerifier::new(
        AccessConfig {
            issuer: ISSUER.to_string(),
            audience: AUDIENCE.to_string(),
            owner_email: Some(OWNER_EMAIL.to_string()),
            owner_common_name: Some(SERVICE_CN.to_string()),
        },
        keys,
    ));
    let app = gateway_router(gateway, Some(verifier));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let base = format!("http://{addr}/");
    let cli = service_token();
    let body = tokio::task::spawn_blocking(move || list_tools_body(&base, &cli))
        .await
        .expect("join");
    let json = mcp_json(&body);
    let tools = json["result"]["tools"].as_array().expect("tools array");
    let market_search = tools
        .iter()
        .find(|tool| tool["name"] == "market_search_asset")
        .expect("market_search_asset listed on CLI channel");
    assert_eq!(
        market_search["inputSchema"]["additionalProperties"],
        serde_json::Value::Bool(false),
        "market_search_asset params schema must be closed: {market_search}"
    );
    let market_details = tools
        .iter()
        .find(|tool| tool["name"] == "market_get_asset_details")
        .expect("market_get_asset_details listed on CLI channel");
    assert_eq!(
        market_details["inputSchema"]["additionalProperties"],
        serde_json::Value::Bool(false),
        "market_get_asset_details params schema must be closed: {market_details}"
    );
    let market_indices = tools
        .iter()
        .find(|tool| tool["name"] == "market_get_indices")
        .expect("market_get_indices listed on CLI channel");
    assert_eq!(
        market_indices["inputSchema"]["additionalProperties"],
        serde_json::Value::Bool(false),
        "market_get_indices params schema must be closed: {market_indices}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connector_channel_is_tool_scoped_while_cli_is_full() {
    // Dual-pin deployment with the DEFAULT connector allowlist: the connector
    // (email/OAuth) channel must NOT see the default-blocked tools, while the CLI
    // (service-token) channel keeps the full set.
    let gateway = Gateway::new("/tmp/fineco-helper-scope-unused.sock")
        .with_policy(owner_policy())
        .with_connector_allowlist(
            fineco_gateway::DEFAULT_CONNECTOR_TOOLS
                .iter()
                .map(|name| name.to_string()),
        );
    let keys: JwkSet = serde_json::from_str(TEST_JWKS).expect("jwks");
    let verifier = Arc::new(AccessVerifier::new(
        AccessConfig {
            issuer: ISSUER.to_string(),
            audience: AUDIENCE.to_string(),
            owner_email: Some(OWNER_EMAIL.to_string()),
            owner_common_name: Some(SERVICE_CN.to_string()),
        },
        keys,
    ));
    let app = gateway_router(gateway, Some(verifier));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let base = format!("http://{addr}/");
    let connector = valid_token(); // email → connector channel
    let cli = service_token(); // common_name → CLI channel
    let (connector_tools, cli_tools, blocked_call, allowed_call) =
        tokio::task::spawn_blocking(move || {
            (
                list_tools_body(&base, &connector),
                list_tools_body(&base, &cli),
                // A blocked tool, CALLED on the connector channel, must be refused...
                call_tool_body(&base, &connector, "portfolio_get_latest_full_snapshot"),
                // ...while an allowed tool passes the scope gate (then fails on the
                // absent store socket — a different error, NOT "tool not found").
                call_tool_body(&base, &connector, "portfolio_get_freshness"),
            )
        })
        .await
        .expect("join");

    let blocked = [
        "portfolio_get_latest_snapshot_summary",
        "portfolio_get_latest_full_snapshot",
        "portfolio_get_history",
        "portfolio_get_position_history",
    ];
    for tool in blocked {
        assert!(
            !connector_tools.contains(tool),
            "connector channel must not list {tool}; got: {connector_tools}"
        );
        assert!(
            cli_tools.contains(tool),
            "CLI channel must list {tool}; got: {cli_tools}"
        );
    }
    // `cacheScope` is a 2026-07-28 field; older protocol versions must not get it.
    assert!(!connector_tools.contains("cacheScope"), "{connector_tools}");
    // The connector still sees an allowed tool.
    assert!(
        connector_tools.contains("portfolio_get_latest_shareable_report"),
        "connector channel should list the shareable report; got: {connector_tools}"
    );
    // call_tool gating mirrors list_tools hiding: a blocked tool is refused, an
    // allowed tool is not (it gets past the scope gate to dispatch).
    assert!(
        blocked_call.contains("tool not found"),
        "connector call to a blocked tool must be refused; got: {blocked_call}"
    );
    assert!(
        !allowed_call.contains("tool not found"),
        "connector call to an allowed tool must pass the scope gate; got: {allowed_call}"
    );
}

/// Send one sessionless MCP 2026-07-28 request (no `initialize`, no session id)
/// with `token` and return the raw response body.
fn stateless_body(base: &str, token: &str, method: &str, tool: Option<&str>) -> String {
    let mut params = serde_json::json!({
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "0"},
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    });
    let mut headers = vec![
        ("Content-Type", "application/json"),
        ("Accept", "application/json, text/event-stream"),
        ("Cf-Access-Jwt-Assertion", token),
        ("MCP-Protocol-Version", "2026-07-28"),
        ("Mcp-Method", method),
    ];
    if let Some(tool) = tool {
        params["name"] = tool.into();
        params["arguments"] = serde_json::json!({});
        headers.push(("Mcp-Name", tool));
    }
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    httptiny::post(base, &headers, &body.to_string())
        .expect("stateless post")
        .body
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connector_scoping_also_covers_sessionless_requests() {
    // MCP 2026-07-28 requests skip the session handshake and take a different path
    // through rmcp; the per-channel tool allowlist must hold there too.
    let gateway = Gateway::new("/tmp/fineco-helper-stateless-unused.sock")
        .with_policy(owner_policy())
        .with_connector_allowlist(
            fineco_gateway::DEFAULT_CONNECTOR_TOOLS
                .iter()
                .map(|name| name.to_string()),
        );
    let keys: JwkSet = serde_json::from_str(TEST_JWKS).expect("jwks");
    let verifier = Arc::new(AccessVerifier::new(
        AccessConfig {
            issuer: ISSUER.to_string(),
            audience: AUDIENCE.to_string(),
            owner_email: Some(OWNER_EMAIL.to_string()),
            owner_common_name: Some(SERVICE_CN.to_string()),
        },
        keys,
    ));
    let app = gateway_router(gateway, Some(verifier));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });

    const BLOCKED: &str = "portfolio_get_latest_full_snapshot";
    const ALLOWED: &str = "portfolio_get_freshness";
    let base = format!("http://{addr}/");
    let connector = valid_token();
    let cli = service_token();
    let (connector_tools, cli_tools, blocked_call, allowed_call, unauthenticated) =
        tokio::task::spawn_blocking(move || {
            (
                stateless_body(&base, &connector, "tools/list", None),
                stateless_body(&base, &cli, "tools/list", None),
                stateless_body(&base, &connector, "tools/call", Some(BLOCKED)),
                stateless_body(&base, &connector, "tools/call", Some(ALLOWED)),
                stateless_body(&base, "not.a.jwt", "tools/list", None),
            )
        })
        .await
        .expect("join");

    assert!(connector_tools.contains(ALLOWED), "{connector_tools}");
    assert!(!connector_tools.contains(BLOCKED), "{connector_tools}");
    assert!(cli_tools.contains(BLOCKED), "{cli_tools}");
    // The list differs per channel, so no shared cache may reuse it.
    for tools in [&connector_tools, &cli_tools] {
        assert!(tools.contains(r#""cacheScope":"private""#), "{tools}");
    }
    assert!(blocked_call.contains("tool not found"), "{blocked_call}");
    assert!(
        allowed_call.contains("jsonrpc") && !allowed_call.contains("tool not found"),
        "{allowed_call}"
    );
    assert!(!unauthenticated.contains("jsonrpc"), "{unauthenticated}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_is_unusable_from_the_other_access_channel() {
    // A connector that learns a CLI session id must not be able to resume that
    // session's streams (which may carry replies from connector-blocked tools),
    // post to it, or close it. The same holds in the other direction.
    let gateway =
        Gateway::new("/tmp/fineco-helper-channel-unused.sock").with_policy(owner_policy());
    let keys: JwkSet = serde_json::from_str(TEST_JWKS).expect("jwks");
    let verifier = Arc::new(AccessVerifier::new(
        AccessConfig {
            issuer: ISSUER.to_string(),
            audience: AUDIENCE.to_string(),
            owner_email: Some(OWNER_EMAIL.to_string()),
            owner_common_name: Some(SERVICE_CN.to_string()),
        },
        keys,
    ));
    let app = gateway_router(gateway, Some(verifier));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });

    tokio::task::spawn_blocking(move || {
        const PING: &str = r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#;
        let (connector, cli) = (valid_token(), service_token());
        for (owner, other) in [(&cli, &connector), (&connector, &cli)] {
            let base = format!("http://{addr}/");
            let ct = ("Content-Type", "application/json");
            let acc = ("Accept", "application/json, text/event-stream");
            let owner_auth = ("Cf-Access-Jwt-Assertion", owner.as_str());
            let init = httptiny::post(&base, &[ct, acc, owner_auth], INIT).expect("init");
            let session = init.header("mcp-session-id").expect("session").to_string();
            let sid = ("Mcp-Session-Id", session.as_str());
            httptiny::post(
                &base,
                &[ct, acc, owner_auth, sid],
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            )
            .expect("initialized");

            for method in ["GET", "DELETE"] {
                assert_eq!(
                    raw_status(addr, method, other, &session),
                    404,
                    "{method} from the other channel"
                );
            }
            let other_auth = ("Cf-Access-Jwt-Assertion", other.as_str());
            let post = httptiny::post(&base, &[ct, acc, other_auth, sid], PING).expect("post");
            assert_eq!(post.status, 404, "POST from the other channel");

            // The session still works for the channel that created it.
            let ping = httptiny::post(&base, &[ct, acc, owner_auth, sid], PING).expect("ping");
            assert_eq!(ping.status, 200, "{}", ping.body);
            assert_eq!(raw_status(addr, "GET", owner, &session), 200);
        }
    })
    .await
    .expect("join");
}

/// Send a body-less request on `session` and return only the status code, so an
/// open-ended GET stream does not have to finish.
fn raw_status(addr: std::net::SocketAddr, method: &str, token: &str, session: &str) -> u16 {
    use std::io::{BufRead, Write};
    let mut stream = std::net::TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    write!(
        stream,
        "{method} / HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\
         Cf-Access-Jwt-Assertion: {token}\r\nMcp-Session-Id: {session}\r\n\
         Connection: close\r\n\r\n"
    )
    .expect("write");
    let mut line = String::new();
    std::io::BufReader::new(stream)
        .read_line(&mut line)
        .expect("status line");
    line.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("status code")
}
