//! SSE framing: every event the gateway sends in reply to a POST must carry a
//! JSON-RPC message.
//!
//! rmcp's defaults open each stream with a "priming" event (an empty `data:` plus
//! `id:`/`retry:`). The MCP spec allows it, but strict clients parse every event
//! as JSON and drop the connection right after `initialize`. rmcp configures the
//! `initialize` stream and the per-request streams separately, so both are checked.

use fineco_gateway::Gateway;

const CT: (&str, &str) = ("Content-Type", "application/json");
const ACC: (&str, &str) = ("Accept", "application/json, text/event-stream");

/// Assert that `body` is an SSE stream whose every event is a JSON-RPC message,
/// and return the messages.
fn json_rpc_events(what: &str, body: &str) -> Vec<serde_json::Value> {
    let events: Vec<serde_json::Value> = body
        .replace("\r\n", "\n")
        .split("\n\n")
        // httptiny does not decode chunked bodies, so skip blocks that hold only
        // HTTP chunk-size lines.
        .filter(|event| event.lines().any(|line| line.contains(':')))
        .map(|event| {
            let data = event
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(str::trim_start)
                .collect::<Vec<_>>()
                .join("\n");
            let message: serde_json::Value = serde_json::from_str(&data)
                .unwrap_or_else(|_| panic!("{what}: SSE event is not JSON: {event:?}"));
            assert_eq!(message["jsonrpc"], "2.0", "{what}: not JSON-RPC: {event:?}");
            message
        })
        .collect();
    assert!(!events.is_empty(), "{what}: no SSE events in {body:?}");
    events
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_sse_event_carries_a_json_rpc_message() {
    let gateway = Gateway::new("/tmp/fineco-gateway-sse-unused.sock");
    let app = axum::Router::new().fallback_service(gateway.into_service());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });

    let base = format!("http://{addr}/mcp");
    tokio::task::spawn_blocking(move || {
        for version in ["2025-03-26", "2025-06-18", "2025-11-25"] {
            let init = httptiny::post(
                &base,
                &[CT, ACC],
                &format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{version}","capabilities":{{}},"clientInfo":{{"name":"t","version":"0"}}}}}}"#
                ),
            )
            .expect("initialize");
            assert_eq!(init.status, 200, "{version}: {}", init.body);
            let messages = json_rpc_events(&format!("{version} initialize"), &init.body);
            assert_eq!(messages[0]["result"]["protocolVersion"], version);

            let session = init.header("mcp-session-id").expect("session").to_string();
            let sid = ("Mcp-Session-Id", session.as_str());
            let ver = ("MCP-Protocol-Version", version);
            let ready = httptiny::post(
                &base,
                &[CT, ACC, sid, ver],
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            )
            .expect("initialized");
            assert_eq!(ready.status, 202, "{version}: {}", ready.body);

            let list = httptiny::post(
                &base,
                &[CT, ACC, sid, ver],
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            )
            .expect("tools/list");
            assert_eq!(list.status, 200, "{version}: {}", list.body);
            let messages = json_rpc_events(&format!("{version} tools/list"), &list.body);
            assert!(
                messages[0]["result"]["tools"]
                    .as_array()
                    .is_some_and(|tools| !tools.is_empty()),
                "{version}: tools/list returned no tools"
            );
        }
    })
    .await
    .expect("join");
}
