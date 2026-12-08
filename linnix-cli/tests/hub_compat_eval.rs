//! Behavioral eval suite for `linnix-cli` and `linnix-cli mcp serve` against
//! fleet-hub error envelopes, key-role rejections, terminal control stripping,
//! and mixed-version fleet kernel event-loss warnings (PRs #130, #131, #132).

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command as StdCommand, Stdio};

use assert_cmd::Command;
use httpmock::prelude::*;
use serde_json::{json, Value};

struct McpHarness {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
}

impl McpHarness {
    fn spawn(url: &str, token: Option<&str>) -> Self {
        let mut cmd = StdCommand::new(assert_cmd::cargo::cargo_bin!("linnix-cli"));
        cmd.args(["--url", url, "mcp", "serve"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if let Some(tok) = token {
            cmd.env("LINNIX_API_TOKEN", tok);
        } else {
            cmd.env_remove("LINNIX_API_TOKEN");
        }
        let mut child = cmd.spawn().expect("spawn linnix-cli mcp serve");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut h = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let init = h.request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "hub-compat-eval", "version": "0"},
            }),
        );
        assert_eq!(init["result"]["serverInfo"]["name"], "linnix");
        h.notify("notifications/initialized");
        h
    }

    fn send(&mut self, msg: &Value) {
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let mut line = String::new();
        loop {
            line.clear();
            let n = self.stdout.read_line(&mut line).unwrap();
            assert!(n > 0, "MCP server closed stdout unexpectedly");
            if line.trim().is_empty() {
                continue;
            }
            let v: Value = serde_json::from_str(&line).unwrap();
            if v.get("id").is_some() {
                return v;
            }
        }
    }

    fn notify(&mut self, method: &str) {
        self.send(&json!({"jsonrpc": "2.0", "method": method, "params": {}}));
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> (bool, String) {
        let resp = self.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        );
        let result = &resp["result"];
        let is_error = result["isError"].as_bool().unwrap_or(false);
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        (is_error, text)
    }
}

impl Drop for McpHarness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test]
async fn explain_and_investigate_surface_hub_errors_send_bearer_and_strip_terminal_escapes() {
    struct Case {
        status: u16,
        code: &'static str,
        server_msg: &'static str,
        expect_visible: &'static str,
    }
    let cases = [
        Case {
            status: 403,
            code: "wrong_key_role",
            server_msg: "this key is an agent key; create a reader key with --role reader\x1b[31mFAKE\x1b[0m",
            expect_visible: "--role reader",
        },
        Case {
            status: 401,
            code: "auth_failed",
            server_msg: "API key has been revoked",
            expect_visible: "API key has been revoked",
        },
        Case {
            status: 422,
            code: "incident_incomplete",
            server_msg: "exported by an agent that does not send its trigger readings; upgrade the agent",
            expect_visible: "upgrade the agent",
        },
        Case {
            status: 501,
            code: "not_on_hub",
            server_msg: "query the node's cognitod directly for live per-process state",
            expect_visible: "query the node's cognitod directly",
        },
    ];

    for c in cases {
        let server = MockServer::start_async().await;
        let body = json!({
            "error": { "code": c.code, "message": c.server_msg, "request_id": "req-eval" }
        })
        .to_string();

        let _explain_mock = server
            .mock_async(|when, then| {
                when.method(GET)
                    .path("/incidents/7")
                    .header("authorization", "Bearer lnx_eval_token");
                then.status(c.status)
                    .header("content-type", "application/json")
                    .body(body.clone());
            })
            .await;

        let _inv_mock = server
            .mock_async(|when, then| {
                when.method(GET)
                    .path("/attribution")
                    .header("authorization", "Bearer lnx_eval_token");
                then.status(c.status)
                    .header("content-type", "application/json")
                    .body(body.clone());
            })
            .await;

        let explain_out = Command::new(assert_cmd::cargo::cargo_bin!("linnix-cli"))
            .env("LINNIX_API_TOKEN", "lnx_eval_token")
            .args(["--url", &server.base_url(), "--no-color", "explain", "7"])
            .output()
            .unwrap();
        assert!(!explain_out.status.success());
        let explain_err = String::from_utf8(explain_out.stderr).unwrap();
        assert!(
            explain_err.contains(c.expect_visible),
            "explain ({}) stderr missing {:?}: {explain_err}",
            c.code,
            c.expect_visible
        );
        assert!(
            !explain_err.contains('\x1b'),
            "explain ({}) must strip ESC terminal controls: {explain_err:?}",
            c.code
        );

        let inv_out = Command::new(assert_cmd::cargo::cargo_bin!("linnix-cli"))
            .env("LINNIX_API_TOKEN", "lnx_eval_token")
            .args([
                "--url",
                &server.base_url(),
                "--no-color",
                "investigate",
                "prod/payment-api",
            ])
            .output()
            .unwrap();
        assert!(!inv_out.status.success());
        let inv_err = String::from_utf8(inv_out.stderr).unwrap();
        assert!(
            inv_err.contains(c.expect_visible),
            "investigate ({}) stderr missing {:?}: {inv_err}",
            c.code,
            c.expect_visible
        );
        assert!(
            !inv_err.contains('\x1b'),
            "investigate ({}) must strip ESC terminal controls: {inv_err:?}",
            c.code
        );
    }
}

#[tokio::test]
async fn mcp_tools_surface_hub_403_422_501_messages_and_fallback_only_when_body_is_bare() {
    let server = MockServer::start_async().await;

    // 403 wrong_key_role on /incidents -> must pass hub message through, NOT generic token advice.
    let _m_403 = server
        .mock_async(|when, then| {
            when.method(GET).path("/incidents");
            then.status(403)
                .header("content-type", "application/json")
                .body(r#"{"error":{"code":"wrong_key_role","message":"agent key cannot read; mint a reader key with --role reader"}}"#);
        })
        .await;

    // 422 incident_incomplete on /incidents/42 -> must pass upgrade message through.
    let _m_422 = server
        .mock_async(|when, then| {
            when.method(GET).path("/incidents/42");
            then.status(422)
                .header("content-type", "application/json")
                .body(r#"{"error":{"code":"incident_incomplete","message":"exported without trigger readings; upgrade the agent"}}"#);
        })
        .await;

    // 501 not_on_hub on /processes/1234 -> must pass hub node-only message through.
    let _m_501 = server
        .mock_async(|when, then| {
            when.method(GET).path("/processes/1234");
            then.status(501)
                .header("content-type", "application/json")
                .body(r#"{"error":{"code":"not_on_hub","message":"live process inspection is only on the node's cognitod"}}"#);
        })
        .await;

    // Bare 401 (no JSON message) on /attribution -> falls back to generic LINNIX_API_TOKEN advice.
    let _m_401 = server
        .mock_async(|when, then| {
            when.method(GET).path("/attribution");
            then.status(401).body("Unauthorized");
        })
        .await;

    let mut mcp = McpHarness::spawn(&server.base_url(), Some("lnx_agent_key"));

    let (err_403, text_403) = mcp.call_tool("linnix_recent_incidents", json!({"limit": 5}));
    assert!(err_403);
    assert!(text_403.contains("--role reader"), "{text_403}");
    assert!(
        !text_403.contains("set LINNIX_API_TOKEN"),
        "403 with server message must not print generic LINNIX_API_TOKEN advice: {text_403}"
    );

    let (err_422, text_422) = mcp.call_tool("linnix_explain_incident", json!({"id": 42}));
    assert!(err_422);
    assert!(text_422.contains("upgrade the agent"), "{text_422}");

    let (err_501, text_501) = mcp.call_tool("linnix_explain_process", json!({"pid": 1234}));
    assert!(err_501);
    assert!(text_501.contains("node's cognitod"), "{text_501}");

    let (err_401, text_401) = mcp.call_tool(
        "linnix_investigate_contention",
        json!({"namespace": "prod", "pod": "api"}),
    );
    assert!(err_401);
    assert!(
        text_401.contains("LINNIX_API_TOKEN"),
        "bare 401 without JSON error message should fall back to LINNIX_API_TOKEN advice: {text_401}"
    );
}

#[tokio::test]
async fn mcp_fleet_loss_warnings_distinguish_zero_unknown_and_fleet_summed_drops() {
    // Case 1: Mixed-version hub omits listener_queue_drops -> warns unknown, not zero.
    let mixed = MockServer::start_async().await;
    let _a1 = mixed
        .mock_async(|when, then| {
            when.method(GET).path("/attribution");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"victim":{"pod":"api","namespace":"prod"},"window_minutes":15,"attributions":[]}"#);
        })
        .await;
    let _r1 = mixed
        .mock_async(|when, then| {
            when.method(GET).path("/readyz");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"ready":true,"ebpf_attached":true,"transport":"ringbuf","reason":"ok"}"#);
        })
        .await;
    let _s1 = mixed
        .mock_async(|when, then| {
            when.method(GET).path("/status");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"cpu_pct":0.0,"rss_mb":0,"events_per_sec":0,"rb_overflows":0,"rate_limited":0,"offline":false}"#);
        })
        .await;

    let mut mcp1 = McpHarness::spawn(&mixed.base_url(), None);
    let (is_err1, text1) = mcp1.call_tool(
        "linnix_investigate_contention",
        json!({"namespace": "prod", "pod": "api"}),
    );
    assert!(!is_err1, "{text1}");
    assert!(
        text1.contains("fleet hub")
            && text1.contains("listener_queue_drops")
            && text1.contains("unknown"),
        "mixed-version hub must warn listener_queue_drops is unknown: {text1}"
    );

    // Case 2: Fleet hub with non-zero loss counters -> uses lifetime fleet-summed wording.
    let lossy = MockServer::start_async().await;
    let _a2 = lossy
        .mock_async(|when, then| {
            when.method(GET).path("/attribution");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"victim":{"pod":"api","namespace":"prod"},"window_minutes":15,"attributions":[]}"#);
        })
        .await;
    let _r2 = lossy
        .mock_async(|when, then| {
            when.method(GET).path("/readyz");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"ready":true,"ebpf_attached":true,"transport":"ringbuf","reason":"ok"}"#);
        })
        .await;
    let _s2 = lossy
        .mock_async(|when, then| {
            when.method(GET).path("/status");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"cpu_pct":0.0,"rss_mb":0,"events_per_sec":0,"rb_overflows":12,"rate_limited":3,"listener_queue_drops":1,"offline":false}"#);
        })
        .await;

    let mut mcp2 = McpHarness::spawn(&lossy.base_url(), None);
    let (is_err2, text2) = mcp2.call_tool(
        "linnix_investigate_contention",
        json!({"namespace": "prod", "pod": "api"}),
    );
    assert!(!is_err2, "{text2}");
    assert!(
        text2.contains("12 ring-buffer overflow")
            && text2.contains("summed over its nodes when this is a fleet hub")
            && text2.contains("not scoped to this query's window"),
        "lossy fleet hub warning must use lifetime fleet-summed wording: {text2}"
    );

    // Case 3: Measured zero across all three counters -> no event-loss warning at all.
    let clean = MockServer::start_async().await;
    let _a3 = clean
        .mock_async(|when, then| {
            when.method(GET).path("/attribution");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"victim":{"pod":"api","namespace":"prod"},"window_minutes":15,"attributions":[]}"#);
        })
        .await;
    let _r3 = clean
        .mock_async(|when, then| {
            when.method(GET).path("/readyz");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"ready":true,"ebpf_attached":true,"transport":"ringbuf","reason":"ok"}"#);
        })
        .await;
    let _s3 = clean
        .mock_async(|when, then| {
            when.method(GET).path("/status");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"cpu_pct":0.0,"rss_mb":0,"events_per_sec":0,"rb_overflows":0,"rate_limited":0,"listener_queue_drops":0,"offline":false}"#);
        })
        .await;

    let mut mcp3 = McpHarness::spawn(&clean.base_url(), None);
    let (is_err3, text3) = mcp3.call_tool(
        "linnix_investigate_contention",
        json!({"namespace": "prod", "pod": "api"}),
    );
    assert!(!is_err3, "{text3}");
    assert!(
        !text3.contains("WARNING:"),
        "measured zero across all three loss counters must not emit a warning: {text3}"
    );
}

#[tokio::test]
async fn mcp_system_health_degrades_cleanly_when_fleet_hub_returns_501_on_system() {
    let hub = MockServer::start_async().await;
    let _status = hub
        .mock_async(|when, then| {
            when.method(GET).path("/status");
            then.status(200)
                .header("content-type", "application/json")
                .body(
                    r#"{
                        "cpu_pct": 0.0,
                        "rss_mb": 0,
                        "events_per_sec": 0,
                        "rb_overflows": 5,
                        "rate_limited": 1,
                        "offline": false,
                        "fleet": {
                            "nodes_reporting": 2,
                            "nodes_retained": 3,
                            "nodes_without_loss_counters": ["prod/node-old"],
                            "export_dropped_total": 4,
                            "export_buffered": 2
                        }
                    }"#,
                );
        })
        .await;
    let _system = hub
        .mock_async(|when, then| {
            when.method(GET).path("/system");
            then.status(501)
                .header("content-type", "application/json")
                .body(
                    r#"{"error":{"code":"not_on_hub","message":"/system describes one node's live processes; query that node's cognitod directly"}}"#,
                );
        })
        .await;
    let _readyz = hub
        .mock_async(|when, then| {
            when.method(GET).path("/readyz");
            then.status(503)
                .header("content-type", "application/json")
                .body(
                    r#"{"ready":false,"ebpf_attached":false,"transport":"fleet","reason":"fleet hub: 1 node(s) stopped reporting (prod/node-silent); 1 run without eBPF (prod/node-userspace)"}"#,
                );
        })
        .await;

    let mut mcp = McpHarness::spawn(&hub.base_url(), Some("lnx_reader_key"));

    for detail in ["summary", "evidence", "raw"] {
        let (is_err, text) = mcp.call_tool("linnix_system_health", json!({"detail": detail}));
        assert!(
            !is_err,
            "detail={detail} must not fail on 501 /system: {text}"
        );
        assert!(
            text.contains("prod/node-silent") && text.contains("prod/node-userspace"),
            "detail={detail} must surface /readyz node warnings: {text}"
        );
        assert!(
            text.contains("5 ring-buffer overflow") && text.contains("unknown queue-dropped"),
            "detail={detail} must surface fleet event-loss warning: {text}"
        );
        assert!(
            text.contains("2/3 retained node(s) reporting"),
            "detail={detail} must report fleet node counts: {text}"
        );
        assert!(
            text.contains("query that node's cognitod directly"),
            "detail={detail} must pass through hub 501 explanation: {text}"
        );
        assert!(
            !text.contains("Host: CPU 0.0%"),
            "detail={detail} must never invent single-node host readings: {text}"
        );
        assert!(
            !text.contains("offline mode"),
            "detail={detail} must not emit single-node offline mode note: {text}"
        );
    }

    let (_, evidence) = mcp.call_tool("linnix_system_health", json!({"detail": "evidence"}));
    assert!(
        evidence.contains("prod/node-old") && evidence.contains("4 dropped, 2 buffered"),
        "evidence tier must include fleet export and unmeasured node details: {evidence}"
    );

    let (_, raw) = mcp.call_tool("linnix_system_health", json!({"detail": "raw"}));
    assert!(
        raw.contains("/readyz, as the daemon sent it:")
            && raw.contains("/status, as the daemon sent it:")
            && raw.contains("/system: 501 Not Implemented"),
        "raw tier must include /readyz and /status JSON plus 501 /system note: {raw}"
    );
}

#[tokio::test]
async fn mcp_system_health_still_fails_loudly_on_non_501_system_errors() {
    let hub = MockServer::start_async().await;
    let _status = hub
        .mock_async(|when, then| {
            when.method(GET).path("/status");
            then.status(200)
                .header("content-type", "application/json")
                .body(r#"{"cpu_pct":1.0,"rss_mb":32,"events_per_sec":10,"rb_overflows":0,"rate_limited":0,"listener_queue_drops":0,"offline":false}"#);
        })
        .await;
    let _system = hub
        .mock_async(|when, then| {
            when.method(GET).path("/system");
            then.status(500).body("internal failure");
        })
        .await;

    let mut mcp = McpHarness::spawn(&hub.base_url(), None);
    let (is_err, text) = mcp.call_tool("linnix_system_health", json!({}));
    assert!(is_err, "500 on /system must still fail loudly: {text}");
    assert!(text.contains("500"), "{text}");
}

#[test]
fn mcp_detail_parameter_exposes_plain_string_enum_schema() {
    let mut mcp = McpHarness::spawn("http://127.0.0.1:1", None);
    let listed = mcp.request("tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().expect("tools array");
    let contention = tools
        .iter()
        .find(|t| t["name"] == "linnix_investigate_contention")
        .expect("linnix_investigate_contention listed");
    let schema = &contention["inputSchema"];
    let detail_prop = &schema["properties"]["detail"];

    // Resolve $ref into $defs if schemars placed Detail in $defs.
    let resolved = if let Some(r) = detail_prop.get("$ref").and_then(|v| v.as_str()) {
        let key = r.rsplit('/').next().unwrap();
        &schema["$defs"][key]
    } else {
        detail_prop
    };

    assert_eq!(
        resolved["type"], "string",
        "Detail schema should be plain string enum: {resolved}"
    );
    assert_eq!(
        resolved["enum"],
        json!(["summary", "evidence", "raw"]),
        "Detail schema should list exact enum values: {resolved}"
    );
    assert!(
        resolved.get("oneOf").is_none(),
        "Detail schema must not emit oneOf/const: {resolved}"
    );
}
