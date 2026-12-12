//! Behavioral eval suite for the open agent's cloud exporter wire contract
//! (PRs #128, #130, #132).
//!
//! Drives the public `cognitod::cloud::Exporter` seam against a local loopback
//! mock edge implementing only the frozen v1 HTTP/JSON contract (`schema_version
//! = "1.0.0"`), verifying operator-observable durability, trigger-reading
//! immutability, kernel event-loss semantics, stall-attribution watermarks, and
//! cleartext transport guards.

use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use flate2::read::GzDecoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use cognitod::attribution::BlameMetrics;
use cognitod::cloud::exporter::Exporter;
use cognitod::cloud::{ExporterConfig, QualitySnapshot};
use cognitod::collectors::psi::BlameAttribution;
use cognitod::config::CloudConfig;
use cognitod::incidents::{Incident, IncidentStore};
use cognitod::metrics::Metrics;

#[derive(Clone)]
struct MockReply {
    status: StatusCode,
    body: Value,
}

#[derive(Clone)]
struct ReceivedBatch {
    auth: Option<String>,
    raw_json_bytes: Vec<u8>,
    sha256: String,
    envelope: Value,
}

#[derive(Clone)]
struct MockEdgeState {
    reply: Arc<Mutex<MockReply>>,
    received: Arc<Mutex<Vec<ReceivedBatch>>>,
}

impl MockEdgeState {
    fn new(status: StatusCode, body: Value) -> Self {
        Self {
            reply: Arc::new(Mutex::new(MockReply { status, body })),
            received: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn set_reply(&self, status: StatusCode, body: Value) {
        *self.reply.lock().unwrap() = MockReply { status, body };
    }

    fn batches(&self) -> Vec<ReceivedBatch> {
        self.received.lock().unwrap().clone()
    }
}

async fn handle_batch(
    State(state): State<MockEdgeState>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut dec = GzDecoder::new(&body[..]);
    let mut raw = Vec::new();
    dec.read_to_end(&mut raw).expect("valid gzip from exporter");
    let sha256 = hex::encode(Sha256::digest(&raw));
    let envelope: Value = serde_json::from_slice(&raw).expect("valid JSON envelope");

    state.received.lock().unwrap().push(ReceivedBatch {
        auth,
        raw_json_bytes: raw,
        sha256,
        envelope,
    });

    let reply = state.reply.lock().unwrap().clone();
    (reply.status, reply.body.to_string())
}

async fn start_mock_edge(
    initial_status: StatusCode,
    initial_body: Value,
) -> (String, MockEdgeState) {
    let state = MockEdgeState::new(initial_status, initial_body);
    let app = Router::new()
        .route("/v1/event-batches", post(handle_batch))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/v1/event-batches"), state)
}

fn fast_backoff(_failures: u32) -> Duration {
    Duration::from_millis(5)
}

fn exporter_config(
    endpoint: &str,
    token: &str,
    state_dir: &std::path::Path,
    loss_counters: Option<Arc<Metrics>>,
) -> ExporterConfig {
    ExporterConfig {
        endpoint: endpoint.to_string(),
        token: token.to_string(),
        tenant_id: "tn_eval_open_0000000000".to_string(),
        cluster_id_override: Some("clu-eval".to_string()),
        node_id_override: Some("node-eval-1".to_string()),
        export_process_identity: false,
        cgroup_roots: Vec::new(),
        heartbeat_interval_secs: 60,
        state_dir: state_dir.to_path_buf(),
        quality: QualitySnapshot {
            transport: "perf".to_string(),
            btf_available: true,
            rss_probe: "measured".to_string(),
        },
        loss_counters,
    }
}

fn sample_incident(event_type: &str, snapshot: Option<String>) -> Incident {
    Incident {
        id: None,
        timestamp: 1_760_000_000,
        event_type: event_type.to_string(),
        psi_cpu: 74.346,
        psi_memory: 11.204,
        cpu_percent: 96.789,
        load_avg: "12.00,10.50,8.25".to_string(),
        action: "kill".to_string(),
        target_pid: Some(42424),
        target_name: Some("secret-payroll-worker".to_string()),
        system_snapshot: snapshot,
        llm_analysis: None,
        llm_analyzed_at: None,
        investigation: None,
        recovery_time_ms: None,
        psi_after: None,
    }
}

fn spool_files(state_dir: &std::path::Path) -> Vec<String> {
    let dir = state_dir.join("cloud_spool");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".json") && name != "spool.json" {
            out.push(name);
        }
    }
    out.sort();
    out
}

fn quarantine_files(state_dir: &std::path::Path) -> Vec<String> {
    let dir = state_dir.join("cloud_spool").join("quarantine");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".json") {
            out.push(name);
        }
    }
    out.sort();
    out
}

#[tokio::test]
async fn auth_rejection_401_and_403_keeps_batches_spooled_and_delivers_identical_bytes_after_key_fix()
 {
    for (status, code) in [
        (StatusCode::FORBIDDEN, "wrong_key_role"),
        (StatusCode::UNAUTHORIZED, "auth_failed"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            IncidentStore::new(dir.path().join("incidents.db"))
                .await
                .unwrap(),
        );
        let blame = Arc::new(BlameMetrics::new("node-eval-1"));

        store
            .insert(&sample_incident("cpu_starvation", None))
            .await
            .unwrap();

        let (endpoint, edge) = start_mock_edge(
            status,
            json!({"error": {"code": code, "message": "wrong key", "request_id": "req-1"}}),
        )
        .await;

        // First run: misconfigured key gets 401/403. Batch MUST remain spooled
        // on disk and NEVER be quarantined.
        {
            let mut exp = Exporter::new(
                exporter_config(&endpoint, "lnx_wrong_key_000000", dir.path(), None),
                Arc::clone(&store),
                Arc::clone(&blame),
            )
            .await
            .unwrap()
            .with_backoff(fast_backoff);

            exp.tick().await;
            exp.flush().await;
        }

        assert!(
            quarantine_files(dir.path()).is_empty(),
            "status {status} must NOT quarantine batches"
        );
        assert_eq!(
            spool_files(dir.path()),
            vec!["0.json"],
            "status {status} must keep batch 0.json spooled on disk"
        );
        let first_attempt = edge.batches();
        assert_eq!(first_attempt.len(), 1);
        assert_eq!(
            first_attempt[0].auth.as_deref(),
            Some("Bearer lnx_wrong_key_000000")
        );

        // Operator fixes LINNIX_CLOUD_TOKEN and restarts the agent; edge now accepts 202.
        edge.set_reply(
            StatusCode::ACCEPTED,
            json!({"batch_idempotency_key": "b:node-eval-1:0", "status": "accepted", "accepted_events": 3, "duplicate_events": 0}),
        );
        {
            let mut exp = Exporter::new(
                exporter_config(&endpoint, "lnx_active_agent_key", dir.path(), None),
                Arc::clone(&store),
                Arc::clone(&blame),
            )
            .await
            .unwrap()
            .with_backoff(fast_backoff);

            exp.flush().await;
        }

        let all = edge.batches();
        // Restarted exporter drains the preserved spooled batch 0.json first (plus
        // its own startup degradation_state batch 1.json sealed by flush).
        assert!(
            all.len() >= 2,
            "status {status}: restarted agent must drain preserved spooled batch (got {})",
            all.len()
        );
        assert_eq!(all[1].auth.as_deref(), Some("Bearer lnx_active_agent_key"));
        assert_eq!(
            all[1].sha256, first_attempt[0].sha256,
            "status {status}: retried batch must be byte-identical after restart"
        );
        assert_eq!(
            all[1].envelope["batch_idempotency_key"],
            first_attempt[0].envelope["batch_idempotency_key"]
        );
        assert!(
            spool_files(dir.path()).is_empty(),
            "spool must empty once edge acknowledges 202"
        );
    }
}

#[tokio::test]
async fn non_retryable_409_413_422_quarantines_with_note_and_never_retries() {
    for (status, expected_snippet) in [
        (StatusCode::CONFLICT, "409"),
        (StatusCode::PAYLOAD_TOO_LARGE, "413"),
        (StatusCode::UNPROCESSABLE_ENTITY, "422"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            IncidentStore::new(dir.path().join("incidents.db"))
                .await
                .unwrap(),
        );
        let blame = Arc::new(BlameMetrics::new("node-eval-1"));

        let (endpoint, edge) = start_mock_edge(
            status,
            json!({"error": {"code": "rejected", "message": "permanent client error"}}),
        )
        .await;

        let mut exp = Exporter::new(
            exporter_config(&endpoint, "lnx_agent_key", dir.path(), None),
            Arc::clone(&store),
            Arc::clone(&blame),
        )
        .await
        .unwrap()
        .with_backoff(fast_backoff);

        exp.tick().await;
        exp.flush().await;
        // Additional drain must not re-send the quarantined batch.
        exp.flush().await;

        assert_eq!(
            edge.batches().len(),
            1,
            "status {status} must not be retried"
        );
        assert!(spool_files(dir.path()).is_empty());
        assert_eq!(quarantine_files(dir.path()), vec!["0.json"]);

        let note = std::fs::read_to_string(
            dir.path()
                .join("cloud_spool")
                .join("quarantine")
                .join("0.note"),
        )
        .expect("quarantine .note exists");
        assert!(
            note.contains(expected_snippet),
            "quarantine note for {status} should mention {expected_snippet}, got: {note}"
        );
    }
}

#[tokio::test]
async fn exported_incidents_carry_immutable_trigger_readings_and_scrub_identity_and_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        IncidentStore::new(dir.path().join("incidents.db"))
            .await
            .unwrap(),
    );
    let blame = Arc::new(BlameMetrics::new("node-eval-1"));

    let snap = json!({
        "verdict": "Critical CPU starvation",
        "window_secs": 15,
        "psi_cpu_some_avg10": 74.35,
        "target_pid": 42424,
        "target_name": "secret-payroll-worker",
        "api_key": "sk-live-do-not-export",
        "env": {"DB_PASSWORD": "hunter2"}
    })
    .to_string();
    let inc_id = store
        .insert(&sample_incident("cpu_starvation", Some(snap)))
        .await
        .unwrap();

    let (endpoint, edge) = start_mock_edge(
        StatusCode::ACCEPTED,
        json!({"status": "accepted", "accepted_events": 3, "duplicate_events": 0}),
    )
    .await;

    let mut exp = Exporter::new(
        exporter_config(&endpoint, "lnx_agent_key", dir.path(), None),
        Arc::clone(&store),
        Arc::clone(&blame),
    )
    .await
    .unwrap()
    .with_backoff(fast_backoff);

    exp.tick().await;
    exp.flush().await;

    let batches = edge.batches();
    assert_eq!(batches.len(), 1);
    let raw_text = String::from_utf8(batches[0].raw_json_bytes.clone()).unwrap();
    let det = batches[0].envelope["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["event_type"] == "detection")
        .expect("detection event exported")
        .clone();

    assert_eq!(det["payload"]["detection_type"], "cpu_starvation");
    assert_eq!(det["payload"]["severity"], "critical");
    assert_eq!(
        det["payload"]["details"]["trigger"],
        json!({
            "action": "kill",
            "psi_cpu": 74.35,
            "psi_memory": 11.2,
            "cpu_percent": 96.79
        })
    );
    for forbidden in [
        "42424",
        "secret-payroll-worker",
        "sk-live-do-not-export",
        "hunter2",
    ] {
        assert!(
            !raw_text.contains(forbidden),
            "exported batch leaked forbidden identity/secret {forbidden:?}: {raw_text}"
        );
    }

    // Mutate post-insert outcome columns on the same incident row and replay from
    // a fresh identity watermark (simulating crash before watermark commit):
    // the rebuilt detection event must remain byte-identical so replay never 409s.
    store
        .record_outcome(
            inc_id,
            &cognitod::incidents::outcome::RecoveryOutcome {
                psi_after: Some(2.1),
                recovery_time_ms: Some(1500),
            },
        )
        .await
        .unwrap();

    // Reset watermark to 0 in a separate state dir with the same agent_instance_id
    // by editing cloud_identity.json directly.
    let id_path = dir.path().join("cloud_identity.json");
    let mut id_json: Value = serde_json::from_slice(&std::fs::read(&id_path).unwrap()).unwrap();
    id_json["export_watermark"] = json!(0);
    std::fs::write(&id_path, serde_json::to_vec(&id_json).unwrap()).unwrap();

    let mut exp2 = Exporter::new(
        exporter_config(&endpoint, "lnx_agent_key", dir.path(), None),
        Arc::clone(&store),
        Arc::clone(&blame),
    )
    .await
    .unwrap()
    .with_backoff(fast_backoff);
    exp2.tick().await;
    exp2.flush().await;

    let batches2 = edge.batches();
    assert_eq!(batches2.len(), 2);
    let det2 = batches2[1].envelope["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["event_type"] == "detection")
        .expect("replayed detection event")
        .clone();
    assert_eq!(
        det, det2,
        "post-insert outcome updates must not change the exported detection event"
    );
}

#[tokio::test]
async fn heartbeats_report_kernel_loss_counters_when_wired_and_omit_them_when_unknown() {
    let (endpoint, edge) = start_mock_edge(
        StatusCode::ACCEPTED,
        json!({"status": "accepted", "accepted_events": 2, "duplicate_events": 0}),
    )
    .await;

    // 1. loss_counters = None -> all three keys MUST be absent (unknown, never 0).
    let dir_unknown = tempfile::tempdir().unwrap();
    let store1 = Arc::new(
        IncidentStore::new(dir_unknown.path().join("incidents.db"))
            .await
            .unwrap(),
    );
    let mut exp1 = Exporter::new(
        exporter_config(&endpoint, "lnx_agent_key", dir_unknown.path(), None),
        store1,
        Arc::new(BlameMetrics::new("node-eval-1")),
    )
    .await
    .unwrap()
    .with_backoff(fast_backoff);
    exp1.tick().await;
    exp1.flush().await;

    let hb_unknown = edge.batches()[0].envelope["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["event_type"] == "heartbeat")
        .expect("heartbeat exported")
        .clone();
    for key in ["rb_overflows", "rate_limited", "listener_queue_drops"] {
        assert!(
            hb_unknown["payload"].get(key).is_none(),
            "{key} must be omitted when loss_counters is None"
        );
    }

    // 2. loss_counters = Some(metrics) -> exact lifetime counters appear, including measured 0.
    let dir_known = tempfile::tempdir().unwrap();
    let store2 = Arc::new(
        IncidentStore::new(dir_known.path().join("incidents.db"))
            .await
            .unwrap(),
    );
    let metrics = Arc::new(Metrics::new());
    metrics.inc_rb_overflow();
    metrics.inc_rb_overflow();
    metrics.inc_rb_overflow();
    metrics.record_listener_queue_drop(0);

    let mut exp2 = Exporter::new(
        exporter_config(&endpoint, "lnx_agent_key", dir_known.path(), Some(metrics)),
        store2,
        Arc::new(BlameMetrics::new("node-eval-1")),
    )
    .await
    .unwrap()
    .with_backoff(fast_backoff);
    exp2.tick().await;
    exp2.flush().await;

    let hb_known = edge.batches()[1].envelope["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["event_type"] == "heartbeat")
        .expect("heartbeat exported")
        .clone();
    assert_eq!(hb_known["payload"]["rb_overflows"], 3);
    assert_eq!(hb_known["payload"]["rate_limited"], 0);
    assert_eq!(hb_known["payload"]["listener_queue_drops"], 1);
}

#[tokio::test]
async fn stall_attributions_export_at_workload_level_with_restart_safe_watermark() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        IncidentStore::new(dir.path().join("incidents.db"))
            .await
            .unwrap(),
    );
    let blame = Arc::new(BlameMetrics::new("node-eval-1"));

    store
        .insert_stall_attribution(&BlameAttribution {
            victim_workload: None,
            offender_workload: None,
            event_id: "stall-evt-1".to_string(),
            victim_pod: "payment-api".to_string(),
            victim_namespace: "prod".to_string(),
            offender_pod: "image-resize-worker".to_string(),
            offender_namespace: "media".to_string(),
            blame_score: 0.92,
            stall_us: 800_000,
            attributed_stall_us: 640_000,
            timestamp: 1_760_000_123,
            cpu_share: 0.78,
            fork_count: 14,
            short_job_count: 2,
        })
        .await
        .unwrap();

    let (endpoint, edge) = start_mock_edge(
        StatusCode::ACCEPTED,
        json!({"status": "accepted", "accepted_events": 3, "duplicate_events": 0}),
    )
    .await;

    {
        let mut exp = Exporter::new(
            exporter_config(&endpoint, "lnx_agent_key", dir.path(), None),
            Arc::clone(&store),
            Arc::clone(&blame),
        )
        .await
        .unwrap()
        .with_backoff(fast_backoff);
        exp.tick().await;
        exp.flush().await;
    }

    let first = edge.batches();
    assert_eq!(first.len(), 1);
    let attr = first[0].envelope["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| {
            e["event_type"] == "detection" && e["payload"]["detection_type"] == "stall_attribution"
        })
        .expect("stall_attribution detection exported");

    assert_eq!(attr["payload"]["subject"]["namespace"], "prod");
    assert_eq!(attr["payload"]["subject"]["pod"], "payment-api");
    assert_eq!(attr["payload"]["details"]["offender"]["namespace"], "media");
    assert_eq!(
        attr["payload"]["details"]["offender"]["pod"],
        "image-resize-worker"
    );
    assert_eq!(attr["payload"]["details"]["victim_total_stall_us"], 800_000);
    assert_eq!(attr["payload"]["details"]["attributed_stall_us"], 640_000);
    assert_eq!(attr["payload"]["details"]["stall_event_id"], "stall-evt-1");

    // Restarting the exporter must NOT re-export the already-watermarked attribution row.
    {
        let mut exp2 = Exporter::new(
            exporter_config(&endpoint, "lnx_agent_key", dir.path(), None),
            Arc::clone(&store),
            Arc::clone(&blame),
        )
        .await
        .unwrap()
        .with_backoff(fast_backoff);
        exp2.tick().await;
        exp2.flush().await;
    }
    let second = &edge.batches()[1];
    let reexported = second.envelope["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["payload"]["detection_type"] == "stall_attribution");
    assert!(
        !reexported,
        "restarted exporter must respect persisted attribution_watermark"
    );
}

#[test]
fn cleartext_http_is_allowed_only_for_loopback_and_https_for_remote_hosts() {
    let cases = [
        ("https://hub.linnix.svc/v1/event-batches", true),
        ("https://10.0.0.5:8443/v1/event-batches", true),
        ("http://127.0.0.1:8080/v1/event-batches", true),
        ("http://localhost:8080/v1/event-batches", true),
        ("http://[::1]:8080/v1/event-batches", true),
        ("http://hub.linnix.svc/v1/event-batches", false),
        ("http://10.0.0.5:8080/v1/event-batches", false),
        ("http://user:pass@127.0.0.1:8080/v1/event-batches", false),
        ("ftp://127.0.0.1/v1/event-batches", false),
        ("not-a-url", false),
    ];

    for (endpoint, expected) in cases {
        let cfg = CloudConfig {
            endpoint: Some(endpoint.to_string()),
            ..CloudConfig::default()
        };
        assert_eq!(
            cfg.endpoint_allows_plaintext(),
            expected,
            "endpoint_allows_plaintext({endpoint:?}) expected {expected}"
        );
    }
}
