//! Pairing on a configured cgroup root, end to end, with no Kubernetes.
//!
//! A fixture agentd leaf stalls under `agentos/`. The only busy process is
//! this test, which runs outside every configured root, so PsiMonitor must
//! store a workload attribution: the leaf as the victim and the folded `host`
//! row as the offender, never a pod.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use cognitod::attribution::{AttributionSink, BlameMetrics};
use cognitod::collectors::psi::PsiMonitor;
use cognitod::context::ContextStore;
use cognitod::incidents::IncidentStore;
use cognitod::workload::WorkloadIdentity;

fn write_pressure(dir: &std::path::Path, total: u64) {
    std::fs::write(
        dir.join("cpu.pressure"),
        format!(
            "some avg10=50.00 avg60=20.00 avg300=5.00 total={total}\n\
             full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
        ),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_leaf_is_paired_with_the_host_without_kubernetes() {
    let leaf_name = format!("agentd-exe_{}", "a".repeat(32));
    let tmp = tempfile::tempdir().unwrap();
    let leaf = tmp.path().join("agentos").join(&leaf_name);
    std::fs::create_dir_all(&leaf).unwrap();
    write_pressure(&leaf, 0);

    // A busy thread, so the system-wide CPU scan has a host offender.
    let busy = Arc::new(AtomicBool::new(true));
    let (tid_tx, tid_rx) = std::sync::mpsc::channel();
    let spinner = {
        let busy = busy.clone();
        std::thread::spawn(move || {
            tid_tx.send(unsafe { libc::gettid() } as u32).unwrap();
            let mut x = 0u64;
            while busy.load(Ordering::Relaxed) {
                x = x.wrapping_add(1);
                std::hint::black_box(x);
            }
        })
    };
    let spinner_tid = tid_rx.recv().unwrap();
    let context = Arc::new(ContextStore::new(Duration::from_secs(60), 1000, None));
    context.update_process_stats();

    let store = Arc::new(
        IncidentStore::new(tmp.path().join("incidents.db"))
            .await
            .unwrap(),
    );
    let metrics = Arc::new(BlameMetrics::new("node-1"));
    let sink = Arc::new(AttributionSink::new(metrics.clone(), None, "node-1"));
    let stats = context.clone();
    let monitor = PsiMonitor::new(None, context, Some(store.clone()), 0, sink)
        .with_cgroup_root(tmp.path())
        .with_workload_roots(vec!["agentos".to_string()])
        .with_max_iterations(60);
    let handle = tokio::spawn(monitor.run());

    // The leaf keeps stalling, 500 ms per write, while the monitor scans.
    // Process CPU is refreshed alongside, as the daemon's stats task does:
    // one pair of samples can read every process as idle.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut total = 0;
    let rows = loop {
        total += 500_000;
        write_pressure(&leaf, total);
        tokio::time::sleep(Duration::from_millis(400)).await;
        stats.update_process_stats();
        let rows = store.export_attributions(0, 10).await.unwrap();
        if !rows.is_empty() || Instant::now() >= deadline {
            break rows;
        }
    };
    // The spinner is a thread of this process, whose CPU already includes
    // it: listing it too would double the host's share.
    let pids: Vec<u32> = stats
        .top_cpu_processes_pids_systemwide(32)
        .into_iter()
        .map(|(pid, _)| pid)
        .collect();
    assert!(pids.contains(&std::process::id()), "{pids:?}");
    assert!(!pids.contains(&spinner_tid), "thread listed: {pids:?}");
    handle.abort();
    busy.store(false, Ordering::Relaxed);
    spinner.join().unwrap();

    assert!(!rows.is_empty(), "no attribution was stored for the leaf");
    let victim = WorkloadIdentity::Cgroup {
        root: "agentos".into(),
        name: leaf_name,
    };
    for row in &rows {
        assert_eq!(row.victim_workload.as_ref(), Some(&victim));
        assert_eq!(row.offender_workload, Some(WorkloadIdentity::Host));
        assert!(row.victim_pod.is_empty() && row.attribution.offender_pod.is_empty());
        assert!(row.attribution.stall_us >= 100_000);
    }

    // Workload pairs stay out of the per-pod Prometheus pair metric.
    let mut body = String::new();
    metrics.render_prometheus(&mut body);
    assert!(
        !body
            .lines()
            .any(|l| l.starts_with("linnix_stall_induced_seconds_total{")),
        "{body}"
    );
}
