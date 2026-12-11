//! Stall pairing on configured cgroup roots (`[attribution] cgroup_roots`).
//!
//! `PsiMonitor` pairs Kubernetes pods by pod and namespace. On a configured
//! root, the victims are agentd leaves (`<root>/agentd-exe_…` or
//! `<root>/agentd-del_…`), and each offender is either another leaf or a host
//! cgroup outside every configured leaf. This module holds that path:
//!
//! - [`classify_cgroup`] names the cgroup a pid runs in;
//! - [`calculate_workload_attributions`] scores offenders and folds every
//!   host cgroup into one `host` row (contract I8);
//! - [`WorkloadScanner`] finds stalled leaves on the monitor's 1 s loop
//!   (contract I7).
//!
//! The pure parts take their inputs as arguments, so they are tested without
//! `/proc` or `/sys/fs/cgroup`.
//!
//! I9 scores CPU share from `/proc`, plus the fork and short-job terms where
//! eBPF is attached. Only the first is wired: [`calculate_workload_attributions`]
//! scores fork and short-job counts when given them, but `ContextStore` counts
//! them by pod only, so `PsiMonitor` passes none. This is a known deferral,
//! not full I9 conformance.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::collectors::psi::{BlameAttribution, fork_score, parse_psi_file, short_job_score};
use crate::workload::{WorkloadIdentity, is_agentd_leaf};

/// Who a pid's CPU time is credited to.
///
/// Host cgroups stay separate while scoring, so two unrelated services don't
/// pool their fork and short-job counts into one score. They fold into one
/// `host` row only on output, and their paths are never exported.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OffenderKey {
    /// An agentd leaf under a configured root.
    Workload(WorkloadIdentity),
    /// Any other cgroup, by its path relative to the cgroup2 mount.
    HostCgroup(String),
}

/// The cgroup2 path from `/proc/<pid>/cgroup`: the `0::` line, with its
/// leading `/` kept. `None` when there is no `0::` line (no cgroup2), when
/// the path is not absolute, or when it has a `..` component.
///
/// `..` is how the kernel shows a cgroup outside the reader's cgroup
/// namespace: run in a container with a private namespace, cognitod sees
/// host processes as `/../…`. Such a path can't be placed against the
/// configured roots, so the pid is left out rather than guessed at, which
/// would credit an agentd offender to `host`.
pub fn parse_proc_cgroup(content: &str) -> Option<String> {
    content
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::trim)
        .filter(|p| p.starts_with('/') && !p.split('/').any(|c| c == ".."))
        .map(str::to_string)
}

/// Names the cgroup at `path` (absolute, as [`parse_proc_cgroup`] returns it)
/// against the normalized configured roots.
///
/// A path under a root is credited to the first component below that root,
/// so a process in a nested cgroup of an execution's leaf still names that
/// leaf. That component counts as a workload only if it is an agentd leaf;
/// anything else, the root itself included, is a host cgroup.
pub fn classify_cgroup(path: &str, roots: &[String]) -> OffenderKey {
    let rel = path.trim_start_matches('/');
    for root in roots {
        if let Some(below) = rel
            .strip_prefix(root.as_str())
            .and_then(|r| r.strip_prefix('/'))
        {
            let leaf = below.split('/').next().unwrap_or("");
            if is_agentd_leaf(leaf) {
                return OffenderKey::Workload(WorkloadIdentity::Cgroup {
                    root: root.clone(),
                    name: leaf.to_string(),
                });
            }
        }
    }
    OffenderKey::HostCgroup(rel.to_string())
}

/// One stall on an agentd leaf, with the evidence for its offenders.
#[derive(Debug, Clone)]
pub struct WorkloadStall {
    pub event_id: String,
    /// Always a `cgroup` workload.
    pub victim: WorkloadIdentity,
    /// The victim's cpu `some` stall over this tick, in µs.
    pub stall_us: u64,
    /// CPU percent per process, already credited to a cgroup. A cgroup may
    /// appear several times, once per busy process.
    pub consumers: Vec<(OffenderKey, f32)>,
    pub fork_counts: HashMap<OffenderKey, u64>,
    pub short_job_counts: HashMap<OffenderKey, u64>,
    /// Unix seconds.
    pub timestamp: u64,
}

/// Splits a leaf's stall across the workloads and host cgroups that plausibly
/// caused it, then folds the host cgroups into one `host` row.
///
/// Scoring matches the Kubernetes path's `calculate_blame_attributions`:
/// `cpu_share + fork_score + short_job_score`, weighted by the stall in
/// seconds, with the stall split in proportion to blame. The victim is never
/// its own offender.
///
/// Folding (I8): `blame_score`, `cpu_share` and `attributed_stall_us` are
/// summed; `fork_count` and `short_job_count` take the maximum, never the sum,
/// so ten quiet host units don't read as one fork storm downstream.
pub fn calculate_workload_attributions(stall: &WorkloadStall) -> Vec<BlameAttribution> {
    let victim = OffenderKey::Workload(stall.victim.clone());

    let mut cpu: HashMap<&OffenderKey, f32> = HashMap::new();
    for (key, pct) in &stall.consumers {
        if *key != victim {
            *cpu.entry(key).or_insert(0.0) += pct;
        }
    }
    let total_cpu: f32 = cpu.values().sum();

    let offenders: HashSet<&OffenderKey> = cpu
        .keys()
        .copied()
        .chain(stall.fork_counts.keys())
        .chain(stall.short_job_counts.keys())
        .filter(|k| **k != victim)
        .collect();

    struct Scored {
        blame: f64,
        cpu_share: f64,
        forks: u64,
        short_jobs: u64,
    }
    let stall_s = stall.stall_us as f64 / 1_000_000.0;
    let scored: Vec<(&OffenderKey, Scored)> = offenders
        .into_iter()
        .filter_map(|key| {
            let cpu_share = match cpu.get(key) {
                Some(pct) if total_cpu > 0.0 => (*pct / total_cpu) as f64,
                _ => 0.0,
            };
            let forks = stall.fork_counts.get(key).copied().unwrap_or(0);
            let short_jobs = stall.short_job_counts.get(key).copied().unwrap_or(0);
            let blame = (cpu_share + fork_score(forks) + short_job_score(short_jobs)) * stall_s;
            (blame > 0.0).then_some((
                key,
                Scored {
                    blame,
                    cpu_share,
                    forks,
                    short_jobs,
                },
            ))
        })
        .collect();

    let total_blame: f64 = scored.iter().map(|(_, s)| s.blame).sum();

    // Keyed by output identity, so every host cgroup lands on one row. A
    // BTreeMap keeps the pre-sort order deterministic.
    let mut rows: BTreeMap<WorkloadIdentity, BlameAttribution> = BTreeMap::new();
    for (key, s) in scored {
        // Truncated per cgroup, before folding, so the folded sum stays at or
        // below the stall the kernel reported.
        let attributed = if total_blame > 0.0 {
            ((s.blame / total_blame) * stall.stall_us as f64) as u64
        } else {
            0
        };
        let identity = match key {
            OffenderKey::Workload(w) => w.clone(),
            OffenderKey::HostCgroup(_) => WorkloadIdentity::Host,
        };
        let row = rows
            .entry(identity.clone())
            .or_insert_with(|| BlameAttribution {
                event_id: stall.event_id.clone(),
                victim_pod: String::new(),
                victim_namespace: String::new(),
                offender_pod: String::new(),
                offender_namespace: String::new(),
                victim_workload: Some(stall.victim.clone()),
                offender_workload: Some(identity),
                blame_score: 0.0,
                stall_us: stall.stall_us,
                attributed_stall_us: 0,
                timestamp: stall.timestamp,
                cpu_share: 0.0,
                fork_count: 0,
                short_job_count: 0,
            });
        row.blame_score += s.blame;
        row.cpu_share += s.cpu_share;
        row.attributed_stall_us += attributed;
        row.fork_count = row.fork_count.max(s.forks);
        row.short_job_count = row.short_job_count.max(s.short_jobs);
    }

    let mut out: Vec<BlameAttribution> = rows.into_values().collect();
    out.sort_by(|a, b| {
        b.blame_score
            .partial_cmp(&a.blame_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out
}

/// The agentd leaves directly under each configured root, as
/// `(identity, leaf directory)`. Depth 1 only: an execution's leaf is a
/// direct child of its root, and anything nested inside it belongs to it.
pub fn find_workload_leaves(
    cgroup_mount: &Path,
    roots: &[String],
) -> Vec<(WorkloadIdentity, PathBuf)> {
    let mut out = Vec::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(cgroup_mount.join(root)) else {
            continue;
        };
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if is_agentd_leaf(&name) {
                out.push((
                    WorkloadIdentity::Cgroup {
                        root: root.clone(),
                        name,
                    },
                    entry.path(),
                ));
            }
        }
    }
    out.sort();
    out
}

/// A leaf whose cpu stall has stayed at or above the per-tick threshold for
/// the sustained window, as found by one [`WorkloadScanner::scan`].
#[derive(Debug, Clone, PartialEq)]
pub struct SustainedStall {
    pub victim: WorkloadIdentity,
    /// This tick's cpu `some` stall delta, in µs.
    pub stall_us: u64,
}

/// Per-leaf cpu-pressure bookkeeping for the sustained-pressure trigger.
///
/// Kept apart from `PsiMonitor`'s pod histories on purpose: every execution
/// is a new, never-reused leaf, so state for a leaf that has gone is dropped
/// on the next scan instead of accumulating for the daemon's lifetime.
pub struct WorkloadScanner {
    cgroup_mount: PathBuf,
    roots: Vec<String>,
    threshold_us: u64,
    sustained: Duration,
    last_total: HashMap<WorkloadIdentity, u64>,
    pressure_start: HashMap<WorkloadIdentity, Instant>,
}

impl WorkloadScanner {
    pub fn new(
        cgroup_mount: PathBuf,
        roots: Vec<String>,
        threshold_us: u64,
        sustained: Duration,
    ) -> Self {
        Self {
            cgroup_mount,
            roots,
            threshold_us,
            sustained,
            last_total: HashMap::new(),
            pressure_start: HashMap::new(),
        }
    }

    pub fn roots(&self) -> &[String] {
        &self.roots
    }

    /// Reads every leaf's `cpu.pressure` and returns the leaves whose stall
    /// has been sustained, as of `now`. A leaf that fires restarts its
    /// window, so a long stall reports once per sustained window, as on the
    /// Kubernetes path.
    pub fn scan(&mut self, now: Instant) -> Vec<SustainedStall> {
        let leaves = find_workload_leaves(&self.cgroup_mount, &self.roots);
        let present: HashSet<&WorkloadIdentity> = leaves.iter().map(|(w, _)| w).collect();
        self.last_total.retain(|w, _| present.contains(w));
        self.pressure_start.retain(|w, _| present.contains(w));

        let mut fired = Vec::new();
        for (victim, dir) in &leaves {
            let Some(total) = std::fs::read_to_string(dir.join("cpu.pressure"))
                .ok()
                .and_then(|c| parse_psi_file(&c).ok())
                .map(|s| s.some_total)
            else {
                // Unreadable this tick (PSI off, or the leaf is going away):
                // no baseline to delta against next time either.
                self.last_total.remove(victim);
                self.pressure_start.remove(victim);
                continue;
            };
            let delta = self
                .last_total
                .insert(victim.clone(), total)
                .map(|prev| total.saturating_sub(prev));
            match delta {
                Some(d) if d >= self.threshold_us => {
                    let start = *self.pressure_start.entry(victim.clone()).or_insert(now);
                    if now.duration_since(start) >= self.sustained {
                        fired.push(SustainedStall {
                            victim: victim.clone(),
                            stall_us: d,
                        });
                        self.pressure_start.insert(victim.clone(), now);
                    }
                }
                _ => {
                    self.pressure_start.remove(victim);
                }
            }
        }
        fired
    }

    /// How many leaves currently hold state. For tests of the pruning.
    pub fn tracked(&self) -> usize {
        self.last_total.len().max(self.pressure_start.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(c: char) -> WorkloadIdentity {
        WorkloadIdentity::Cgroup {
            root: "agentos".into(),
            name: format!("agentd-exe_{}", c.to_string().repeat(32)),
        }
    }

    fn key(w: WorkloadIdentity) -> OffenderKey {
        OffenderKey::Workload(w)
    }

    fn roots() -> Vec<String> {
        vec!["agentos".into(), "a/b".into()]
    }

    fn stall(consumers: Vec<(OffenderKey, f32)>) -> WorkloadStall {
        WorkloadStall {
            event_id: "evt".into(),
            victim: leaf('a'),
            stall_us: 1_000_000,
            consumers,
            fork_counts: HashMap::new(),
            short_job_counts: HashMap::new(),
            timestamp: 1_700_000_000,
        }
    }

    #[test]
    fn proc_cgroup_reads_the_unified_line() {
        assert_eq!(
            parse_proc_cgroup("0::/agentos/agentd-exe_x\n").as_deref(),
            Some("/agentos/agentd-exe_x")
        );
        assert_eq!(
            parse_proc_cgroup("12:cpu:/x\n0::/system.slice/a.service\n").as_deref(),
            Some("/system.slice/a.service")
        );
        assert_eq!(parse_proc_cgroup("12:cpu:/x\n"), None);
        assert_eq!(parse_proc_cgroup("0::relative\n"), None);
        // Outside the reader's cgroup namespace.
        assert_eq!(parse_proc_cgroup("0::/../agentos/agentd-exe_x\n"), None);
        assert_eq!(parse_proc_cgroup("0::/a/../b\n"), None);
    }

    #[test]
    fn cgroups_classify_by_root_and_leaf_pattern() {
        let name = format!("agentd-exe_{}", "b".repeat(32));
        // A leaf, and a nested cgroup inside a leaf, both name the leaf.
        assert_eq!(
            classify_cgroup(&format!("/agentos/{name}"), &roots()),
            key(leaf('b'))
        );
        assert_eq!(
            classify_cgroup(&format!("/agentos/{name}/sub/deeper"), &roots()),
            key(leaf('b'))
        );
        // A multi-component root.
        assert_eq!(
            classify_cgroup(&format!("/a/b/{name}"), &roots()),
            OffenderKey::Workload(WorkloadIdentity::Cgroup {
                root: "a/b".into(),
                name: name.clone()
            })
        );
        // The root itself, a non-agentd child, a prefix lookalike, and an
        // unrelated service are all host cgroups.
        for host in [
            "/agentos",
            "/agentos/agentd.service",
            &format!("/agentosx/{name}"),
            "/system.slice/etcd.service",
            "/",
        ] {
            assert!(
                matches!(classify_cgroup(host, &roots()), OffenderKey::HostCgroup(_)),
                "{host}"
            );
        }
    }

    #[test]
    fn a_workload_offender_is_named_and_the_victim_is_excluded() {
        let rows = calculate_workload_attributions(&stall(vec![
            (key(leaf('a')), 90.0), // the victim burning its own CPU
            (key(leaf('b')), 80.0),
            (OffenderKey::HostCgroup("system.slice/x".into()), 20.0),
        ]));
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].offender_workload, Some(leaf('b')));
        assert_eq!(rows[1].offender_workload, Some(WorkloadIdentity::Host));
        for r in &rows {
            assert_eq!(r.victim_workload, Some(leaf('a')));
            assert!(r.victim_pod.is_empty() && r.offender_pod.is_empty());
            assert_eq!(r.stall_us, 1_000_000);
        }
        assert!((rows[0].cpu_share - 0.8).abs() < 1e-6);
        let attributed: u64 = rows.iter().map(|r| r.attributed_stall_us).sum();
        assert!(attributed <= 1_000_000 && attributed > 999_000);
    }

    #[test]
    fn host_cgroups_fold_into_one_row_with_max_not_summed_counts() {
        let etcd = OffenderKey::HostCgroup("system.slice/etcd.service".into());
        let cron = OffenderKey::HostCgroup("system.slice/cron.service".into());
        let mut s = stall(vec![(etcd.clone(), 30.0), (cron.clone(), 30.0)]);
        s.fork_counts.insert(etcd.clone(), 60);
        s.fork_counts.insert(cron.clone(), 70);
        s.short_job_counts.insert(etcd, 10);
        s.short_job_counts.insert(cron, 5);
        let rows = calculate_workload_attributions(&s);
        assert_eq!(rows.len(), 1, "two host services must fold to one row");
        let host = &rows[0];
        assert_eq!(host.offender_workload, Some(WorkloadIdentity::Host));
        assert_eq!(host.fork_count, 70, "max, not the sum 130");
        assert_eq!(host.short_job_count, 10);
        assert!((host.cpu_share - 1.0).abs() < 1e-6, "cpu_share is summed");
        // blame = (0.5 + 0.6 + 0.2) + (0.5 + 0.7 + 0.1), summed.
        assert!((host.blame_score - 2.6).abs() < 1e-6);
        assert!(host.attributed_stall_us > 999_000);
        // Nothing in the row names either service.
        let dbg = format!("{host:?}");
        assert!(!dbg.contains("etcd") && !dbg.contains("cron"), "{dbg}");
    }

    #[test]
    fn only_the_victim_or_no_signal_yields_nothing() {
        assert!(calculate_workload_attributions(&stall(vec![(key(leaf('a')), 99.0)])).is_empty());
        assert!(calculate_workload_attributions(&stall(vec![])).is_empty());
    }

    fn write_leaf(mount: &Path, root: &str, name: &str, some_total: u64) {
        let dir = mount.join(root).join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("cpu.pressure"),
            format!(
                "some avg10=0.00 avg60=0.00 avg300=0.00 total={some_total}\n\
                 full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
            ),
        )
        .unwrap();
    }

    #[test]
    fn leaves_are_found_one_level_deep_and_only_by_pattern() {
        let tmp = tempfile::tempdir().unwrap();
        let a = "agentd-exe_".to_string() + &"a".repeat(32);
        write_leaf(tmp.path(), "agentos", &a, 0);
        write_leaf(tmp.path(), "agentos", "agentd.service", 0);
        write_leaf(tmp.path(), &format!("agentos/{a}"), &a, 0); // nested
        std::fs::write(
            tmp.path()
                .join("agentos/agentd-del_".to_string() + &"b".repeat(32)),
            "",
        )
        .unwrap(); // a file, not a cgroup
        let found = find_workload_leaves(tmp.path(), &["agentos".into(), "missing".into()]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, leaf('a'));
    }

    #[test]
    fn scanner_fires_after_the_sustained_window_and_prunes_gone_leaves() {
        let tmp = tempfile::tempdir().unwrap();
        let a = "agentd-exe_".to_string() + &"a".repeat(32);
        let mut scanner = WorkloadScanner::new(
            tmp.path().to_path_buf(),
            vec!["agentos".into()],
            100_000,
            Duration::from_secs(2),
        );
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);

        write_leaf(tmp.path(), "agentos", &a, 0);
        assert!(scanner.scan(at(0)).is_empty(), "first read is a baseline");
        write_leaf(tmp.path(), "agentos", &a, 500_000);
        assert!(scanner.scan(at(1)).is_empty(), "window starts");
        write_leaf(tmp.path(), "agentos", &a, 1_000_000);
        assert!(scanner.scan(at(2)).is_empty(), "1 s sustained, need 2");
        write_leaf(tmp.path(), "agentos", &a, 1_600_000);
        assert_eq!(
            scanner.scan(at(3)),
            vec![SustainedStall {
                victim: leaf('a'),
                stall_us: 600_000
            }]
        );
        // A quiet tick resets the window.
        write_leaf(tmp.path(), "agentos", &a, 1_600_010);
        assert!(scanner.scan(at(4)).is_empty());
        write_leaf(tmp.path(), "agentos", &a, 2_000_000);
        assert!(scanner.scan(at(5)).is_empty(), "window restarted");

        std::fs::remove_dir_all(tmp.path().join("agentos").join(&a)).unwrap();
        assert!(scanner.scan(at(6)).is_empty());
        assert_eq!(scanner.tracked(), 0, "state for a gone leaf is dropped");
    }
}
