//! Workload identity for stall attributions on configured cgroup roots.
//!
//! Kubernetes attributions name each side by pod and namespace. Outside
//! Kubernetes, `[attribution] cgroup_roots` names cgroup subtrees (relative
//! to `/sys/fs/cgroup`) whose direct children are workloads. Each side of
//! such an attribution is a [`WorkloadIdentity`]:
//!
//! ```json
//! { "kind": "cgroup", "root": "sandboxes", "name": "agentd-exe_9f3a…" }
//! { "kind": "host" }
//! ```
//!
//! - `root` is the normalized configured root ([`normalize_root`]).
//! - `name` is a single leaf component, never a path.
//! - `host` is the one unnamed row that every offender outside the
//!   configured roots folds into. It is offender-only: a victim is always a
//!   `cgroup` workload.
//!
//! Export schema 1.1.0 carries this shape; with no configured roots,
//! cognitod keeps sending 1.0.0 and nothing here is used.

use serde::Serialize;

/// One side of a workload attribution. Serializes to exactly the shape the
/// hub pins: `{"kind":"host"}` or `{"kind":"cgroup","root":R,"name":N}`.
///
/// Serialize-only on purpose: cognitod produces this shape and never parses
/// it. serde's internally tagged enums ignore extra keys on unit variants,
/// so a derived `Deserialize` would accept `{"kind":"host","x":1}`; the
/// scrubber checks exported objects' exact key sets itself.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkloadIdentity {
    Host,
    Cgroup { root: String, name: String },
}

impl WorkloadIdentity {
    /// The `(kind, root, name)` columns stored in `stall_attributions`.
    pub fn columns(&self) -> (&'static str, Option<&str>, Option<&str>) {
        match self {
            WorkloadIdentity::Host => ("host", None, None),
            WorkloadIdentity::Cgroup { root, name } => ("cgroup", Some(root), Some(name)),
        }
    }

    /// Rebuilds an identity from stored columns. `None` for any combination
    /// the table's CHECK constraints would refuse.
    pub fn from_columns(kind: &str, root: Option<&str>, name: Option<&str>) -> Option<Self> {
        match (kind, root, name) {
            ("host", None, None) => Some(WorkloadIdentity::Host),
            ("cgroup", Some(root), Some(name)) => Some(WorkloadIdentity::Cgroup {
                root: root.to_string(),
                name: name.to_string(),
            }),
            _ => None,
        }
    }

    /// A short label for logs and metrics: `host` or `root/name`.
    pub fn label(&self) -> String {
        match self {
            WorkloadIdentity::Host => "host".to_string(),
            WorkloadIdentity::Cgroup { root, name } => format!("{root}/{name}"),
        }
    }
}

/// True for an agentd workload leaf: `agentd-exe_<32 hex>` or
/// `agentd-del_<32 hex>`, lowercase hex. This is the only leaf name a
/// configured root pairs on, and the only `name` the scrubber keeps.
pub fn is_agentd_leaf(name: &str) -> bool {
    let Some(rest) = name
        .strip_prefix("agentd-exe_")
        .or_else(|| name.strip_prefix("agentd-del_"))
    else {
        return false;
    };
    rest.len() == 32
        && rest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates and normalizes one configured cgroup root.
///
/// A root is relative to `/sys/fs/cgroup`, non-empty, not `/`, and has no
/// `..`. Normalization drops `.` components, repeated and trailing slashes,
/// so `sandboxes/` and `./sandboxes` both become `sandboxes`. An absolute
/// path is refused rather than stripped: it is almost certainly a mistake
/// for `/sys/fs/cgroup/...`, and silently re-rooting it would watch the
/// wrong tree.
pub fn normalize_root(root: &str) -> Result<String, String> {
    if root.trim().is_empty() {
        return Err("a cgroup root must not be empty".to_string());
    }
    if root.starts_with('/') {
        return Err(format!(
            "cgroup root {root:?} must be relative to /sys/fs/cgroup, not absolute"
        ));
    }
    let mut parts = Vec::new();
    for part in root.split('/') {
        match part {
            "" | "." => continue,
            ".." => return Err(format!("cgroup root {root:?} must not contain '..'")),
            p => parts.push(p),
        }
    }
    if parts.is_empty() {
        return Err(format!("cgroup root {root:?} names no cgroup"));
    }
    Ok(parts.join("/"))
}

/// Validates and normalizes every configured root, refusing duplicates and
/// nested roots (a root inside another would pair the same leaves twice).
pub fn normalize_roots(roots: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::with_capacity(roots.len());
    for root in roots {
        let n = normalize_root(root)?;
        for existing in &out {
            if *existing == n {
                return Err(format!("cgroup root {n:?} is configured twice"));
            }
            if n.starts_with(&format!("{existing}/")) || existing.starts_with(&format!("{n}/")) {
                return Err(format!(
                    "cgroup roots {existing:?} and {n:?} overlap; configure only one"
                ));
            }
        }
        out.push(n);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAF: &str = "agentd-exe_9f3a0c1d2e4b5a6978f0e1d2c3b4a596";

    #[test]
    fn serializes_to_the_pinned_wire_shape() {
        assert_eq!(
            serde_json::to_value(WorkloadIdentity::Host).unwrap(),
            serde_json::json!({"kind": "host"})
        );
        assert_eq!(
            serde_json::to_value(WorkloadIdentity::Cgroup {
                root: "sandboxes".into(),
                name: LEAF.into()
            })
            .unwrap(),
            serde_json::json!({"kind": "cgroup", "root": "sandboxes", "name": LEAF})
        );
    }

    #[test]
    fn columns_round_trip_and_refuse_illegal_combinations() {
        for w in [
            WorkloadIdentity::Host,
            WorkloadIdentity::Cgroup {
                root: "a/b".into(),
                name: LEAF.into(),
            },
        ] {
            let (k, r, n) = w.columns();
            assert_eq!(WorkloadIdentity::from_columns(k, r, n), Some(w.clone()));
        }
        assert_eq!(
            WorkloadIdentity::from_columns("host", Some("r"), None),
            None
        );
        assert_eq!(
            WorkloadIdentity::from_columns("cgroup", Some("r"), None),
            None
        );
        assert_eq!(WorkloadIdentity::from_columns("pod", None, None), None);
    }

    #[test]
    fn agentd_leaf_pattern_is_exact() {
        assert!(is_agentd_leaf(LEAF));
        assert!(is_agentd_leaf(
            "agentd-del_00000000000000000000000000000000"
        ));
        for bad in [
            "",
            "agentd-exe_",
            "agentd-exe_9F3A0C1D2E4B5A6978F0E1D2C3B4A596", // uppercase
            "agentd-exe_9f3a0c1d2e4b5a6978f0e1d2c3b4a59",  // 31
            "agentd-exe_9f3a0c1d2e4b5a6978f0e1d2c3b4a5966", // 33
            "agentd-run_9f3a0c1d2e4b5a6978f0e1d2c3b4a596",
            "agentd-exe_9f3a0c1d2e4b5a6978f0e1d2c3b4a59g",
            "x/agentd-exe_9f3a0c1d2e4b5a6978f0e1d2c3b4a596",
        ] {
            assert!(!is_agentd_leaf(bad), "{bad:?}");
        }
    }

    #[test]
    fn roots_normalize_and_invalid_roots_are_refused() {
        assert_eq!(normalize_root("sandboxes").unwrap(), "sandboxes");
        assert_eq!(normalize_root("./a//b/").unwrap(), "a/b");
        for bad in ["", "  ", "/", "/sandboxes", "..", "a/../b", "./", "."] {
            assert!(normalize_root(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn duplicate_and_nested_roots_are_refused() {
        let r = |v: &[&str]| normalize_roots(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(r(&["a", "b/c"]).unwrap(), vec!["a", "b/c"]);
        assert!(r(&["a", "a/"]).is_err());
        assert!(r(&["a", "a/b"]).is_err());
        assert!(r(&["a/b", "a"]).is_err());
        assert!(r(&["ab", "a"]).is_ok());
    }
}
