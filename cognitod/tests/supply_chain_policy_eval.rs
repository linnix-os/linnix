//! Behavioral eval suite for supply-chain, egress-policy, blast-radius, and
//! CLA governance guardrails (PRs #126, #129, #130).
//!
//! Ensures security and contributor-governance guarantees cannot silently
//! regress when workflows, configs, or docs are edited.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn cla_workflow_never_checks_out_pr_code_and_pins_action_by_sha() {
    let wf = read(".github/workflows/cla.yml");
    let cla_md = read("CLA.md");

    // pull_request_target with write permissions is only safe if PR code is never checked out.
    assert!(wf.contains("pull_request_target"));
    assert!(
        !wf.contains("actions/checkout"),
        "cla.yml must NEVER run actions/checkout on pull_request_target"
    );

    // Action must be pinned to a full 40-char commit SHA.
    let uses_line = wf
        .lines()
        .find(|l| l.trim_start().starts_with("uses:"))
        .expect("cla.yml uses a GitHub Action");
    let sha = uses_line
        .split('@')
        .nth(1)
        .expect("uses line has @ref")
        .trim();
    assert_eq!(
        sha.len(),
        40,
        "CLA action must be pinned by 40-char commit SHA, got {sha:?}"
    );
    assert!(
        sha.chars().all(|c| c.is_ascii_hexdigit()),
        "CLA action ref is not hex SHA: {sha:?}"
    );

    // Exact signature string must match CLA.md and target cla-signatures branch.
    let sig_phrase = "I have read the CLA Document and I hereby sign the CLA";
    assert!(
        wf.contains(sig_phrase),
        "cla.yml missing exact CLA signature phrase"
    );
    assert!(
        cla_md.contains(sig_phrase),
        "CLA.md missing exact CLA signature phrase"
    );
    assert!(wf.contains("branch: cla-signatures"));
    assert!(wf.contains("signatures/version1/cla.json"));
}

#[test]
fn release_and_docker_workflows_produce_sboms_and_scoped_provenance_attestations() {
    let release = read(".github/workflows/release.yml");
    assert!(
        release.contains("cargo-cyclonedx"),
        "release.yml must generate CycloneDX SBOMs"
    );
    assert!(
        release.contains("SHA256SUMS"),
        "release.yml must generate SHA256SUMS"
    );
    assert!(
        release.contains("actions/attest-build-provenance"),
        "release.yml must attest release build provenance"
    );
    let attest_pos = release
        .find("actions/attest-build-provenance")
        .expect("attest step present");
    if let Some(symlink_pos) = release.find("ln -sf") {
        assert!(
            attest_pos < symlink_pos,
            "provenance attestation must run before creating `latest` symlinks"
        );
    }

    let docker = read(".github/workflows/docker.yml");
    assert!(docker.contains("provenance: mode=max"));
    assert!(docker.contains("sbom: true"));
    assert!(
        docker.contains("subject-digest:"),
        "docker.yml must attest container images by digest"
    );

    let dockerignore = read(".dockerignore");
    for excluded_pattern in ["*.pem", "*.key", ".ssh"] {
        assert!(
            dockerignore.contains(excluded_pattern),
            ".dockerignore must exclude {excluded_pattern}"
        );
    }
}

#[test]
fn shipped_configs_keep_cloud_export_disabled_by_default_and_egress_policy_is_valid() {
    for cfg_rel in ["configs/linnix.toml", "configs/linnix.darwin.toml"] {
        let text = read(cfg_rel);
        let parsed: toml::Value =
            toml::from_str(&text).unwrap_or_else(|e| panic!("parse {cfg_rel}: {e}"));
        let cloud_enabled = parsed
            .get("cloud")
            .and_then(|c| c.get("enabled"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        assert!(
            !cloud_enabled,
            "{cfg_rel} must ship with [cloud] enabled = false"
        );
    }

    let cm_raw = read("k8s/configmap.yaml");
    let cm: serde_yaml::Value =
        serde_yaml::from_str(&cm_raw).expect("k8s/configmap.yaml must be valid YAML");
    let cm_toml_str = cm["data"]["linnix.toml"]
        .as_str()
        .expect("k8s/configmap.yaml must contain data['linnix.toml']");
    let cm_toml: toml::Value =
        toml::from_str(cm_toml_str).expect("embedded k8s/configmap.yaml linnix.toml parses");
    let cm_cloud_enabled = cm_toml
        .get("cloud")
        .and_then(|c| c.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    assert!(
        !cm_cloud_enabled,
        "k8s/configmap.yaml must not ship [cloud] enabled = true by default"
    );

    let egress_raw = read("k8s/hardening/networkpolicy-egress.yaml");
    let egress: serde_yaml::Value =
        serde_yaml::from_str(&egress_raw).expect("networkpolicy-egress.yaml must be valid YAML");
    assert_eq!(egress["apiVersion"], "networking.k8s.io/v1");
    assert_eq!(egress["kind"], "NetworkPolicy");
    let policy_types = egress["spec"]["policyTypes"]
        .as_sequence()
        .expect("policyTypes sequence");
    assert_eq!(policy_types.len(), 1);
    assert_eq!(policy_types[0], "Egress");
}

#[test]
fn security_and_blast_radius_docs_match_exported_fields_and_kernel_floor() {
    let blast = read("docs/security/blast-radius.md");
    for documented in [
        "stall attributions",
        "trigger readings",
        "rb_overflows",
        "rate_limited",
        "listener_queue_drops",
        "export_process_identity",
        "k8s/hardening/networkpolicy-egress.yaml",
    ] {
        assert!(
            blast.contains(documented),
            "docs/security/blast-radius.md must document {documented:?}"
        );
    }

    // Kernel floor consistency: Linux 5.12+ (x86_64) / 5.18+ (arm64), no stale 5.8+ claim.
    for doc_rel in ["SECURITY.md", "SAFETY.md", "docs/security/blast-radius.md"] {
        let doc = read(doc_rel);
        assert!(
            !doc.contains("5.8+"),
            "{doc_rel} contains stale 5.8+ kernel floor reference"
        );
    }

    // Every file cited in SECURITY.md's Unsafe Code Audit table must exist in cognitod/src/.
    let sec = read("SECURITY.md");
    for listed in ["runtime/stream_listener.rs", "bpf_config.rs", "config.rs"] {
        assert!(
            sec.contains(listed),
            "SECURITY.md missing audit entry {listed}"
        );
        let full = repo_root().join("cognitod/src").join(listed);
        assert!(
            full.exists(),
            "SECURITY.md cites nonexistent file {}",
            full.display()
        );
    }
}
