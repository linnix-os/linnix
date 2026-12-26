# Linnix: notes for coding agents

Linnix is an eBPF and PSI stall-attribution agent for Linux: it works out who
is stalling whom, and labels every finding measured, inferred or
unavailable. The daemon is `cognitod`. This repository is public: AGPL-3.0,
with the eBPF programs under GPL-2.0 OR MIT. Contributions go through the
CLA bot (`CLA.md`).

## Layout

- `cognitod/`: the daemon (collectors, attribution, incidents, the local API,
  and the cloud exporter in `cognitod/src/cloud/`).
- `linnix-ai-ebpf/`: the eBPF programs, built with `cargo xtask build-ebpf`.
- `linnix-cli/`: the CLI, including the MCP server (`linnix-cli mcp serve`,
  `docs/MCP.md`). `linnix-reasoner/`: see its README.
- `xtask/`, `xtask-lab/`: build tasks and the scenario lab (`cargo lab`).
- `configs/linnix.toml`: the reference config. `SAFETY.md`: the safety model.

## Build and test

`make test` runs what CI runs:

```bash
RUSTFLAGS="-D warnings" cargo nextest run --workspace --profile default
RUSTFLAGS="-D warnings" cargo nextest run --workspace --profile e2e --config-file nextest.toml
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo deny check
```

- eBPF: `cargo xtask build-ebpf` needs clang/llvm 14 or newer and
  `bpf-linker` 0.9.13 (the version CI pins).
- CI also runs the lab (`cargo lab run datasets/scenarios ...` then
  `cargo lab score`) and the docs checks
  (`python3 scripts/validate_docs.py --workspace .`,
  `python3 scripts/validate_package_assets.py`, and the script unit tests).
- Many collectors need root, a real kernel and cgroup v2 with PSI; some tests
  skip themselves without root. Never run enforcement or stress scripts on a shared
  machine.

## Rules

- **Measured is not inferred.** A stall read from a kernel counter is
  measured; which neighbour caused it is inferred. Never upgrade a label,
  never invent a confidence score, and never show absence as zero. Linnix
  does not blame a workload for stalling itself.
- **Monitor mode by default.** Nothing kills, throttles or pauses a process
  without explicit configuration and the guards in `SAFETY.md`.
- **Data stays local.** Process identity leaves a node only when the operator
  opts in; the exporter scrubs what it sends (`cognitod/src/cloud/scrub.rs`).
- **The export schema is a public contract.** The exporter sends
  `schema_version` "1.0.0" or "1.1.0" batches to a separately released hub.
  Both sides must accept a change before either sends it: any change to the
  envelope or event shapes needs a schema version bump, and a new version is
  sent only after every receiver accepts it. 1.1.0 adds only the optional
  workload identity and is sent only when `[attribution] cgroup_roots` is
  set. Sealed batches are retried byte for byte.
- eBPF code: no heap allocation, bounded maps, and optional probes behind
  feature flags or config.
