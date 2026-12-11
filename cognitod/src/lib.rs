// let_chains stabilized in Rust 1.82 (Jan 2025)
// Both local stable and Docker stable support it without feature flags

pub mod alerts;
pub mod attribution;
pub mod bpf_config;
pub mod cell;
pub mod cloud;
pub mod collectors;
pub mod config;
pub mod context;
pub mod enforcement;
pub mod episode;
pub mod handler;
pub mod incidents;
pub mod insights;
pub mod k8s;
pub mod metrics;
pub mod notifications;
pub mod runtime;
pub mod schema;
pub mod types;
pub mod ui;
pub mod utils;
pub mod workload;

pub use config::{Config, LoggingConfig, OfflineGuard, OutputConfig, RuntimeConfig};
pub use incidents::{Incident, IncidentAnalyzer, IncidentStats, IncidentStore};
pub use metrics::Metrics;

pub use linnix_ai_ebpf_common::PERCENT_MILLI_UNKNOWN;
pub use linnix_ai_ebpf_common::ProcessEvent as ProcessEventWire;
pub use linnix_ai_ebpf_common::ProcessEventExt as ProcessEvent;
