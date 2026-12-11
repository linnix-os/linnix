//! Incident storage and retrieval system
//!
//! This module provides persistent storage for circuit breaker incidents,
//! system events, and LLM analysis. Uses SQLite for simplicity and reliability.

mod analyzer;
pub mod investigation;
pub mod outcome;

pub use analyzer::{AnalysisOutcome, IncidentAnalyzer};
pub use investigation::{Fact, IncidentInvestigation};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
use std::{collections::HashMap, collections::HashSet, path::Path};
use tracing::{debug, info, warn};

/// Represents a circuit breaker incident or system event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub timestamp: i64,     // Unix epoch seconds
    pub event_type: String, // "circuit_breaker", "manual_kill", "warning", etc

    // Trigger conditions
    pub psi_cpu: f32,
    pub psi_memory: f32,
    pub cpu_percent: f32,
    pub load_avg: String, // "1.5,2.3,3.1"

    // Action taken
    pub action: String, // "kill", "alert", "throttle"
    pub target_pid: Option<i32>,
    pub target_name: Option<String>,

    // Context (stored as JSON)
    pub system_snapshot: Option<String>,

    // LLM analysis (added asynchronously)
    /// The model's reply verbatim, kept even when it failed to ground so a
    /// broken endpoint can be told apart from a model that answers badly.
    pub llm_analysis: Option<String>,
    pub llm_analyzed_at: Option<i64>,

    /// The grounded [`IncidentInvestigation`] as JSON. `None` when no analysis
    /// ran, and also when one ran and nothing it claimed could be checked
    /// against the facts the daemon supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub investigation: Option<String>,

    // Outcome
    pub recovery_time_ms: Option<i64>,
    pub psi_after: Option<f32>,
}

/// Represents a stall attribution event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StallAttribution {
    pub offender_pod: String,
    pub offender_namespace: String,
    /// The victim's total stall for the window. The same value repeats across
    /// every offender of one event, so summing it double-counts.
    pub stall_us: u64,
    /// This offender's share of `stall_us`, matching what
    /// `linnix_stall_induced_seconds_total` reports. `None` on rows written
    /// before the split existed and whose blame could not be renormalised.
    pub attributed_stall_us: Option<u64>,
    pub blame_score: f64,
    pub timestamp: u64,
    // Detailed metrics
    pub cpu_share: f64,
    pub fork_count: u64,
    pub short_job_count: u64,
    /// The stall event this row belongs to. `None` on rows written before the
    /// PSI monitor emitted one — those are grouped by `(timestamp, stall_us)`
    /// as before, with the ambiguity that implies.
    pub event_id: Option<String>,
}

/// One `stall_attributions` row as pulled for cloud export: the stored
/// attribution plus the row id (the export watermark) and the victim, which
/// [`StallAttribution`] leaves out because its API callers filter by victim.
#[derive(Debug, Clone)]
pub struct ExportedAttribution {
    pub id: i64,
    /// Empty when `victim_workload` is set: each side is a pod or a workload,
    /// never both (the table's CHECK constraints enforce it).
    pub victim_pod: String,
    pub victim_namespace: String,
    /// The victim on a configured cgroup root. `None` on a Kubernetes row.
    pub victim_workload: Option<crate::workload::WorkloadIdentity>,
    /// The offender on a configured cgroup root, `host` included. `None` on a
    /// Kubernetes row, whose offender is `attribution.offender_pod`.
    pub offender_workload: Option<crate::workload::WorkloadIdentity>,
    pub attribution: StallAttribution,
}

/// Reads one side's workload columns (`{side}_workload_kind/root/name`).
/// `None` when the kind is NULL (a pod row) or the combination is one the
/// CHECK constraints would refuse.
fn workload_from_row(
    row: &sqlx::sqlite::SqliteRow,
    side: &str,
) -> Option<crate::workload::WorkloadIdentity> {
    let kind: Option<String> = row.get(format!("{side}_workload_kind").as_str());
    let root: Option<String> = row.get(format!("{side}_workload_root").as_str());
    let name: Option<String> = row.get(format!("{side}_workload_name").as_str());
    crate::workload::WorkloadIdentity::from_columns(
        kind.as_deref()?,
        root.as_deref(),
        name.as_deref(),
    )
}

/// `namespace/pod`, or the workload's label, for logs.
fn side_label(
    workload: &Option<crate::workload::WorkloadIdentity>,
    namespace: &str,
    pod: &str,
) -> String {
    match workload {
        Some(w) => w.label(),
        None => format!("{namespace}/{pod}"),
    }
}

/// Incident storage backed by SQLite
pub struct IncidentStore {
    pool: SqlitePool,
}

struct RequiredColumn {
    table: &'static str,
    column: &'static str,
    ddl: &'static str,
}

const REQUIRED_COLUMNS: &[RequiredColumn] = &[
    RequiredColumn {
        table: "stall_attributions",
        column: "cpu_share",
        ddl: "ALTER TABLE stall_attributions ADD COLUMN cpu_share REAL DEFAULT 0.0",
    },
    RequiredColumn {
        table: "stall_attributions",
        column: "fork_count",
        ddl: "ALTER TABLE stall_attributions ADD COLUMN fork_count INTEGER DEFAULT 0",
    },
    RequiredColumn {
        table: "stall_attributions",
        column: "short_job_count",
        ddl: "ALTER TABLE stall_attributions ADD COLUMN short_job_count INTEGER DEFAULT 0",
    },
    RequiredColumn {
        table: "stall_attributions",
        column: "attributed_stall_us",
        ddl: "ALTER TABLE stall_attributions ADD COLUMN attributed_stall_us INTEGER",
    },
    RequiredColumn {
        table: "stall_attributions",
        column: "event_id",
        ddl: "ALTER TABLE stall_attributions ADD COLUMN event_id TEXT",
    },
    RequiredColumn {
        table: "incidents",
        column: "investigation",
        ddl: "ALTER TABLE incidents ADD COLUMN investigation TEXT",
    },
];

/// Cutoff (unix seconds) for incident retention: rows with
/// `timestamp < cutoff` are pruned by
/// [`IncidentStore::prune_older_than`].
///
/// Returns `None` when retention is disabled — an unset key and an explicit
/// `0` both mean "retain forever", and the daemon must not delete anything
/// in that case. Saturating arithmetic keeps absurd values (e.g.
/// `u64::MAX` days) from wrapping the cutoff into the future.
pub fn retention_cutoff_unix(retention_days: Option<u64>, now_unix: i64) -> Option<i64> {
    let days = retention_days.filter(|d| *d > 0)?;
    let ttl_secs = i64::try_from(days.saturating_mul(86_400)).unwrap_or(i64::MAX);
    Some(now_unix.saturating_sub(ttl_secs))
}

/// Map a full-column incident row onto [`Incident`]. Shared by `since` and
/// the cloud exporter's watermark-ordered `export_batch`.
fn incident_from_row(r: sqlx::sqlite::SqliteRow) -> Incident {
    Incident {
        id: Some(r.get(0)),
        timestamp: r.get(1),
        event_type: r.get(2),
        psi_cpu: r.get(3),
        psi_memory: r.get(4),
        cpu_percent: r.get(5),
        load_avg: r.get(6),
        action: r.get(7),
        target_pid: r.get(8),
        target_name: r.get(9),
        system_snapshot: r.get(10),
        llm_analysis: r.get(11),
        llm_analyzed_at: r.get(12),
        recovery_time_ms: r.get(13),
        psi_after: r.get(14),
        investigation: r.get(15),
    }
}

impl IncidentStore {
    /// Create a new incident store
    pub async fn new<P: AsRef<Path>>(db_path: P) -> Result<Self, sqlx::Error> {
        let options = SqliteConnectOptions::new()
            .filename(db_path.as_ref())
            .create_if_missing(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;

        // Create schema
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                psi_cpu REAL NOT NULL,
                psi_memory REAL NOT NULL,
                cpu_percent REAL NOT NULL,
                load_avg TEXT NOT NULL,
                action TEXT NOT NULL,
                target_pid INTEGER,
                target_name TEXT,
                system_snapshot TEXT,
                llm_analysis TEXT,
                llm_analyzed_at INTEGER,
                recovery_time_ms INTEGER,
                psi_after REAL,
                investigation TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_timestamp ON incidents(timestamp);
            CREATE INDEX IF NOT EXISTS idx_event_type ON incidents(event_type);
            CREATE INDEX IF NOT EXISTS idx_psi_cpu ON incidents(psi_cpu);
            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                insight_id TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                label TEXT NOT NULL,
                source TEXT NOT NULL,
                user_id TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_feedback_insight_id ON feedback(insight_id);
            "#,
        )
        .execute(&pool)
        .await?;

        sqlx::query(&stall_attributions_ddl("stall_attributions"))
            .execute(&pool)
            .await?;

        apply_required_column_migrations(&pool).await?;
        remap_legacy_feedback_labels(&pool).await?;
        rebuild_stall_attributions_for_workloads(&pool).await?;

        // After the rebuild, which drops the old table's indexes with it.
        // No backfill for event_id: an id cannot be reconstructed for rows
        // written before the monitor emitted one, and grouping them by
        // `(timestamp, stall_us)` to synthesise one would bake today's
        // ambiguity into permanent data. They stay NULL and consumers keep
        // the existing fallback.
        sqlx::query(
            r#"
            CREATE INDEX IF NOT EXISTS idx_victim_time ON stall_attributions(victim_pod, victim_namespace, timestamp);
            CREATE INDEX IF NOT EXISTS idx_offender_time ON stall_attributions(offender_pod, offender_namespace, timestamp);
            CREATE INDEX IF NOT EXISTS idx_timestamp_attr ON stall_attributions(timestamp);
            CREATE INDEX IF NOT EXISTS idx_attr_event ON stall_attributions(event_id);
            "#,
        )
        .execute(&pool)
        .await?;

        // Rows written before the column existed stored only the victim's
        // total stall, repeated against every offender. The share each was
        // actually responsible for is recoverable: attributions from one event
        // share a (victim, timestamp, stall_us), so blame can be renormalised
        // within that group. Nothing prunes this table, so old rows stay
        // queryable and are worth reconciling rather than leaving unknown.
        //
        // stall_us belongs in the grouping key, not just the numerator. The
        // timestamp has one-second resolution and a single victim can produce
        // two events within one second — a pod's containers are scanned
        // separately, and they collapse to the same pod key. Grouping on victim
        // and timestamp alone would pool both events' blame into one
        // denominator while each numerator kept its own stall, leaving shares
        // that reconcile to neither event. stall_us is a microsecond delta, so
        // it separates them.
        let backfilled = sqlx::query(
            r#"
            UPDATE stall_attributions AS a
            SET attributed_stall_us = CAST(
                a.stall_us * a.blame_score / (
                    SELECT SUM(b.blame_score) FROM stall_attributions AS b
                    WHERE b.victim_pod = a.victim_pod
                      AND b.victim_namespace = a.victim_namespace
                      AND b.timestamp = a.timestamp
                      AND b.stall_us = a.stall_us
                ) AS INTEGER)
            WHERE a.attributed_stall_us IS NULL
              AND (
                    SELECT SUM(b.blame_score) FROM stall_attributions AS b
                    WHERE b.victim_pod = a.victim_pod
                      AND b.victim_namespace = a.victim_namespace
                      AND b.timestamp = a.timestamp
                      AND b.stall_us = a.stall_us
                  ) > 0
            "#,
        )
        .execute(&pool)
        .await?;
        if backfilled.rows_affected() > 0 {
            info!(
                "Backfilled attributed stall for {} historical attribution rows",
                backfilled.rows_affected()
            );
        }

        info!(
            "Incident store initialized at {}",
            db_path.as_ref().display()
        );
        Ok(Self { pool })
    }

    /// Insert a new incident
    pub async fn insert(&self, incident: &Incident) -> Result<i64, sqlx::Error> {
        let result = sqlx::query(
            r#"
            INSERT INTO incidents (
                timestamp, event_type, psi_cpu, psi_memory, cpu_percent, load_avg,
                action, target_pid, target_name, system_snapshot,
                recovery_time_ms, psi_after
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(incident.timestamp)
        .bind(&incident.event_type)
        .bind(incident.psi_cpu)
        .bind(incident.psi_memory)
        .bind(incident.cpu_percent)
        .bind(&incident.load_avg)
        .bind(&incident.action)
        .bind(incident.target_pid)
        .bind(&incident.target_name)
        .bind(&incident.system_snapshot)
        .bind(incident.recovery_time_ms)
        .bind(incident.psi_after)
        .execute(&self.pool)
        .await?;

        let id = result.last_insert_rowid();
        debug!("Inserted incident #{} (type: {})", id, incident.event_type);
        Ok(id)
    }

    /// Records what an analysis attempt produced.
    ///
    /// The raw reply is stored whether or not it grounded. A reply that
    /// claimed things the daemon never observed leaves `investigation` NULL
    /// with the text intact, which is the only way to tell that case apart
    /// from an analysis that never ran.
    pub async fn add_llm_analysis(
        &self,
        id: i64,
        outcome: &AnalysisOutcome,
    ) -> Result<(), sqlx::Error> {
        let now = Utc::now().timestamp();
        let investigation = outcome
            .investigation
            .as_ref()
            .and_then(|i| serde_json::to_string(i).ok());

        sqlx::query(
            "UPDATE incidents SET llm_analysis = ?, llm_analyzed_at = ?, investigation = ? WHERE id = ?",
        )
        .bind(&outcome.raw_response)
        .bind(now)
        .bind(investigation)
        .bind(id)
        .execute(&self.pool)
        .await?;

        debug!("Added LLM analysis to incident #{}", id);
        Ok(())
    }

    /// Reads back the grounded investigation for an incident.
    ///
    /// `Ok(None)` covers both "no analysis ran" and "the reply did not
    /// ground"; the raw text on the incident distinguishes them. A stored
    /// value that cannot be read back is a third case and warns rather than
    /// passing silently as either — it cannot happen today, and will the first
    /// time [`investigation::SCHEMA_VERSION`] moves.
    pub async fn get_investigation(
        &self,
        id: i64,
    ) -> Result<Option<IncidentInvestigation>, sqlx::Error> {
        let row = sqlx::query("SELECT investigation FROM incidents WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;

        let Some(json) = row.and_then(|r| r.get::<Option<String>, _>(0)) else {
            return Ok(None);
        };

        match serde_json::from_str::<IncidentInvestigation>(&json) {
            Ok(found) if found.schema_version > investigation::SCHEMA_VERSION => {
                warn!(
                    "Incident #{} holds a v{} investigation; this build reads v{}",
                    id,
                    found.schema_version,
                    investigation::SCHEMA_VERSION
                );
                Ok(None)
            }
            Ok(found) => Ok(Some(found)),
            Err(e) => {
                warn!("Incident #{} holds an unreadable investigation: {}", id, e);
                Ok(None)
            }
        }
    }

    /// Insert user feedback for an insight
    pub async fn insert_feedback(
        &self,
        insight_id: &str,
        label: &str,
        source: &str,
        user_id: Option<&str>,
    ) -> Result<i64, sqlx::Error> {
        let now = Utc::now().timestamp();
        let result = sqlx::query(
            r#"
            INSERT INTO feedback (insight_id, timestamp, label, source, user_id)
            VALUES (?, ?, ?, ?, ?)
            "#,
        )
        .bind(insight_id)
        .bind(now)
        .bind(label)
        .bind(source)
        .bind(user_id)
        .execute(&self.pool)
        .await?;

        let id = result.last_insert_rowid();
        debug!("Inserted feedback #{} for insight {}", id, insight_id);
        Ok(id)
    }

    /// Insert stall attribution event
    #[allow(clippy::too_many_arguments)]
    /// Persists one blame attribution.
    ///
    /// Takes the attribution whole rather than a dozen positional arguments:
    /// five of the columns are bare integers and transposing two of them would
    /// compile cleanly and corrupt the record.
    pub async fn insert_stall_attribution(
        &self,
        attr: &crate::collectors::psi::BlameAttribution,
    ) -> Result<i64, sqlx::Error> {
        let victim_workload = attr.victim_workload.as_ref().map(|w| w.columns());
        let offender_workload = attr.offender_workload.as_ref().map(|w| w.columns());
        let result = sqlx::query(
            r#"
            INSERT INTO stall_attributions (
                victim_pod, victim_namespace, offender_pod, offender_namespace,
                stall_us, blame_score, timestamp,
                cpu_share, fork_count, short_job_count, attributed_stall_us,
                event_id,
                victim_workload_kind, victim_workload_root, victim_workload_name,
                offender_workload_kind, offender_workload_root, offender_workload_name
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        // Each side is either a pod or a workload, never both: the table's
        // CHECK constraints refuse a row with both, and an empty pod name
        // bound beside a workload would pass as a pod row instead.
        .bind(victim_workload.is_none().then_some(&attr.victim_pod))
        .bind(victim_workload.is_none().then_some(&attr.victim_namespace))
        .bind(offender_workload.is_none().then_some(&attr.offender_pod))
        .bind(
            offender_workload
                .is_none()
                .then_some(&attr.offender_namespace),
        )
        .bind(attr.stall_us as i64)
        .bind(attr.blame_score)
        .bind(attr.timestamp as i64)
        .bind(attr.cpu_share)
        .bind(attr.fork_count as i64)
        .bind(attr.short_job_count as i64)
        .bind(attr.attributed_stall_us as i64)
        .bind(&attr.event_id)
        .bind(victim_workload.map(|w| w.0))
        .bind(victim_workload.and_then(|w| w.1))
        .bind(victim_workload.and_then(|w| w.2))
        .bind(offender_workload.map(|w| w.0))
        .bind(offender_workload.and_then(|w| w.1))
        .bind(offender_workload.and_then(|w| w.2))
        .execute(&self.pool)
        .await?;

        let id = result.last_insert_rowid();
        debug!(
            "Inserted stall attribution #{}: {} blamed {} (score={:.2})",
            id,
            side_label(
                &attr.victim_workload,
                &attr.victim_namespace,
                &attr.victim_pod
            ),
            side_label(
                &attr.offender_workload,
                &attr.offender_namespace,
                &attr.offender_pod
            ),
            attr.blame_score
        );
        Ok(id)
    }

    /// Query stall attributions for a victim pod within a time window
    /// Attributions for a victim over a window ending now.
    ///
    /// Convenience over [`query_attributions_between`] for "what is happening
    /// lately". The bounds it resolves to move with every call, so a caller
    /// that needs a stable answer — anything shareable — must resolve them once
    /// and pass them explicitly.
    pub async fn query_attributions(
        &self,
        victim_pod: &str,
        victim_namespace: &str,
        window_seconds: i64,
    ) -> Result<Vec<StallAttribution>, sqlx::Error> {
        let to = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        self.query_attributions_between(victim_pod, victim_namespace, to - window_seconds, to, None)
            .await
            .map(|(rows, _watermark)| rows)
    }

    /// Attributions for a victim between two absolute unix timestamps.
    ///
    /// Both bounds are inclusive. Timestamps here have one-second resolution,
    /// so an exclusive upper bound would drop any attribution recorded during
    /// the current second — invisible in testing and wrong exactly when a
    /// stall is being written as it is being read.
    ///
    /// Fixed bounds are what makes an answer citable: the same pair of
    /// timestamps returns the same rows next week, which a `now`-relative
    /// window cannot promise for the length of a paragraph, let alone an
    /// incident review.
    ///
    /// Timestamps alone are not enough for that promise, though. They have
    /// one-second resolution and the PSI collector writes on the same clock,
    /// so a row stamped in the current second can land *after* a query has
    /// answered and still fall inside its inclusive upper bound — absent from
    /// the response, present when the link is reopened. `max_row_id` closes
    /// that: rows are only considered up to a watermark taken before the
    /// select, and the returned watermark is what the caller puts in the link.
    /// Passing it back reproduces the original answer exactly, including
    /// against rows backfilled later with older timestamps, which no
    /// time-based boundary can exclude.
    ///
    /// Returns the rows and the watermark they were read at.
    pub async fn query_attributions_between(
        &self,
        victim_pod: &str,
        victim_namespace: &str,
        from: i64,
        to: i64,
        max_row_id: Option<i64>,
    ) -> Result<(Vec<StallAttribution>, i64), sqlx::Error> {
        self.query_attributions_filtered(victim_pod, victim_namespace, from, to, max_row_id, None)
            .await
    }

    /// As [`query_attributions_between`], narrowed to a single stall event.
    ///
    /// An event id makes a citation exact rather than merely bounded: the rows
    /// of one event, not whatever else shared its window. Rows written before
    /// the monitor emitted ids have `event_id IS NULL` and can never match, so
    /// an event-filtered query over old data correctly returns nothing rather
    /// than guessing at a grouping.
    pub async fn query_attributions_filtered(
        &self,
        victim_pod: &str,
        victim_namespace: &str,
        from: i64,
        to: i64,
        max_row_id: Option<i64>,
        event_id: Option<&str>,
    ) -> Result<(Vec<StallAttribution>, i64), sqlx::Error> {
        // Taken before the select, never after: a watermark read afterwards
        // could include a row the select had already missed, which is the race
        // this exists to remove.
        let watermark = match max_row_id {
            Some(id) => id,
            None => sqlx::query("SELECT COALESCE(MAX(id), 0) AS watermark FROM stall_attributions")
                .fetch_one(&self.pool)
                .await?
                .get::<i64, _>("watermark"),
        };

        let rows = sqlx::query(
            r#"
            SELECT offender_pod, offender_namespace, stall_us, blame_score, timestamp,
                   cpu_share, fork_count, short_job_count, attributed_stall_us,
                   event_id
            FROM stall_attributions
            WHERE victim_pod = ? AND victim_namespace = ? AND timestamp >= ? AND timestamp <= ?
                  -- Pod offenders only: a workload offender has no field in
                  -- this shape. Matches the hub's GET /attribution.
                  AND offender_pod IS NOT NULL AND offender_namespace IS NOT NULL
                  AND id <= ?
                  -- Bound twice rather than numbered: `?5` would silently
                  -- refer to the watermark, since the unnumbered binds above
                  -- consume positions 1-5.
                  AND (? IS NULL OR event_id = ?)
            ORDER BY blame_score DESC
            "#,
        )
        .bind(victim_pod)
        .bind(victim_namespace)
        .bind(from)
        .bind(to)
        .bind(watermark)
        .bind(event_id)
        .bind(event_id)
        .fetch_all(&self.pool)
        .await?;

        let rows = rows
            .into_iter()
            // Columns are read by name: positional access silently shifts
            // every field after any column added to the SELECT above.
            .map(|r| StallAttribution {
                offender_pod: r.get("offender_pod"),
                offender_namespace: r.get("offender_namespace"),
                stall_us: r.get::<i64, _>("stall_us") as u64,
                blame_score: r.get("blame_score"),
                timestamp: r.get::<i64, _>("timestamp") as u64,
                cpu_share: r.get("cpu_share"),
                fork_count: r.get::<i64, _>("fork_count") as u64,
                short_job_count: r.get::<i64, _>("short_job_count") as u64,
                attributed_stall_us: r
                    .get::<Option<i64>, _>("attributed_stall_us")
                    .map(|v| v as u64),
                event_id: r.get::<Option<String>, _>("event_id"),
            })
            .collect();

        Ok((rows, watermark))
    }

    /// Records what happened after the action.
    ///
    /// Separate from `insert` because the outcome is not known when the
    /// incident is written — that is the whole point of measuring it. Called
    /// once per incident, after the recovery window closes.
    pub async fn record_outcome(
        &self,
        id: i64,
        outcome: &crate::incidents::outcome::RecoveryOutcome,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE incidents SET psi_after = ?, recovery_time_ms = ? WHERE id = ?")
            .bind(outcome.psi_after)
            .bind(outcome.recovery_time_ms)
            .bind(id)
            .execute(&self.pool)
            .await?;

        debug!(
            "Recorded outcome for incident #{}: psi_after={:?} recovery={:?}",
            id, outcome.psi_after, outcome.recovery_time_ms
        );
        Ok(())
    }

    /// Get incident by ID
    pub async fn get(&self, id: i64) -> Result<Option<Incident>, sqlx::Error> {
        let row = sqlx::query(
            r#"
            SELECT id, timestamp, event_type, psi_cpu, psi_memory, cpu_percent, load_avg,
                   action, target_pid, target_name, system_snapshot,
                   llm_analysis, llm_analyzed_at, recovery_time_ms, psi_after,
                   investigation
            FROM incidents WHERE id = ?
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| Incident {
            id: Some(r.get(0)),
            timestamp: r.get(1),
            event_type: r.get(2),
            psi_cpu: r.get(3),
            psi_memory: r.get(4),
            cpu_percent: r.get(5),
            load_avg: r.get(6),
            action: r.get(7),
            target_pid: r.get(8),
            target_name: r.get(9),
            system_snapshot: r.get(10),
            llm_analysis: r.get(11),
            llm_analyzed_at: r.get(12),
            recovery_time_ms: r.get(13),
            psi_after: r.get(14),
            investigation: r.get(15),
        }))
    }

    /// Get recent incidents
    pub async fn recent(&self, limit: i64) -> Result<Vec<Incident>, sqlx::Error> {
        self.recent_filtered(limit, None, None).await
    }

    /// `(target_name, verdict)` pairs for incidents of `event_type` recorded
    /// within the last `cooldown_secs`.
    ///
    /// The monitors' in-memory warn-cooldown maps are hard-bounded (1024
    /// entries, oldest evicted), so with extreme cardinality they can re-admit
    /// an already-reported finding on the next scan — and a daemon restart
    /// clears the map entirely. The store is the source of truth for what was
    /// actually persisted: consulting it here keeps a repeat finding from
    /// becoming a repeat row no matter what the bounded map forgot. The
    /// verdict lives inside the `system_snapshot` JSON; `json_extract` reads
    /// it without parsing rows in Rust.
    pub async fn recent_incident_keys(
        &self,
        event_type: &str,
        cooldown_secs: u64,
    ) -> Result<HashSet<(String, String)>, sqlx::Error> {
        let since = Utc::now().timestamp() - cooldown_secs as i64;
        let rows = sqlx::query_as::<_, (Option<String>, Option<String>)>(
            "SELECT target_name, json_extract(system_snapshot, '$.verdict') \
             FROM incidents \
             WHERE event_type = ? AND timestamp > ?",
        )
        .bind(event_type)
        .bind(since)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|(target, verdict)| Some((target?, verdict?)))
            .collect())
    }

    /// `(target_name, verdict)` pairs for `cgroup_pressure` incidents recorded
    /// within the last `cooldown_secs`. Kept for the cgroup pressure
    /// monitor; new callers should use [`IncidentStore::recent_incident_keys`]
    /// directly.
    pub async fn recent_cgroup_pressure_keys(
        &self,
        cooldown_secs: u64,
    ) -> Result<HashSet<(String, String)>, sqlx::Error> {
        self.recent_incident_keys("cgroup_pressure", cooldown_secs)
            .await
    }

    /// Delete incident rows strictly older than `cutoff` (unix seconds).
    /// Returns the number of rows deleted.
    ///
    /// Type-agnostic: every event type is pruned by the same TTL. The
    /// comparison is strictly older-than, so a row exactly at the cutoff is
    /// kept. The monitor dedup windows (minutes) are orders of magnitude
    /// shorter than any sane TTL (days), so pruning can never remove a row
    /// the dedup logic still needs.
    pub async fn prune_older_than(&self, cutoff: i64) -> Result<u64, sqlx::Error> {
        let result = sqlx::query("DELETE FROM incidents WHERE timestamp < ?")
            .bind(cutoff)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    /// Test-only: simulates a transient store outage by closing the pool,
    /// so inserts and queries fail with `PoolClosed`. The pool cannot be
    /// reopened — build a new store to recover.
    #[cfg(test)]
    pub(crate) async fn close_pool_for_test(&self) {
        self.pool.close().await;
    }

    /// Get recent incidents, optionally filtered by event type and analysis state
    pub async fn recent_filtered(
        &self,
        limit: i64,
        event_type: Option<&str>,
        analyzed: Option<bool>,
    ) -> Result<Vec<Incident>, sqlx::Error> {
        let mut sql = String::from(
            r#"
            SELECT id, timestamp, event_type, psi_cpu, psi_memory, cpu_percent, load_avg,
                   action, target_pid, target_name, system_snapshot,
                   llm_analysis, llm_analyzed_at, recovery_time_ms, psi_after,
                   investigation
            FROM incidents
            "#,
        );
        let mut filters = Vec::new();

        if event_type.is_some() {
            filters.push("event_type = ?");
        }
        if let Some(analyzed) = analyzed {
            filters.push(if analyzed {
                "llm_analysis IS NOT NULL"
            } else {
                "llm_analysis IS NULL"
            });
        }
        if !filters.is_empty() {
            sql.push_str("WHERE ");
            sql.push_str(&filters.join(" AND "));
            sql.push('\n');
        }
        sql.push_str("ORDER BY timestamp DESC LIMIT ?");

        let mut query = sqlx::query(&sql);
        if let Some(evt_type) = event_type {
            query = query.bind(evt_type);
        }
        let rows = query.bind(limit).fetch_all(&self.pool).await?;

        Ok(rows
            .into_iter()
            .map(|r| Incident {
                id: Some(r.get(0)),
                timestamp: r.get(1),
                event_type: r.get(2),
                psi_cpu: r.get(3),
                psi_memory: r.get(4),
                cpu_percent: r.get(5),
                load_avg: r.get(6),
                action: r.get(7),
                target_pid: r.get(8),
                target_name: r.get(9),
                system_snapshot: r.get(10),
                llm_analysis: r.get(11),
                llm_analyzed_at: r.get(12),
                recovery_time_ms: r.get(13),
                psi_after: r.get(14),
                investigation: r.get(15),
            })
            .collect())
    }

    /// Get incidents within a time range
    pub async fn since(
        &self,
        start_timestamp: i64,
        event_type: Option<&str>,
    ) -> Result<Vec<Incident>, sqlx::Error> {
        let rows = if let Some(evt_type) = event_type {
            sqlx::query(
                r#"
                SELECT id, timestamp, event_type, psi_cpu, psi_memory, cpu_percent, load_avg,
                       action, target_pid, target_name, system_snapshot,
                       llm_analysis, llm_analyzed_at, recovery_time_ms, psi_after,
                   investigation
                FROM incidents
                WHERE timestamp >= ? AND event_type = ?
                ORDER BY timestamp DESC
                "#,
            )
            .bind(start_timestamp)
            .bind(evt_type)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                r#"
                SELECT id, timestamp, event_type, psi_cpu, psi_memory, cpu_percent, load_avg,
                       action, target_pid, target_name, system_snapshot,
                       llm_analysis, llm_analyzed_at, recovery_time_ms, psi_after,
                   investigation
                FROM incidents
                WHERE timestamp >= ?
                ORDER BY timestamp DESC
                "#,
            )
            .bind(start_timestamp)
            .fetch_all(&self.pool)
            .await?
        };

        Ok(rows.into_iter().map(incident_from_row).collect())
    }

    /// Watermark-ordered read for the cloud exporter: incidents with
    /// `id > after_id`, oldest row first, bounded by `limit`. The exporter
    /// persists the highest seen id, so each incident is exported exactly
    /// once (modulo crashes between spool and watermark commit, which the
    /// idempotency key makes harmless).
    pub async fn export_batch(
        &self,
        after_id: i64,
        limit: i64,
    ) -> Result<Vec<Incident>, sqlx::Error> {
        let rows = sqlx::query(
            r#"
                SELECT id, timestamp, event_type, psi_cpu, psi_memory, cpu_percent, load_avg,
                       action, target_pid, target_name, system_snapshot,
                       llm_analysis, llm_analyzed_at, recovery_time_ms, psi_after,
                   investigation
                FROM incidents
                WHERE id > ?
                ORDER BY id ASC
                LIMIT ?
            "#,
        )
        .bind(after_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(incident_from_row).collect())
    }

    /// Pull stall-attribution rows for cloud export: `id > after_id`, in id
    /// order, at most `limit`. Mirrors [`Self::export_batch`] for the
    /// `stall_attributions` table, which has its own id space and watermark.
    pub async fn export_attributions(
        &self,
        after_id: i64,
        limit: i64,
    ) -> Result<Vec<ExportedAttribution>, sqlx::Error> {
        let rows = sqlx::query(
            r#"
                SELECT id, victim_pod, victim_namespace, offender_pod, offender_namespace,
                       stall_us, attributed_stall_us, blame_score, timestamp,
                       cpu_share, fork_count, short_job_count, event_id,
                       victim_workload_kind, victim_workload_root, victim_workload_name,
                       offender_workload_kind, offender_workload_root, offender_workload_name
                FROM stall_attributions
                WHERE id > ?
                ORDER BY id ASC
                LIMIT ?
            "#,
        )
        .bind(after_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ExportedAttribution {
                id: r.get("id"),
                // NULL on a workload row; the workload below names that side.
                victim_pod: r.get::<Option<String>, _>("victim_pod").unwrap_or_default(),
                victim_namespace: r
                    .get::<Option<String>, _>("victim_namespace")
                    .unwrap_or_default(),
                victim_workload: workload_from_row(&r, "victim"),
                offender_workload: workload_from_row(&r, "offender"),
                attribution: StallAttribution {
                    offender_pod: r
                        .get::<Option<String>, _>("offender_pod")
                        .unwrap_or_default(),
                    offender_namespace: r
                        .get::<Option<String>, _>("offender_namespace")
                        .unwrap_or_default(),
                    stall_us: r.get::<i64, _>("stall_us").max(0) as u64,
                    attributed_stall_us: r
                        .get::<Option<i64>, _>("attributed_stall_us")
                        .map(|v| v.max(0) as u64),
                    blame_score: r.get("blame_score"),
                    timestamp: r.get::<i64, _>("timestamp").max(0) as u64,
                    cpu_share: r.get::<Option<f64>, _>("cpu_share").unwrap_or(0.0),
                    fork_count: r.get::<Option<i64>, _>("fork_count").unwrap_or(0).max(0) as u64,
                    short_job_count: r
                        .get::<Option<i64>, _>("short_job_count")
                        .unwrap_or(0)
                        .max(0) as u64,
                    event_id: r.get("event_id"),
                },
            })
            .collect())
    }

    /// Get statistics about incidents
    pub async fn stats(&self) -> Result<IncidentStats, sqlx::Error> {
        let total_row = sqlx::query("SELECT COUNT(*) FROM incidents")
            .fetch_one(&self.pool)
            .await?;
        let total: i64 = total_row.get(0);

        let cb_row = sqlx::query(
            "SELECT COUNT(*) FROM incidents WHERE event_type = 'circuit_breaker' OR event_type GLOB 'circuit_breaker_*'",
        )
        .fetch_one(&self.pool)
        .await?;
        let circuit_breaker_count: i64 = cb_row.get(0);

        let avg_row = sqlx::query(
            "SELECT AVG(recovery_time_ms) FROM incidents WHERE recovery_time_ms IS NOT NULL",
        )
        .fetch_one(&self.pool)
        .await?;
        let avg_recovery: Option<f64> = avg_row.get(0);

        let feedback_row = sqlx::query("SELECT COUNT(*) FROM feedback")
            .fetch_one(&self.pool)
            .await?;
        let feedback_count: i64 = feedback_row.get(0);

        Ok(IncidentStats {
            total: total as u64,
            circuit_breaker_triggers: circuit_breaker_count as u64,
            avg_recovery_time_ms: avg_recovery.map(|r| r as u64),
            feedback_entries: feedback_count as u64,
        })
    }

    pub async fn analysis_counts(&self) -> Result<(u64, u64), sqlx::Error> {
        let row = sqlx::query(
            "SELECT
                COALESCE(SUM(CASE WHEN llm_analysis IS NOT NULL THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN llm_analysis IS NULL THEN 1 ELSE 0 END), 0)
             FROM incidents",
        )
        .fetch_one(&self.pool)
        .await?;

        let analyzed: i64 = row.get(0);
        let pending: i64 = row.get(1);
        Ok((analyzed as u64, pending as u64))
    }

    pub async fn counts_by_event_type(&self) -> Result<HashMap<String, u64>, sqlx::Error> {
        let rows = sqlx::query("SELECT event_type, COUNT(*) FROM incidents GROUP BY event_type")
            .fetch_all(&self.pool)
            .await?;

        Ok(rows
            .into_iter()
            .map(|row| {
                let event_type: String = row.get(0);
                let count: i64 = row.get(1);
                (event_type, count as u64)
            })
            .collect())
    }
}

async fn apply_required_column_migrations(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for migration in REQUIRED_COLUMNS {
        if !column_exists(pool, migration.table, migration.column).await? {
            sqlx::query(migration.ddl).execute(pool).await?;
        }
    }
    Ok(())
}

/// `CREATE TABLE IF NOT EXISTS {name}` for `stall_attributions` in its
/// current shape: used for a fresh database and as the target of
/// [`rebuild_stall_attributions_for_workloads`].
///
/// Each side of an attribution is exactly one identity: a Kubernetes pod and
/// namespace, or a workload (the `workload` identity that schema 1.1.0 adds
/// for configured cgroup roots), either `cgroup` with a configured root and leaf name or
/// `host`, the unnamed row that offenders outside the configured roots fold
/// into (offender only). Pod columns are never overloaded with workload
/// names. The CHECKs use `IS`, not `=`: SQLite, like Postgres, lets a CHECK
/// that evaluates to NULL pass, and `kind = 'cgroup'` is NULL when kind is.
fn stall_attributions_ddl(name: &str) -> String {
    format!(
        r#"
        CREATE TABLE IF NOT EXISTS {name} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            victim_pod TEXT,
            victim_namespace TEXT,
            offender_pod TEXT,
            offender_namespace TEXT,
            stall_us INTEGER NOT NULL,
            blame_score REAL NOT NULL,
            timestamp INTEGER NOT NULL,
            cpu_share REAL DEFAULT 0.0,
            fork_count INTEGER DEFAULT 0,
            short_job_count INTEGER DEFAULT 0,
            -- This offender's share of stall_us. Nullable rather than
            -- defaulted: a row written before this column existed has an
            -- unknown share, and zero would claim the offender caused no
            -- stall at all.
            attributed_stall_us INTEGER,
            -- The stall event this row belongs to. Nullable for the same
            -- reason: rows written before the PSI monitor emitted an id
            -- genuinely have none, and any default would group unrelated
            -- events together — inventing exactly the collapse the id was
            -- added to prevent.
            event_id TEXT,
            victim_workload_kind TEXT,
            victim_workload_root TEXT,
            victim_workload_name TEXT,
            offender_workload_kind TEXT,
            offender_workload_root TEXT,
            offender_workload_name TEXT,
            CONSTRAINT victim_identity CHECK (
                (victim_pod IS NOT NULL AND victim_namespace IS NOT NULL
                 AND victim_workload_kind IS NULL
                 AND victim_workload_root IS NULL AND victim_workload_name IS NULL)
                OR
                (victim_pod IS NULL AND victim_namespace IS NULL
                 AND victim_workload_kind IS 'cgroup'
                 AND victim_workload_root IS NOT NULL AND victim_workload_name IS NOT NULL)
            ),
            CONSTRAINT offender_identity CHECK (
                (offender_pod IS NOT NULL AND offender_namespace IS NOT NULL
                 AND offender_workload_kind IS NULL
                 AND offender_workload_root IS NULL AND offender_workload_name IS NULL)
                OR
                (offender_pod IS NULL AND offender_namespace IS NULL
                 AND offender_workload_kind IS 'cgroup'
                 AND offender_workload_root IS NOT NULL AND offender_workload_name IS NOT NULL)
                OR
                (offender_pod IS NULL AND offender_namespace IS NULL
                 AND offender_workload_kind IS 'host'
                 AND offender_workload_root IS NULL AND offender_workload_name IS NULL)
            )
        )
        "#
    )
}

/// The `stall_attributions` columns that predate the workload identity,
/// copied across by [`rebuild_stall_attributions_for_workloads`].
const STALL_ATTRIBUTION_LEGACY_COLUMNS: &str = "id, victim_pod, victim_namespace, offender_pod, \
     offender_namespace, stall_us, blame_score, timestamp, cpu_share, fork_count, \
     short_job_count, attributed_stall_us, event_id";

/// Rebuild a pre-workload `stall_attributions` (pod columns `NOT NULL`) into
/// [`stall_attributions_ddl`]'s shape. SQLite's `ALTER TABLE` cannot drop
/// `NOT NULL` or add a table CHECK, so this is SQLite's documented table
/// rebuild, in one transaction: create the new table, copy every row with
/// its exact `id`, drop the old table, rename, then restore the
/// AUTOINCREMENT sequence. Indexes are recreated by the caller.
///
/// The sequence is the part that matters. Copying rows with explicit ids
/// sets the new table's `sqlite_sequence` to `MAX(id)`, but the old one can
/// be higher (rows deleted from the top). The cloud exporter's persisted
/// `attribution_watermark` may already cover those ids, so a new row
/// reusing one would never be exported. The rebuilt table keeps
/// `max(old seq, MAX(id))`.
///
/// No `PRAGMA foreign_keys` step: no foreign key, trigger or view refers to
/// this table. A no-op once the pod columns are nullable, so it runs on
/// every startup.
async fn rebuild_stall_attributions_for_workloads(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let victim_pod_not_null: Option<i64> = sqlx::query_scalar(
        "SELECT \"notnull\" FROM pragma_table_info('stall_attributions') WHERE name = 'victim_pod'",
    )
    .fetch_optional(pool)
    .await?;
    if victim_pod_not_null != Some(1) {
        return Ok(());
    }

    let mut tx = pool.begin().await?;
    let old_seq: i64 = sqlx::query_scalar(
        "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'stall_attributions'), 0)",
    )
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("DROP TABLE IF EXISTS stall_attributions_new")
        .execute(&mut *tx)
        .await?;
    sqlx::query(&stall_attributions_ddl("stall_attributions_new"))
        .execute(&mut *tx)
        .await?;
    let copied = sqlx::query(&format!(
        "INSERT INTO stall_attributions_new ({STALL_ATTRIBUTION_LEGACY_COLUMNS}) \
         SELECT {STALL_ATTRIBUTION_LEGACY_COLUMNS} FROM stall_attributions"
    ))
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query("DROP TABLE stall_attributions")
        .execute(&mut *tx)
        .await?;
    sqlx::query("ALTER TABLE stall_attributions_new RENAME TO stall_attributions")
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sqlite_sequence WHERE name = 'stall_attributions'")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO sqlite_sequence (name, seq) \
         VALUES ('stall_attributions', max(?, (SELECT COALESCE(MAX(id), 0) FROM stall_attributions)))",
    )
    .bind(old_seq)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    info!(
        "Rebuilt stall_attributions for workload identities ({} rows, sequence kept at {})",
        copied, old_seq
    );
    Ok(())
}

/// Remaps `feedback.label` values from the old `Useful | Noise` taxonomy (plus
/// `wrong_root_cause`, which migrations/003_add_feedback.sql's CHECK
/// constraint allowed but no Rust enum ever constructed) to the five-way
/// taxonomy `FeedbackLabel` now writes. See
/// migrations/007_widen_feedback_taxonomy.sql for the mapping this documents;
/// unlike a `stall_attributions`/`incidents` column addition, remapping
/// existing *values* has no place in `REQUIRED_COLUMNS`, so it runs here
/// instead. An `UPDATE ... WHERE label IN (...)` rather than a table rebuild:
/// the daemon's own `FeedbackLabel` enum is what actually constrains new
/// writes, so a SQLite-level CHECK constraint would duplicate that
/// enforcement without adding any. Safe to run on every startup — once no row
/// carries a legacy label, the `WHERE` clause matches nothing.
async fn remap_legacy_feedback_labels(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        UPDATE feedback
        SET label = CASE label
            WHEN 'useful' THEN 'correct'
            WHEN 'noise' THEN 'incomplete'
            WHEN 'wrong_root_cause' THEN 'wrong_culprit'
            ELSE label
        END
        WHERE label IN ('useful', 'noise', 'wrong_root_cause')
        "#,
    )
    .execute(pool)
    .await?;
    Ok(())
}

async fn column_exists(pool: &SqlitePool, table: &str, column: &str) -> Result<bool, sqlx::Error> {
    let escaped_table = table.replace('"', "\"\"");
    let rows = sqlx::query(&format!("PRAGMA table_info(\"{escaped_table}\")"))
        .fetch_all(pool)
        .await?;

    Ok(rows
        .iter()
        .any(|row| row.get::<String, _>("name").eq_ignore_ascii_case(column)))
}

/// Statistics about stored incidents
#[derive(Debug, Serialize)]
pub struct IncidentStats {
    pub total: u64,
    pub circuit_breaker_triggers: u64,
    /// Mean recovery time across incidents that *did* recover.
    ///
    /// Incidents watched but still stalling at the end of the window record no
    /// recovery time, so they are absent here rather than counted as slow
    /// recoveries. Read it as "when it worked, how fast", not "how well it
    /// works" — `total` against the number with a recovery time is
    /// the second half of that picture.
    pub avg_recovery_time_ms: Option<u64>,
    pub feedback_entries: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn incident(event_type: &str) -> Incident {
        Incident {
            id: None,
            timestamp: Utc::now().timestamp(),
            event_type: event_type.to_string(),
            psi_cpu: 12.5,
            psi_memory: 3.0,
            cpu_percent: 45.0,
            load_avg: "1.0,0.8,0.6".to_string(),
            action: "alert".to_string(),
            target_pid: None,
            target_name: None,
            system_snapshot: None,
            llm_analysis: None,
            llm_analyzed_at: None,
            investigation: None,
            recovery_time_ms: None,
            psi_after: None,
        }
    }

    #[tokio::test]
    async fn sqlite_path_with_uri_reserved_characters_opens() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("incidents ?query#fragment.db");

        let store = IncidentStore::new(&db_path).await.unwrap();
        let id = store.insert(&incident("warning")).await.unwrap();
        let stored = store.get(id).await.unwrap().unwrap();

        assert_eq!(stored.event_type, "warning");
        assert!(db_path.exists());
    }

    #[tokio::test]
    async fn legacy_feedback_labels_are_remapped_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("incidents.db");

        // Simulate rows written by a pre-taxonomy daemon: bypass
        // insert_feedback (which only ever writes current-taxonomy labels)
        // and insert the legacy strings directly, as a real old row would
        // have them on disk.
        {
            let store = IncidentStore::new(&db_path).await.unwrap();
            for (id, label) in [
                ("legacy-useful", "useful"),
                ("legacy-noise", "noise"),
                ("legacy-wrong-root-cause", "wrong_root_cause"),
            ] {
                sqlx::query(
                    "INSERT INTO feedback (insight_id, timestamp, label, source) VALUES (?, 0, ?, 'cli')",
                )
                .bind(id)
                .bind(label)
                .execute(&store.pool)
                .await
                .unwrap();
            }
        }

        // Reopening (as a restart would) must remap the legacy rows in place,
        // and must be a no-op the second time -- nothing left to match.
        let store = IncidentStore::new(&db_path).await.unwrap();
        remap_legacy_feedback_labels(&store.pool).await.unwrap();

        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT insight_id, label FROM feedback ORDER BY insight_id")
                .fetch_all(&store.pool)
                .await
                .unwrap();

        assert_eq!(
            rows,
            vec![
                ("legacy-noise".to_string(), "incomplete".to_string()),
                ("legacy-useful".to_string(), "correct".to_string()),
                (
                    "legacy-wrong-root-cause".to_string(),
                    "wrong_culprit".to_string()
                ),
            ]
        );
    }

    fn incident_at(event_type: &str, timestamp: i64) -> Incident {
        let mut inc = incident(event_type);
        inc.timestamp = timestamp;
        inc
    }

    #[test]
    fn retention_cutoff_none_or_zero_is_disabled() {
        let now = 1_800_000_000_i64;
        assert_eq!(retention_cutoff_unix(None, now), None);
        assert_eq!(retention_cutoff_unix(Some(0), now), None);
        assert_eq!(
            retention_cutoff_unix(Some(30), now),
            Some(now - 30 * 86_400)
        );
    }

    #[tokio::test]
    async fn export_attributions_pages_by_id_and_keeps_legacy_nulls() {
        let dir = tempfile::tempdir().unwrap();
        let store = IncidentStore::new(dir.path().join("incidents.db"))
            .await
            .unwrap();
        // A row written before attributed_stall_us / event_id existed.
        sqlx::query(
            "INSERT INTO stall_attributions (victim_pod, victim_namespace, offender_pod, \
             offender_namespace, stall_us, blame_score, timestamp) \
             VALUES ('v', 'ns', 'o', 'ns2', 500, 1.0, 1700000000)",
        )
        .execute(&store.pool)
        .await
        .unwrap();
        for i in 0..3u64 {
            store
                .insert_stall_attribution(&crate::collectors::psi::BlameAttribution {
                    victim_workload: None,
                    offender_workload: None,
                    event_id: format!("evt-{i}"),
                    victim_pod: "v".to_string(),
                    victim_namespace: "ns".to_string(),
                    offender_pod: format!("o{i}"),
                    offender_namespace: "ns2".to_string(),
                    blame_score: 1.0,
                    stall_us: 1_000,
                    attributed_stall_us: 400,
                    timestamp: 1_700_000_001 + i,
                    cpu_share: 0.5,
                    fork_count: 0,
                    short_job_count: 0,
                })
                .await
                .unwrap();
        }

        let first = store.export_attributions(0, 2).await.unwrap();
        assert_eq!(first.iter().map(|r| r.id).collect::<Vec<_>>(), [1, 2]);
        let legacy = &first[0].attribution;
        assert_eq!(
            legacy.attributed_stall_us, None,
            "unknown share stays unknown"
        );
        assert_eq!(legacy.event_id, None);
        assert_eq!(first[0].victim_pod, "v");
        assert_eq!(first[1].attribution.attributed_stall_us, Some(400));

        let rest = store.export_attributions(2, 10).await.unwrap();
        assert_eq!(rest.iter().map(|r| r.id).collect::<Vec<_>>(), [3, 4]);
        assert!(store.export_attributions(4, 10).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn prune_deletes_only_strictly_older_rows() {
        let dir = tempfile::tempdir().unwrap();
        let store = IncidentStore::new(dir.path().join("incidents.db"))
            .await
            .unwrap();
        let now = Utc::now().timestamp();
        let cutoff = now - 30 * 86_400;

        let old_id = store
            .insert(&incident_at("fork_storm", cutoff - 1))
            .await
            .unwrap();
        let boundary_id = store
            .insert(&incident_at("fork_storm", cutoff))
            .await
            .unwrap();
        let recent_id = store.insert(&incident_at("fork_storm", now)).await.unwrap();

        let deleted = store.prune_older_than(cutoff).await.unwrap();
        assert_eq!(deleted, 1, "only the strictly-older row is deleted");

        assert!(store.get(old_id).await.unwrap().is_none());
        assert!(store.get(boundary_id).await.unwrap().is_some());
        assert!(store.get(recent_id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn prune_is_type_agnostic() {
        let dir = tempfile::tempdir().unwrap();
        let store = IncidentStore::new(dir.path().join("incidents.db"))
            .await
            .unwrap();
        let now = Utc::now().timestamp();
        let cutoff = now - 30 * 86_400;

        for event_type in [
            "cgroup_pressure",
            "fork_storm",
            "cpu_starvation",
            "blkio_stall",
            "memory_leak",
            "oom_kill",
        ] {
            store
                .insert(&incident_at(event_type, cutoff - 10))
                .await
                .unwrap();
        }

        let deleted = store.prune_older_than(cutoff).await.unwrap();
        assert_eq!(deleted, 6, "every event type is pruned by the same TTL");
        let remaining = store.recent(100).await.unwrap();
        assert!(remaining.is_empty());
    }

    #[tokio::test]
    async fn recently_recorded_incident_survives_prune() {
        // The dedup windows (minutes) are far shorter than any TTL (days),
        // but prove it directly: a recent incident must still dedup after a
        // prune run.
        let dir = tempfile::tempdir().unwrap();
        let store = IncidentStore::new(dir.path().join("incidents.db"))
            .await
            .unwrap();
        let now = Utc::now().timestamp();
        let cutoff = now - 30 * 86_400;

        let mut recent = incident_at("cpu_starvation", now);
        recent.target_name = Some("hungry (tid=7, tgid=1)".to_string());
        recent.system_snapshot = Some(r#"{"verdict": "StarvationWarning"}"#.to_string());
        store.insert(&recent).await.unwrap();
        store
            .insert(&incident_at("cpu_starvation", cutoff - 10))
            .await
            .unwrap();

        let deleted = store.prune_older_than(cutoff).await.unwrap();
        assert_eq!(deleted, 1);

        let keys = store
            .recent_incident_keys("cpu_starvation", 900)
            .await
            .unwrap();
        assert!(
            keys.contains(&(
                "hungry (tid=7, tgid=1)".to_string(),
                "StarvationWarning".to_string()
            )),
            "the recent incident still dedups after pruning"
        );
    }

    /// `stall_attributions` exactly as `main` created it before the workload
    /// identity (pod columns NOT NULL), with its indexes.
    const PRE_WORKLOAD_DDL: &str = r#"
        CREATE TABLE stall_attributions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            victim_pod TEXT NOT NULL,
            victim_namespace TEXT NOT NULL,
            offender_pod TEXT NOT NULL,
            offender_namespace TEXT NOT NULL,
            stall_us INTEGER NOT NULL,
            blame_score REAL NOT NULL,
            timestamp INTEGER NOT NULL,
            cpu_share REAL DEFAULT 0.0,
            fork_count INTEGER DEFAULT 0,
            short_job_count INTEGER DEFAULT 0,
            attributed_stall_us INTEGER,
            event_id TEXT
        );
        CREATE INDEX idx_victim_time ON stall_attributions(victim_pod, victim_namespace, timestamp);
        CREATE INDEX idx_offender_time ON stall_attributions(offender_pod, offender_namespace, timestamp);
        CREATE INDEX idx_timestamp_attr ON stall_attributions(timestamp);
        CREATE INDEX idx_attr_event ON stall_attributions(event_id);
    "#;

    fn blame(offender: &str, ts: u64) -> crate::collectors::psi::BlameAttribution {
        crate::collectors::psi::BlameAttribution {
            victim_workload: None,
            offender_workload: None,
            event_id: format!("evt-{offender}"),
            victim_pod: "v".to_string(),
            victim_namespace: "ns".to_string(),
            offender_pod: offender.to_string(),
            offender_namespace: "ns2".to_string(),
            blame_score: 1.0,
            stall_us: 1_000,
            attributed_stall_us: 400,
            timestamp: ts,
            cpu_share: 0.5,
            fork_count: 2,
            short_job_count: 1,
        }
    }

    async fn sqlite_seq(pool: &SqlitePool) -> i64 {
        sqlx::query_scalar("SELECT seq FROM sqlite_sequence WHERE name = 'stall_attributions'")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn victim_pod_notnull(pool: &SqlitePool) -> i64 {
        sqlx::query_scalar(
            "SELECT \"notnull\" FROM pragma_table_info('stall_attributions') WHERE name = 'victim_pod'",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn workload_rebuild_keeps_rows_ids_indexes_and_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("incidents.db");
        let opts = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true);
        let legacy = SqlitePoolOptions::new().connect_with(opts).await.unwrap();
        sqlx::raw_sql(PRE_WORKLOAD_DDL)
            .execute(&legacy)
            .await
            .unwrap();
        for i in 1..=5i64 {
            sqlx::query(
                "INSERT INTO stall_attributions (victim_pod, victim_namespace, offender_pod, \
                 offender_namespace, stall_us, blame_score, timestamp, cpu_share, fork_count, \
                 short_job_count, attributed_stall_us, event_id) \
                 VALUES ('v', 'ns', ?, 'ns2', 900, 0.5, ?, 0.25, 3, 1, ?, ?)",
            )
            .bind(format!("o{i}"))
            .bind(1_700_000_000 + i)
            // A known split on every row: a NULL one is filled by the existing
            // startup backfill, which is not what this test is about.
            .bind(300 + i)
            .bind(if i == 1 {
                None
            } else {
                Some(format!("evt-{i}"))
            })
            .execute(&legacy)
            .await
            .unwrap();
        }
        // Delete the top rows: the sequence (5) now runs ahead of MAX(id) (3),
        // and the exporter's watermark may already cover ids 4 and 5.
        sqlx::query("DELETE FROM stall_attributions WHERE id > 3")
            .execute(&legacy)
            .await
            .unwrap();
        /// Every legacy column, compared field by field (13 columns is past
        /// the tuple size that implements PartialEq and Debug).
        #[derive(Debug, PartialEq)]
        struct LegacyAttr {
            id: i64,
            pods: (String, String, String, String),
            counts: (i64, f64, i64),
            signals: (f64, i64, i64),
            split: (Option<i64>, Option<String>),
        }
        let select = "SELECT id, victim_pod, victim_namespace, offender_pod, offender_namespace, \
                      stall_us, blame_score, timestamp, cpu_share, fork_count, short_job_count, \
                      attributed_stall_us, event_id FROM stall_attributions ORDER BY id";
        async fn rows(pool: &SqlitePool, select: &str) -> Vec<LegacyAttr> {
            sqlx::query(select)
                .fetch_all(pool)
                .await
                .unwrap()
                .into_iter()
                .map(|r| LegacyAttr {
                    id: r.get("id"),
                    pods: (
                        r.get("victim_pod"),
                        r.get("victim_namespace"),
                        r.get("offender_pod"),
                        r.get("offender_namespace"),
                    ),
                    counts: (r.get("stall_us"), r.get("blame_score"), r.get("timestamp")),
                    signals: (
                        r.get("cpu_share"),
                        r.get("fork_count"),
                        r.get("short_job_count"),
                    ),
                    split: (r.get("attributed_stall_us"), r.get("event_id")),
                })
                .collect()
        }
        let before = rows(&legacy, select).await;
        assert_eq!(before.len(), 3);
        assert_eq!(sqlite_seq(&legacy).await, 5);
        legacy.close().await;

        let store = IncidentStore::new(&db_path).await.unwrap();
        assert_eq!(victim_pod_notnull(&store.pool).await, 0, "rebuilt");
        let after = rows(&store.pool, select).await;
        assert_eq!(after, before, "every row keeps its id and values");
        assert_eq!(sqlite_seq(&store.pool).await, 5, "the old sequence is kept");
        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' \
             AND tbl_name = 'stall_attributions' AND name LIKE 'idx_%' ORDER BY name",
        )
        .fetch_all(&store.pool)
        .await
        .unwrap();
        assert_eq!(
            indexes,
            [
                "idx_attr_event",
                "idx_offender_time",
                "idx_timestamp_attr",
                "idx_victim_time"
            ]
        );
        let leftover: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sqlite_master WHERE name = 'stall_attributions_new'",
        )
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(leftover, 0);

        let id = store
            .insert_stall_attribution(&blame("new", 1_700_000_100))
            .await
            .unwrap();
        assert_eq!(
            id, 6,
            "a new row never reuses an id the watermark may cover"
        );
        drop(store);

        // A second start is a no-op: same rows, sequence still advancing.
        let store = IncidentStore::new(&db_path).await.unwrap();
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM stall_attributions")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(rows, 4);
        let id = store
            .insert_stall_attribution(&blame("newer", 1_700_000_101))
            .await
            .unwrap();
        assert_eq!(id, 7);
    }

    #[tokio::test]
    async fn workload_rebuild_of_an_empty_table_keeps_its_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("incidents.db");
        let opts = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true);
        let legacy = SqlitePoolOptions::new().connect_with(opts).await.unwrap();
        sqlx::raw_sql(PRE_WORKLOAD_DDL)
            .execute(&legacy)
            .await
            .unwrap();
        for i in 0..3 {
            sqlx::query(
                "INSERT INTO stall_attributions (victim_pod, victim_namespace, offender_pod, \
                 offender_namespace, stall_us, blame_score, timestamp) \
                 VALUES ('v', 'ns', 'o', 'ns2', 1, 1.0, ?)",
            )
            .bind(i)
            .execute(&legacy)
            .await
            .unwrap();
        }
        sqlx::query("DELETE FROM stall_attributions")
            .execute(&legacy)
            .await
            .unwrap();
        legacy.close().await;

        let store = IncidentStore::new(&db_path).await.unwrap();
        assert_eq!(victim_pod_notnull(&store.pool).await, 0);
        let id = store
            .insert_stall_attribution(&blame("o", 1))
            .await
            .unwrap();
        assert_eq!(id, 4);
    }

    /// Insert raw identity columns: (victim pod, ns, kind, root, name,
    /// offender pod, ns, kind, root, name).
    type Side = (
        Option<&'static str>,
        Option<&'static str>,
        Option<&'static str>,
        Option<&'static str>,
        Option<&'static str>,
    );

    async fn insert_identity(
        pool: &SqlitePool,
        (v0, v1, v2, v3, v4): Side,
        (o0, o1, o2, o3, o4): Side,
    ) -> Result<i64, sqlx::Error> {
        sqlx::query(
            "INSERT INTO stall_attributions (victim_pod, victim_namespace, victim_workload_kind, \
             victim_workload_root, victim_workload_name, offender_pod, offender_namespace, \
             offender_workload_kind, offender_workload_root, offender_workload_name, \
             stall_us, blame_score, timestamp, attributed_stall_us, event_id) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 900, 0.9, 1700000000, 500, 'evt-w')",
        )
        .bind(v0)
        .bind(v1)
        .bind(v2)
        .bind(v3)
        .bind(v4)
        .bind(o0)
        .bind(o1)
        .bind(o2)
        .bind(o3)
        .bind(o4)
        .execute(pool)
        .await
        .map(|r| r.last_insert_rowid())
    }

    const LEAF: &str = "agentd-exe_9f3a0c1d2e4b5a6978f0e1d2c3b4a596";

    #[tokio::test]
    async fn workload_checks_allow_one_identity_per_side() {
        let dir = tempfile::tempdir().unwrap();
        let store = IncidentStore::new(dir.path().join("incidents.db"))
            .await
            .unwrap();
        let pod_v: Side = (Some("v"), Some("ns"), None, None, None);
        let pod_o: Side = (Some("o"), Some("ns2"), None, None, None);
        let wl_v: Side = (None, None, Some("cgroup"), Some("sandboxes"), Some(LEAF));
        let host_o: Side = (None, None, Some("host"), None, None);
        for (v, o) in [
            (pod_v, pod_o),
            (wl_v, host_o),
            (wl_v, wl_v),
            (pod_v, host_o),
            (wl_v, pod_o),
        ] {
            insert_identity(&store.pool, v, o)
                .await
                .expect("legal identity");
        }
        let refused: [(&str, Side, Side); 12] = [
            (
                "victim pod and workload",
                (
                    Some("v"),
                    Some("ns"),
                    Some("cgroup"),
                    Some("sandboxes"),
                    Some(LEAF),
                ),
                pod_o,
            ),
            ("victim neither", (None, None, None, None, None), pod_o),
            ("victim host", (None, None, Some("host"), None, None), pod_o),
            (
                "victim cgroup without kind",
                (None, None, None, Some("sandboxes"), Some(LEAF)),
                pod_o,
            ),
            (
                "victim cgroup without name",
                (None, None, Some("cgroup"), Some("sandboxes"), None),
                pod_o,
            ),
            (
                "victim half a pod",
                (Some("v"), None, None, None, None),
                pod_o,
            ),
            (
                "offender host with a root",
                wl_v,
                (None, None, Some("host"), Some("sandboxes"), None),
            ),
            (
                "offender host with a name",
                wl_v,
                (None, None, Some("host"), None, Some(LEAF)),
            ),
            (
                "offender cgroup without root",
                wl_v,
                (None, None, Some("cgroup"), None, Some(LEAF)),
            ),
            (
                "offender unknown kind",
                wl_v,
                (None, None, Some("pod"), Some("sandboxes"), Some(LEAF)),
            ),
            (
                "offender pod and host",
                wl_v,
                (Some("o"), Some("ns2"), Some("host"), None, None),
            ),
            ("offender neither", wl_v, (None, None, None, None, None)),
        ];
        for (why, v, o) in refused {
            let err = insert_identity(&store.pool, v, o).await.expect_err(why);
            assert!(
                err.to_string().contains("CHECK constraint failed"),
                "{why}: expected a CHECK violation, got {err}"
            );
        }
    }

    #[tokio::test]
    async fn attribution_query_skips_workload_offenders() {
        let dir = tempfile::tempdir().unwrap();
        let store = IncidentStore::new(dir.path().join("incidents.db"))
            .await
            .unwrap();
        store
            .insert_stall_attribution(&blame("etl", 1_700_000_000))
            .await
            .unwrap();
        insert_identity(
            &store.pool,
            (Some("v"), Some("ns"), None, None, None),
            (None, None, Some("host"), None, None),
        )
        .await
        .unwrap();
        let (rows, watermark) = store
            .query_attributions_filtered("v", "ns", 1_699_999_999, 1_700_000_001, None, None)
            .await
            .expect("a NULL offender pod must not fail the query");
        assert_eq!(watermark, 2);
        let offenders: Vec<&str> = rows.iter().map(|r| r.offender_pod.as_str()).collect();
        assert_eq!(offenders, ["etl"]);
    }

    #[tokio::test]
    async fn workload_attributions_round_trip_through_insert_and_export() {
        use crate::workload::WorkloadIdentity;
        let dir = tempfile::tempdir().unwrap();
        let store = IncidentStore::new(dir.path().join("incidents.db"))
            .await
            .unwrap();
        let leaf = |hex: char| WorkloadIdentity::Cgroup {
            root: "a/b".into(),
            name: format!("agentd-exe_{}", hex.to_string().repeat(32)),
        };
        let workload = |offender: WorkloadIdentity| {
            let mut attr = blame("", 1_700_000_000);
            attr.victim_pod.clear();
            attr.victim_namespace.clear();
            attr.offender_namespace.clear();
            attr.victim_workload = Some(leaf('a'));
            attr.offender_workload = Some(offender);
            attr
        };
        store
            .insert_stall_attribution(&blame("etl", 1_700_000_000))
            .await
            .unwrap();
        store
            .insert_stall_attribution(&workload(WorkloadIdentity::Host))
            .await
            .expect("a host offender row satisfies the CHECK constraints");
        store
            .insert_stall_attribution(&workload(leaf('b')))
            .await
            .expect("a cgroup offender row satisfies the CHECK constraints");

        let rows = store
            .export_attributions(0, 10)
            .await
            .expect("NULL pod columns must not fail the export query");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].victim_pod, "v");
        assert_eq!(rows[0].attribution.offender_pod, "etl");
        assert_eq!(rows[0].victim_workload, None);
        assert_eq!(rows[0].offender_workload, None);
        for row in &rows[1..] {
            assert_eq!(row.victim_pod, "");
            assert_eq!(row.attribution.offender_pod, "");
            assert_eq!(row.victim_workload, Some(leaf('a')));
        }
        assert_eq!(rows[1].offender_workload, Some(WorkloadIdentity::Host));
        assert_eq!(rows[2].offender_workload, Some(leaf('b')));

        // The pod-victim API query sees only the pod row.
        let (api, _) = store
            .query_attributions_filtered("v", "ns", 1_699_999_999, 1_700_000_001, None, None)
            .await
            .unwrap();
        assert_eq!(api.len(), 1);
    }
}
