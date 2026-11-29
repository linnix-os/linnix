//! `linnix investigate` — who slowed this pod down, and what is the evidence.
//!
//! Reads the stall attributions cognitod already persists and turns the raw
//! per-window rows into one ranked answer per offender. The daemon decides
//! *whether* a neighbour is to blame; this command only aggregates and
//! presents that conclusion, so it deliberately holds no scoring logic of its
//! own.
//!
//! What it reports is *contention attribution*, not proven causality: the
//! evidence says these workloads contended over a resource while the victim
//! stalled. Confirming a fix means changing something and watching the stall
//! fall, which is a separate step.

use colored::*;
use reqwest::Client;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::error::Error;

/// One stored attribution row: a single offender's share of one victim stall
/// window, as served by cognitod's `/attribution`.
#[derive(Deserialize, Debug, Clone)]
pub struct Attribution {
    pub offender_pod: String,
    pub offender_namespace: String,
    /// The victim's *total* stall for this window. The same value repeats
    /// across every offender of one event, so summing it across rows
    /// double-counts.
    pub stall_us: u64,
    /// This offender's share of `stall_us`. `None` on rows written before the
    /// split existed, which is why share arithmetic has to skip them.
    pub attributed_stall_us: Option<u64>,
    pub timestamp: u64,
    pub cpu_share: f64,
    pub fork_count: u64,
    pub short_job_count: u64,
    /// Dominant signal, classified server-side.
    pub reason: Option<String>,
    /// The stall event this row belongs to. `None` on rows written before the
    /// daemon emitted one.
    pub event_id: Option<String>,
}

/// What identifies the stall event a row belongs to.
///
/// The daemon's id when there is one; otherwise `(timestamp, stall_us)`, which
/// is the best that can be inferred for rows written before ids existed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum EventKey {
    Id(String),
    Inferred(u64, u64),
}

impl Attribution {
    fn event_key(&self) -> EventKey {
        match &self.event_id {
            Some(id) => EventKey::Id(id.clone()),
            None => EventKey::Inferred(self.timestamp, self.stall_us),
        }
    }
}

#[derive(Deserialize, Debug)]
pub struct AttributionResponse {
    pub attributions: Vec<Attribution>,
    /// Query string that returns exactly these rows whenever it is opened.
    /// `None` against a daemon older than this field, which is why the report
    /// omits the line rather than printing a link that would 404.
    pub permalink: Option<String>,
}

/// An offender's aggregated contribution across every window in the query.
#[derive(Debug, Clone, PartialEq)]
pub struct OffenderSummary {
    pub namespace: String,
    pub pod: String,
    /// Summed `attributed_stall_us` across windows — the only stall field that
    /// is safe to add up.
    pub attributed_stall_us: u64,
    /// Fraction of all attributed stall in the window that landed on this
    /// offender. `None` when no row carried a split to divide.
    pub share: Option<f64>,
    /// Number of distinct detection windows this offender appears in.
    pub windows: usize,
    pub peak_cpu_share: f64,
    pub forks: u64,
    pub short_jobs: u64,
    /// Dominant signal from the window where this offender was blamed most.
    pub reason: Option<String>,
    /// Rows for this offender that carried no per-offender split. An offender
    /// with only these has a genuinely unknown share, which must not be
    /// rendered as zero.
    pub unsplit_rows: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Investigation {
    /// The victim's real stall: `stall_us` summed over *distinct* timestamps,
    /// since one window repeats its total on every offender row.
    pub victim_stall_us: u64,
    pub windows: usize,
    pub offenders: Vec<OffenderSummary>,
    /// Rows too old to carry a per-offender split. They still count as
    /// evidence of contention but cannot take part in the share arithmetic,
    /// so the report says so rather than quietly ranking on partial data.
    pub rows_without_split: usize,
}

/// Collapses per-window rows into one ranked entry per offender.
pub fn summarise(attributions: &[Attribution]) -> Investigation {
    // One event reports the same victim total on each of its offender rows, so
    // the rows of an event have to collapse to one figure.
    //
    // Rows now carry the event id the daemon minted, which settles this
    // exactly. The `(timestamp, stall_us)` fallback remains for rows written
    // before ids existed, and keeps its old limitation: timestamps have
    // one-second resolution and a victim's containers are scanned separately,
    // so two events identical in both fields still collapse. That is now a
    // property of old data rather than of the design.
    let mut victim_events: HashMap<EventKey, u64> = HashMap::new();
    for attr in attributions {
        victim_events.insert(attr.event_key(), attr.stall_us);
    }
    let victim_stall_us: u64 = victim_events.values().sum();

    let mut by_offender: HashMap<(String, String), OffenderSummary> = HashMap::new();
    let mut seen_windows: HashMap<(String, String), HashSet<EventKey>> = HashMap::new();
    // Tracks which window currently justifies each offender's reported reason,
    // so the reason shown is the one from its worst window rather than
    // whichever row happened to sort last.
    let mut reason_peak: HashMap<(String, String), u64> = HashMap::new();
    let mut rows_without_split = 0usize;

    for attr in attributions {
        let key = (attr.offender_namespace.clone(), attr.offender_pod.clone());
        let attributed = attr.attributed_stall_us.unwrap_or(0);
        if attr.attributed_stall_us.is_none() {
            rows_without_split += 1;
        }

        let entry = by_offender
            .entry(key.clone())
            .or_insert_with(|| OffenderSummary {
                namespace: attr.offender_namespace.clone(),
                pod: attr.offender_pod.clone(),
                attributed_stall_us: 0,
                share: None,
                windows: 0,
                peak_cpu_share: 0.0,
                forks: 0,
                short_jobs: 0,
                reason: None,
                unsplit_rows: 0,
            });

        if attr.attributed_stall_us.is_none() {
            entry.unsplit_rows += 1;
        }
        entry.attributed_stall_us += attributed;
        entry.peak_cpu_share = entry.peak_cpu_share.max(attr.cpu_share);
        entry.forks += attr.fork_count;
        entry.short_jobs += attr.short_job_count;

        let peak = reason_peak.entry(key.clone()).or_insert(0);
        if attr.reason.is_some() && (attributed >= *peak || entry.reason.is_none()) {
            *peak = attributed;
            entry.reason = attr.reason.clone();
        }

        seen_windows
            .entry(key)
            .or_default()
            .insert(attr.event_key());
    }

    for (key, windows) in seen_windows {
        if let Some(entry) = by_offender.get_mut(&key) {
            entry.windows = windows.len();
        }
    }

    let total_attributed: u64 = by_offender.values().map(|o| o.attributed_stall_us).sum();
    let mut offenders: Vec<OffenderSummary> = by_offender.into_values().collect();
    for offender in &mut offenders {
        // An offender whose every row predates the split contributed an
        // unknown amount, not zero. Rendering it as 0% would read as an
        // exoneration the data does not support.
        let share_is_knowable = total_attributed > 0
            && !(offender.attributed_stall_us == 0 && offender.unsplit_rows > 0);
        if share_is_knowable {
            offender.share = Some(offender.attributed_stall_us as f64 / total_attributed as f64);
        }
    }

    // Ties broken by name so repeated runs over the same window agree.
    offenders.sort_by(|a, b| {
        b.attributed_stall_us
            .cmp(&a.attributed_stall_us)
            .then_with(|| (&a.namespace, &a.pod).cmp(&(&b.namespace, &b.pod)))
    });

    Investigation {
        victim_stall_us,
        windows: victim_events.len(),
        offenders,
        rows_without_split,
    }
}

/// Parses `20m`, `1h`, `90s` into whole minutes, which is the unit
/// `/attribution` takes. Sub-minute windows round up rather than to zero.
pub fn parse_since_minutes(since: &str) -> Result<i64, String> {
    let since = since.trim();
    let (value, unit) = since.split_at(
        since
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(since.len()),
    );
    let value: i64 = value
        .parse()
        .map_err(|_| format!("invalid duration '{since}' (expected e.g. 20m, 1h, 90s)"))?;
    if value <= 0 {
        return Err(format!("duration '{since}' must be positive"));
    }

    let minutes = match unit {
        "s" => (value + 59) / 60,
        "m" | "" => value,
        "h" => value * 60,
        other => return Err(format!("unknown duration unit '{other}' (use s, m or h)")),
    };
    Ok(minutes.max(1))
}

fn format_stall(us: u64) -> String {
    let seconds = us as f64 / 1_000_000.0;
    if seconds >= 1.0 {
        format!("{seconds:.1}s")
    } else {
        format!("{}ms", us / 1_000)
    }
}

fn humanise_reason(reason: Option<&str>) -> &str {
    match reason {
        Some("noisy_neighbor") => "CPU noisy neighbour",
        Some("fork_storm") => "fork storm",
        Some("short_job_churn") => "short-job churn",
        Some(other) => other,
        None => "unclassified",
    }
}

/// The sentence this whole command exists to keep attached to its numbers.
/// Held in one place so no exit path can print the findings without it.
pub(crate) const CAUSALITY_CAVEAT: &str =
    "\nThis is contention attribution, not proven causality. To confirm, change \
     one thing — move the offender, or give it a CPU limit — and check whether \
     the victim's stall falls.\n";

/// Renders the investigation. Returns the report so tests can assert on it
/// without going through stdout.
pub fn render(
    investigation: &Investigation,
    namespace: &str,
    pod: &str,
    since: &str,
    color: bool,
    permalink: Option<&str>,
) -> String {
    let mut out = String::new();
    let heading = |s: &str| {
        if color {
            s.bold().to_string()
        } else {
            s.to_string()
        }
    };

    out.push_str(&format!(
        "{} {}/{} over the last {}\n\n",
        heading("Investigation:"),
        namespace,
        pod,
        since
    ));

    if investigation.offenders.is_empty() {
        out.push_str(
            "No contention attributed to any neighbour in this window.\n\n\
             The pod may still be slow — this only rules out other workloads on \
             the node as the cause. Look at the pod's own limits, throttling and \
             workload next.\n",
        );
        // The result that most strongly rules workloads out is exactly the
        // one that most needs the causality qualification attached.
        out.push_str(CAUSALITY_CAVEAT);
        // "Nothing was attributed here" is a finding worth citing too — it is
        // what rules the neighbours out, and it stops being reproducible the
        // moment the window slides.
        push_permalink(&mut out, &heading, permalink);
        return out;
    }

    out.push_str(&format!(
        "{} {}/{} lost {} to stalls across {} detection window{}.\n",
        heading("Victim:"),
        namespace,
        pod,
        format_stall(investigation.victim_stall_us),
        investigation.windows,
        if investigation.windows == 1 { "" } else { "s" }
    ));

    // Naming the denominator keeps the percentages below from reading as
    // shares of the victim's whole stall. They are shares of the part that
    // could be pinned on a neighbour, which is usually less.
    let total_attributed: u64 = investigation
        .offenders
        .iter()
        .map(|o| o.attributed_stall_us)
        .sum();
    out.push_str(&format!(
        "  {} of that is attributed to neighbours; the percentages below split \
         that figure.\n\n",
        format_stall(total_attributed)
    ));

    // An offender whose rows all predate per-offender splitting contributed an
    // unknown amount, not zero. One such offender is enough to make the whole
    // ordering unsound: it could outweigh every measured contender, so nothing
    // above it can be called the likely offender. Ranking a window that
    // contains one — whether it is the only kind present or sits alongside
    // measured rows — would be the same mistake as rendering an unknown share
    // as 0%, which this renderer already refuses to make, pointed the other
    // way.
    let (measured, unmeasured): (Vec<&OffenderSummary>, Vec<&OffenderSummary>) = investigation
        .offenders
        .iter()
        // share.is_some() alone isn't enough: an offender with both a split
        // row and an unsplit one has a knowable share for its split rows,
        // but the unsplit row could still hide more, so it must land in the
        // unmeasured group rather than be ranked as fully measured.
        .partition(|offender| offender.share.is_some() && offender.unsplit_rows == 0);

    if !unmeasured.is_empty() {
        if !measured.is_empty() {
            out.push_str(&format!("{}\n", heading("Measured contributors, ranked:")));
            for offender in &measured {
                out.push_str(&format!(
                    "  {}/{} — {:.0}% of attributed stall ({} across {} window{}, {})\n",
                    offender.namespace,
                    offender.pod,
                    offender.share.expect("partitioned on Some") * 100.0,
                    format_stall(offender.attributed_stall_us),
                    offender.windows,
                    if offender.windows == 1 { "" } else { "s" },
                    humanise_reason(offender.reason.as_deref()),
                ));
            }
            out.push('\n');
        }

        out.push_str(&format!(
            "{} their rows predate per-offender stall splitting, so their contribution is \
             unknown and may exceed any figure above.\n",
            heading("Unmeasured contenders:")
        ));
        for offender in &unmeasured {
            out.push_str(&format!(
                "  {}/{} — {}, blamed in {} window{}, peak CPU share {:.2}\n",
                offender.namespace,
                offender.pod,
                humanise_reason(offender.reason.as_deref()),
                offender.windows,
                if offender.windows == 1 { "" } else { "s" },
                offender.peak_cpu_share,
            ));
        }
        out.push_str(
            "\nNo single offender can be named while an unmeasured contender remains: it \
             cannot be ranked against the rest.\n",
        );
        // The count note the ranked path prints is deliberately omitted: every
        // unmeasured contender is named individually just above, which says
        // the same thing more precisely. The causality caveat is not omitted —
        // it is the most important sentence this command prints, and an early
        // return that dropped it would be a worse bug than the ranking.
        out.push_str(CAUSALITY_CAVEAT);
        push_permalink(&mut out, &heading, permalink);
        return out;
    }

    let (primary, rest) = investigation.offenders.split_first().expect("non-empty");
    let share = primary
        .share
        .map(|s| format!("{:.0}% of attributed stall", s * 100.0))
        .unwrap_or_else(|| "share unavailable".to_string());

    let offender_line = format!("{}/{}", primary.namespace, primary.pod);
    out.push_str(&format!(
        "{} {} — {}\n",
        heading("Likely offender:"),
        if color {
            offender_line.red().to_string()
        } else {
            offender_line
        },
        share
    ));
    out.push_str(&format!(
        "  Attributed stall: {} across {} window{}\n",
        format_stall(primary.attributed_stall_us),
        primary.windows,
        if primary.windows == 1 { "" } else { "s" }
    ));
    out.push_str(&format!(
        "  Dominant signal:  {}\n",
        humanise_reason(primary.reason.as_deref())
    ));
    out.push_str(&format!(
        "  Evidence:         peak CPU share {:.2}, {} forks, {} short jobs\n",
        primary.peak_cpu_share, primary.forks, primary.short_jobs
    ));

    if !rest.is_empty() {
        out.push_str(&format!("\n{}\n", heading("Also contributing:")));
        for offender in rest {
            match offender.share {
                Some(share) => out.push_str(&format!(
                    "  {}/{} — {:.0}% ({}, {})\n",
                    offender.namespace,
                    offender.pod,
                    share * 100.0,
                    format_stall(offender.attributed_stall_us),
                    humanise_reason(offender.reason.as_deref())
                )),
                None => out.push_str(&format!(
                    "  {}/{} — share unknown ({}, blamed in {} window{})\n",
                    offender.namespace,
                    offender.pod,
                    humanise_reason(offender.reason.as_deref()),
                    offender.windows,
                    if offender.windows == 1 { "" } else { "s" }
                )),
            }
        }
    }

    if investigation.rows_without_split > 0 {
        let (noun, verb) = if investigation.rows_without_split == 1 {
            ("attribution", "predates")
        } else {
            ("attributions", "predate")
        };
        out.push_str(&format!(
            "\nNote: {} {} {} per-offender stall splitting and {} excluded from the \
             percentages above.\n",
            investigation.rows_without_split,
            noun,
            verb,
            if investigation.rows_without_split == 1 {
                "is"
            } else {
                "are"
            }
        ));
    }

    out.push_str(CAUSALITY_CAVEAT);

    push_permalink(&mut out, &heading, permalink);

    out
}

/// Appends the shareable link, if the daemon supplied one.
///
/// Printed as the fixed window it resolved to rather than the `--since` the
/// user typed: pasting "the last 20 minutes" into a ticket describes a
/// different 20 minutes to everyone who opens it afterwards.
fn push_permalink(out: &mut String, heading: &dyn Fn(&str) -> String, permalink: Option<&str>) {
    if let Some(link) = permalink {
        out.push_str(&format!("\n{} {}\n", heading("Evidence link:"), link));
    }
}

pub async fn run_investigate(
    client: &Client,
    base: &str,
    target: &str,
    since: &str,
    color: bool,
) -> Result<(), Box<dyn Error>> {
    let (namespace, pod) = target
        .split_once('/')
        .ok_or_else(|| format!("expected NAMESPACE/POD, got '{target}'"))?;
    if namespace.is_empty() || pod.is_empty() {
        return Err(format!("expected NAMESPACE/POD, got '{target}'").into());
    }
    let window = parse_since_minutes(since)?;

    let resp = client
        .get(format!("{base}/attribution"))
        .query(&[
            ("pod", pod.to_string()),
            ("namespace", namespace.to_string()),
            ("window", window.to_string()),
        ])
        .send()
        .await?;

    if resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return Err(
            "cognitod has no incident store configured, so no attribution history exists".into(),
        );
    }
    if !resp.status().is_success() {
        // A fleet hub says which key it wanted ("this is an agent key...
        // reads need a reader key"); keep that, not just the status.
        let status = resp.status();
        let detail = crate::mcp::error_message(&resp.text().await.unwrap_or_default());
        return Err(crate::explain::query_failed("attribution", status, detail.as_deref()).into());
    }

    let body: AttributionResponse = resp.json().await?;
    let investigation = summarise(&body.attributions);

    // The daemon returns a path; a link is only pasteable with the host the
    // caller actually reached, which is the one thing the daemon cannot know.
    let permalink = body
        .permalink
        .as_ref()
        .map(|path| format!("{}{}", base.trim_end_matches('/'), path));

    print!(
        "{}",
        render(
            &investigation,
            namespace,
            pod,
            since,
            color,
            permalink.as_deref()
        )
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Legacy rows carry no per-offender split, so every offender sums to
    /// zero and the tie breaks on name. Presenting the alphabetical winner as
    /// the likely offender would be a ranking invented from sort order.
    #[test]
    fn offenders_with_no_comparable_split_are_not_ranked() {
        let rows = vec![
            Attribution {
                offender_pod: "zebra".into(),
                offender_namespace: "z".into(),
                stall_us: 1_000_000,
                attributed_stall_us: None,
                timestamp: 100,
                cpu_share: 0.9,
                fork_count: 9,
                short_job_count: 0,
                reason: Some("fork_storm".into()),
                event_id: Some("e1".into()),
            },
            Attribution {
                offender_pod: "aardvark".into(),
                offender_namespace: "a".into(),
                stall_us: 1_000_000,
                attributed_stall_us: None,
                timestamp: 100,
                cpu_share: 0.1,
                fork_count: 1,
                short_job_count: 0,
                reason: Some("noisy_neighbor".into()),
                event_id: Some("e1".into()),
            },
        ];

        let out = render(
            &summarise(&rows),
            "payments",
            "payment-api",
            "15m",
            false,
            None,
        );

        assert!(!out.contains("Likely offender"), "{out}");
        assert!(
            out.contains(
                "cannot be \\
             ranked"
            ) || out.contains("cannot be ranked"),
            "{out}"
        );
        assert!(
            out.contains("a/aardvark") && out.contains("z/zebra"),
            "{out}"
        );
    }

    fn attr(pod: &str, ts: u64, attributed: Option<u64>, stall: u64) -> Attribution {
        Attribution {
            offender_pod: pod.to_string(),
            offender_namespace: "media".to_string(),
            stall_us: stall,
            attributed_stall_us: attributed,
            timestamp: ts,
            cpu_share: 0.5,
            fork_count: 10,
            short_job_count: 5,
            reason: Some("noisy_neighbor".to_string()),
            // Legacy shape by default: these cases predate event ids, and
            // keeping them on the fallback path means it stays covered.
            event_id: None,
        }
    }

    /// The same row, tagged with the event the daemon minted for it.
    fn attr_in_event(
        pod: &str,
        ts: u64,
        attributed: Option<u64>,
        stall: u64,
        event: &str,
    ) -> Attribution {
        Attribution {
            event_id: Some(event.to_string()),
            ..attr(pod, ts, attributed, stall)
        }
    }

    /// The undercount the event id was added to remove.
    ///
    /// Two distinct stall events, same second, same stall figure — the
    /// `(timestamp, stall_us)` fallback cannot tell them apart and reports one
    /// event's worth of stall for two events' worth of damage. With ids the
    /// victim's real total is visible.
    #[test]
    fn two_events_identical_in_time_and_stall_no_longer_collapse() {
        let inferred = summarise(&[
            attr("resizer", 100, Some(600_000), 1_000_000),
            attr("etl", 100, Some(600_000), 1_000_000),
        ]);
        assert_eq!(
            inferred.victim_stall_us, 1_000_000,
            "without ids the two events are indistinguishable and collapse"
        );
        assert_eq!(inferred.windows, 1);

        let identified = summarise(&[
            attr_in_event("resizer", 100, Some(600_000), 1_000_000, "evt-a"),
            attr_in_event("etl", 100, Some(600_000), 1_000_000, "evt-b"),
        ]);
        assert_eq!(
            identified.victim_stall_us, 2_000_000,
            "with ids both events count, so the victim's real stall is reported"
        );
        assert_eq!(identified.windows, 2);
    }

    /// A window that spans the upgrade: some rows carry ids, older ones do not.
    /// Both grouping rules have to coexist without either swallowing the other.
    #[test]
    fn identified_and_legacy_rows_group_side_by_side() {
        let mixed = summarise(&[
            attr_in_event("resizer", 100, Some(600_000), 1_000_000, "evt-a"),
            attr("etl", 90, Some(400_000), 500_000),
        ]);

        assert_eq!(mixed.windows, 2, "each row describes a different event");
        assert_eq!(mixed.victim_stall_us, 1_500_000);
    }

    #[test]
    fn victim_stall_counts_each_window_once() {
        // Two offenders in one window: the window's total must not be doubled.
        let rows = vec![
            attr("resizer", 100, Some(600_000), 1_000_000),
            attr("etl", 100, Some(400_000), 1_000_000),
        ];
        let out = summarise(&rows);
        assert_eq!(out.victim_stall_us, 1_000_000);
        assert_eq!(out.windows, 1);
    }

    #[test]
    fn two_events_in_one_second_are_not_collapsed() {
        // Attribution timestamps have one-second resolution and a victim's
        // containers are scanned separately, so one pod can produce two events
        // within a second. Keying the victim's stall on the timestamp alone
        // drops one of them, and the attributed total then exceeds the victim
        // total it is supposed to be a share of. The store's own backfill
        // separates these events on (timestamp, stall_us) for this reason.
        let rows = vec![
            attr("resizer", 100, Some(500_000), 500_000),
            attr("etl", 100, Some(900_000), 900_000),
        ];
        let out = summarise(&rows);

        assert_eq!(out.victim_stall_us, 1_400_000);
        assert_eq!(out.windows, 2);

        let attributed: u64 = out.offenders.iter().map(|o| o.attributed_stall_us).sum();
        assert!(
            attributed <= out.victim_stall_us,
            "attributed {attributed} exceeds the victim's {} total",
            out.victim_stall_us
        );
    }

    #[test]
    fn offender_rows_aggregate_across_windows() {
        let rows = vec![
            attr("resizer", 100, Some(600_000), 1_000_000),
            attr("resizer", 200, Some(400_000), 800_000),
            attr("etl", 100, Some(400_000), 1_000_000),
        ];
        let out = summarise(&rows);
        assert_eq!(out.offenders.len(), 2);

        let top = &out.offenders[0];
        assert_eq!(top.pod, "resizer");
        assert_eq!(top.attributed_stall_us, 1_000_000);
        assert_eq!(top.windows, 2);
        // 1.0s of the 1.4s attributed overall.
        assert!((top.share.unwrap() - 1.0 / 1.4).abs() < 1e-9);
        assert_eq!(out.victim_stall_us, 1_800_000);
    }

    #[test]
    fn ranking_uses_summed_stall_not_row_order() {
        // A single large row outranks two smaller ones from a louder offender.
        let rows = vec![
            attr("chatty", 100, Some(100_000), 500_000),
            attr("chatty", 200, Some(100_000), 500_000),
            attr("heavy", 300, Some(900_000), 900_000),
        ];
        let out = summarise(&rows);
        assert_eq!(out.offenders[0].pod, "heavy");
        assert_eq!(out.offenders[1].pod, "chatty");
    }

    #[test]
    fn rows_without_split_are_reported_not_ranked() {
        let rows = vec![
            attr("legacy", 100, None, 500_000),
            attr("modern", 200, Some(300_000), 300_000),
        ];
        let out = summarise(&rows);
        assert_eq!(out.rows_without_split, 1);
        assert_eq!(out.offenders[0].pod, "modern");
        assert_eq!(out.offenders[0].share, Some(1.0));
        // The legacy row contributes no stall it cannot account for.
        assert_eq!(out.offenders[1].attributed_stall_us, 0);
    }

    #[test]
    fn an_unsplit_offender_reads_as_unknown_not_exonerated() {
        // Showing 0% for an offender we simply cannot measure would read as
        // clearing it, which the data does not support.
        let rows = vec![
            attr("modern", 100, Some(300_000), 300_000),
            attr("legacy", 200, None, 500_000),
        ];
        let out = summarise(&rows);
        let legacy = out.offenders.iter().find(|o| o.pod == "legacy").unwrap();
        assert_eq!(legacy.share, None);
        assert_eq!(legacy.unsplit_rows, 1);

        // Rendering changed here: an unmeasurable offender used to be listed
        // under "Also contributing", below a "Likely offender" chosen from the
        // measured ones. That ranking is unsound for exactly the reason this
        // test names — an offender we cannot measure may outweigh every one we
        // can — so the window is now split into measured and unmeasured
        // groups with no offender named. The assertion that matters is
        // unchanged: it is listed, and never as a percentage.
        let report = render(&out, "payments", "api", "20m", false, None);
        let legacy_line = report
            .lines()
            .find(|l| l.contains("media/legacy"))
            .expect("the unmeasurable offender is still listed");
        assert!(!legacy_line.contains('%'), "{report}");
        assert!(!report.contains("Likely offender"), "{report}");
        assert!(report.contains("may exceed any figure above"), "{report}");
        assert!(report.contains("media/modern"), "{report}");
        assert!(report.contains(CAUSALITY_CAVEAT.trim()), "{report}");
    }

    #[test]
    fn an_offender_with_both_split_and_unsplit_rows_stays_unmeasured() {
        // "modern" has one split row and one unsplit (legacy) row. Its share
        // is knowable (attributed_stall_us > 0), but part of its true
        // contribution is still unaccounted for -- the unsplit row could
        // carry any amount. Partitioning on share.is_some() would rank it
        // as fully measured and let it be named "Likely offender" with a
        // percentage that understates it.
        let rows = vec![
            attr("modern", 100, Some(300_000), 300_000),
            attr("modern", 200, None, 500_000),
        ];
        let out = summarise(&rows);
        let modern = out.offenders.iter().find(|o| o.pod == "modern").unwrap();
        assert_eq!(modern.unsplit_rows, 1);
        assert!(modern.share.is_some(), "share is knowable in isolation");

        let report = render(&out, "payments", "api", "20m", false, None);
        assert!(
            !report.contains("Likely offender"),
            "an offender with an unsplit row must not be ranked as fully measured: {report}"
        );
        assert!(report.contains("media/modern"), "{report}");
    }

    #[test]
    fn no_offenders_reports_absence_rather_than_accusing() {
        let out = summarise(&[]);
        assert!(out.offenders.is_empty());
        let report = render(&out, "payments", "api", "20m", false, None);
        assert!(report.contains("No contention attributed"));
        assert!(!report.contains("Likely offender"));
        // The window that most strongly rules a workload out is exactly the
        // one that most needs the causality qualification attached.
        assert!(report.contains(CAUSALITY_CAVEAT.trim()), "{report}");
    }

    #[test]
    fn report_names_top_offender_and_share() {
        let rows = vec![
            attr("resizer", 100, Some(700_000), 1_000_000),
            attr("etl", 100, Some(300_000), 1_000_000),
        ];
        let report = render(&summarise(&rows), "payments", "api", "20m", false, None);
        assert!(report.contains("media/resizer"));
        assert!(report.contains("70% of attributed stall"));
        assert!(report.contains("CPU noisy neighbour"));
        // The victim lost 1.0s, all of which was attributable here.
        assert!(report.contains("lost 1.0s to stalls"));
        assert!(report.contains("1.0s of that is attributed to neighbours"));
    }

    #[test]
    fn unattributed_stall_stays_visible() {
        // Only 400ms of a 1s stall could be pinned on a neighbour. Reporting
        // the offender at 100% without naming the denominator would read as
        // "this pod caused the whole second".
        let rows = vec![attr("resizer", 100, Some(400_000), 1_000_000)];
        let report = render(&summarise(&rows), "payments", "api", "20m", false, None);
        assert!(report.contains("lost 1.0s to stalls"));
        assert!(report.contains("400ms of that is attributed to neighbours"));
    }

    #[test]
    fn durations_parse_into_minutes() {
        assert_eq!(parse_since_minutes("20m").unwrap(), 20);
        assert_eq!(parse_since_minutes("1h").unwrap(), 60);
        assert_eq!(parse_since_minutes("30").unwrap(), 30);
        // Sub-minute windows round up rather than collapsing to zero.
        assert_eq!(parse_since_minutes("90s").unwrap(), 2);
        assert_eq!(parse_since_minutes("5s").unwrap(), 1);
        assert!(parse_since_minutes("0m").is_err());
        assert!(parse_since_minutes("abc").is_err());
        assert!(parse_since_minutes("10d").is_err());
    }
}
