//! `linnix explain <incident-id>` — what was concluded about an incident, and
//! on what evidence.
//!
//! The daemon renders the investigation; this command prints it. That split is
//! deliberate and is the same rule the grounding itself follows: every cited
//! fact is resolved through the daemon's own wording, so a client cannot
//! restate a fact while appearing to quote it. A CLI that formatted the
//! hypotheses itself would be free to drift from what was stored.

use colored::*;
use reqwest::Client;
use serde::Deserialize;
use std::error::Error;

#[derive(Deserialize, Debug)]
pub struct IncidentView {
    pub timestamp: i64,
    pub event_type: String,
    pub action: String,
    pub target_name: Option<String>,
    pub target_pid: Option<i64>,
    pub psi_cpu: f32,
    pub cpu_percent: f32,
    /// The daemon's rendering.
    ///
    /// Three states that have to stay distinct: a string is the rendering; an
    /// explicit `null` means this daemon tried and could not read the stored
    /// record; an **absent** key means the daemon predates this field.
    ///
    /// A double option because serde collapses an explicit `null` to `None`
    /// exactly as it does a missing key — `Option<T>` of any inner type cannot
    /// express this, which is how a real unreadable record got reported as a
    /// version skew. Outer `None` is "key absent"; `Some(None)` is "null".
    #[serde(default, deserialize_with = "deserialize_present")]
    pub investigation_rendered: Option<Option<String>>,
    /// The stored investigation itself. Present-but-unrendered means the
    /// daemon kept the row and could not read it — a different situation from
    /// there being no investigation at all, and one the operator has to be
    /// told about rather than shown a plausible wrong explanation.
    pub investigation: Option<serde_json::Value>,
    /// The model's reply verbatim. Kept even when nothing grounded, which is
    /// the only way to tell a broken endpoint from a model that answers badly.
    pub llm_analysis: Option<String>,
    /// The trigger context the daemon stored with the incident — for
    /// `cgroup_pressure` rows this is where the verdict and the stall numbers
    /// live. Rendered under "Recorded measurements" when no investigation
    /// exists to interpret it.
    pub system_snapshot: Option<String>,
    pub psi_after: Option<f32>,
    pub recovery_time_ms: Option<i64>,
}

/// "<what> query failed: <status>[: <server message>]", the message
/// stripped of terminal controls because it is printed as-is.
pub(crate) fn query_failed(
    what: &str,
    status: reqwest::StatusCode,
    detail: Option<&str>,
) -> String {
    match detail {
        Some(msg) => format!(
            "{what} query failed: {status}: {}",
            strip_terminal_controls(msg)
        ),
        None => format!("{what} query failed: {status}"),
    }
}

/// Keeps `null` distinguishable from a missing key.
///
/// Serde's own `Option` impl answers "was it null *or* absent" with one
/// `None`. Wrapping it means the outer layer records presence and the inner
/// one records the value, which is the only way to carry a three-state field
/// over JSON.
fn deserialize_present<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

impl IncidentView {
    /// Strips terminal controls from every string that arrived from the
    /// daemon, once, on the way in.
    ///
    /// Doing this per-field at the point of printing is what failed review:
    /// `investigation_rendered` was sanitized and `target_name` — which is
    /// `proc.comm`, chosen by whoever started the process — was not. Cleaning
    /// at the boundary means a field added later cannot reintroduce the hole,
    /// and it keeps the intended styling below safe, since that is applied
    /// after this runs rather than being stripped by it.
    pub(crate) fn sanitized(self) -> Self {
        Self {
            // Header fields are interpolated into single lines, so a break in
            // one forges a line: a process named "x\n  Afterwards: recovered"
            // would print a header row the daemon never wrote. Same reasoning
            // as the daemon's own renderer — layout is meaning.
            event_type: single_line(&self.event_type),
            action: single_line(&self.action),
            target_name: self.target_name.as_deref().map(single_line),
            // The one field whose newlines *are* the daemon's layout. Its
            // scalars were already flattened server-side before being placed
            // into that layout, so only escape sequences need removing here.
            investigation_rendered: self
                .investigation_rendered
                .map(|inner| inner.as_deref().map(strip_terminal_controls)),
            llm_analysis: self.llm_analysis.as_deref().map(single_line),
            // The renderer parses this as JSON and single-lines each value
            // before printing, so embedded newlines cannot forge layout;
            // stripping terminal controls here keeps every other consumer of
            // the raw field safe too.
            system_snapshot: self.system_snapshot.as_deref().map(strip_terminal_controls),
            ..self
        }
    }
}

/// Renders the incident. Returned rather than printed so tests can read it.
pub fn render(incident: &IncidentView, id: i64, color: bool) -> String {
    let heading = |s: &str| {
        if color {
            s.bold().to_string()
        } else {
            s.to_string()
        }
    };

    let mut out = format!(
        "{} #{} — {} at unix {}\n",
        heading("Incident:"),
        id,
        incident.event_type,
        incident.timestamp
    );

    let target = match (&incident.target_name, incident.target_pid) {
        (Some(name), Some(pid)) => format!("{name} ({pid})"),
        (Some(name), None) => name.clone(),
        (None, Some(pid)) => format!("pid {pid}"),
        (None, None) => "unknown target".to_string(),
    };
    out.push_str(&format!(
        "  Action:   {} on {}\n  At the time: CPU {:.1}%, CPU pressure {:.1}%\n",
        incident.action, target, incident.cpu_percent, incident.psi_cpu
    ));

    // The outcome, kept in the three states the daemon distinguishes: it
    // recovered, it was watched and did not, or nobody measured.
    match (incident.recovery_time_ms, incident.psi_after) {
        (Some(ms), Some(psi)) => out.push_str(&format!(
            "  Afterwards:  recovered after {:.1}s, pressure {:.1}%\n",
            ms as f64 / 1000.0,
            psi
        )),
        (None, Some(psi)) => out.push_str(&format!(
            "  Afterwards:  did not recover — pressure still {psi:.1}% when the watch ended\n"
        )),
        _ => out.push_str("  Afterwards:  not measured\n"),
    }

    out.push('\n');

    match incident
        .investigation_rendered
        .as_ref()
        .and_then(|inner| inner.as_deref())
    {
        Some(rendered) => {
            out.push_str(&format!("{}\n", heading("Investigation")));
            // Facts quote process names, which are attacker-controlled, and
            // hypothesis text comes from a model. Either can carry escape
            // sequences that rewrite what the terminal displays — including
            // overwriting the evidence above this line.
            out.push_str(rendered);
        }
        None => {
            // Four distinct situations, and telling an operator the wrong one
            // sends them to debug the wrong thing.
            //
            // An explicit null means this daemon tried and failed; an absent
            // key means it has no such field, which is a version skew rather
            // than a bad record.
            let daemon_tried = incident.investigation_rendered.is_some();

            out.push_str(match (&incident.investigation, &incident.llm_analysis) {
                (Some(_), _) if daemon_tried => {
                    "This incident has a stored investigation the daemon could not read: \
                     it is corrupt, or was written by a newer version. The raw record is \
                     still on the incident.\n"
                }
                (Some(_), _) => {
                    "This incident has a stored investigation, but this daemon is an older \
                     version that cannot render it. Upgrade cognitod, or read the raw \
                     record on the incident.\n"
                }
                // A reply is stored but no investigation is. Two things
                // produce that and the daemon cannot currently tell them
                // apart: a modern reply that failed to parse, or an incident
                // analysed before grounded investigations existed, where prose
                // was all that was ever stored.
                //
                // Not a grounding failure either way — a reply that parses and
                // has every hypothesis discarded is still stored, and renders
                // its own "no grounded hypothesis" message above.
                //
                // The wording therefore states what is known and offers both
                // readings rather than accusing a legacy record of being
                // malformed. Persisting `AnalysisOutcome::parse_error` would
                // make this precise; see the follow-up issue.
                (None, Some(_)) => {
                    "The model replied, but no investigation was stored. Either the reply \
                     could not be parsed into one, or this incident predates grounded \
                     investigations. The raw reply is on the incident.\n"
                }
                (None, None) => "No analysis has run for this incident.\n",
            });
            // With no investigation to interpret it, the stored trigger
            // context is the evidence. Rendered mechanically as key/value
            // pairs — the daemon's own stored data, not a restatement — so a
            // `cgroup_pressure` incident's verdict and stall numbers are
            // visible without requesting raw JSON.
            if let Some(snapshot) = incident.system_snapshot.as_deref() {
                render_snapshot_measurements(snapshot, &mut out);
            }
        }
    }

    out
}

/// Renders a stored `system_snapshot` as flat `key: value` lines, one nesting
/// level deep. Arrays and nulls are skipped: they carry structure, not
/// measurements, and the raw record stays one `detail=raw` call away.
fn render_snapshot_measurements(snapshot: &str, out: &mut String) {
    let Ok(serde_json::Value::Object(fields)) = serde_json::from_str::<serde_json::Value>(snapshot)
    else {
        return;
    };
    let mut lines = Vec::new();
    let mut scalar = |prefix: String, value: &serde_json::Value| {
        let text = match value {
            serde_json::Value::String(s) => single_line(s),
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Bool(b) => b.to_string(),
            _ => return,
        };
        lines.push(format!("{}: {text}", single_line(&prefix)));
    };
    for (key, value) in &fields {
        match value {
            serde_json::Value::Object(inner) => {
                for (inner_key, inner_value) in inner {
                    scalar(format!("{key}.{inner_key}"), inner_value);
                }
            }
            _ => scalar(key.clone(), value),
        }
    }
    if lines.is_empty() {
        return;
    }
    out.push_str("  Recorded measurements:\n");
    for line in lines {
        out.push_str(&format!("    {line}\n"));
    }
}

/// Flattens a value onto one line, so it cannot forge the layout around it.
///
/// For every field printed inside a single line. Breaks become their escaped
/// spelling rather than vanishing: a process name that tried to fake a header
/// row is worth seeing as an attempt.
fn single_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Removes control characters that a terminal would act on rather than print.
///
/// Newline and tab are kept because the daemon's rendering uses them for
/// layout. Everything else in the C0 range, plus DEL, is dropped — ESC is the
/// entry point for ANSI and OSC sequences, so removing it disarms the whole
/// family without needing to parse it. The wording itself is untouched, which
/// matters: this text is evidence, and rewriting it would defeat the point of
/// resolving citations through the daemon.
fn strip_terminal_controls(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\n' || *c == '\t' || (!c.is_control()))
        .collect()
}

pub async fn run_explain(
    client: &Client,
    base: &str,
    id: i64,
    color: bool,
) -> Result<(), Box<dyn Error>> {
    let resp = client
        .get(format!("{}/incidents/{}", base.trim_end_matches('/'), id))
        .send()
        .await?;

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(format!("no incident #{id}").into());
    }
    if resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return Err("cognitod has no incident store configured".into());
    }
    if !resp.status().is_success() {
        // A fleet hub explains its refusals ("exported by an agent that does
        // not send its trigger readings; upgrade the agent..."); a bare
        // status code would hide the one thing the operator can act on.
        let status = resp.status();
        let detail = crate::mcp::error_message(&resp.text().await.unwrap_or_default());
        return Err(query_failed("incident", status, detail.as_deref()).into());
    }

    let incident: IncidentView = resp.json().await?;
    print!("{}", render(&incident.sanitized(), id, color));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_failure_carries_the_server_message_without_terminal_controls() {
        let status = reqwest::StatusCode::UNPROCESSABLE_ENTITY;
        let msg = query_failed("incident", status, Some("upgrade the agent\x1b[2J\x1b[H"));
        assert!(
            msg.contains("422 Unprocessable Entity: upgrade the agent"),
            "{msg}"
        );
        assert!(!msg.contains('\x1b'), "{msg:?}");
        assert_eq!(
            query_failed("incident", status, None),
            "incident query failed: 422 Unprocessable Entity"
        );
    }

    fn incident() -> IncidentView {
        IncidentView {
            timestamp: 1_732_242_135,
            event_type: "circuit_breaker_cpu".to_string(),
            action: "auto_kill".to_string(),
            target_name: Some("aggressive-stress.sh".to_string()),
            target_pid: Some(472_693),
            psi_cpu: 75.2,
            cpu_percent: 96.3,
            investigation_rendered: None,
            investigation: None,
            llm_analysis: None,
            system_snapshot: None,
            psi_after: None,
            recovery_time_ms: None,
        }
    }

    #[test]
    fn the_daemons_rendering_is_printed_verbatim() {
        let mut view = incident();
        view.investigation_rendered = Some(Some(
            "1. [cpu_spin] A runaway loop\n   supports:    CPU usage was 96.3%\n".to_string(),
        ));

        let out = render(&view, 7, false);
        assert!(out.contains("1. [cpu_spin] A runaway loop"), "{out}");
        assert!(out.contains("supports:    CPU usage was 96.3%"), "{out}");
    }

    #[test]
    fn an_unparseable_reply_is_named_as_such_not_as_a_grounding_failure() {
        // A reply whose hypotheses are all discarded still parses, so it is
        // stored and renders its own "no grounded hypothesis" message. A
        // stored reply with no investigation means the opposite: the response
        // could not be parsed. Telling an operator their model produced
        // uncheckable evidence would send them to debug its reasoning when the
        // problem is its output format.
        let mut answered = incident();
        answered.llm_analysis = Some("I think the CPU was busy.".to_string());

        let out = render(&answered, 7, false);
        assert!(out.contains("no investigation was stored"), "{out}");
        assert!(
            !out.contains("nothing it claimed could be checked"),
            "this is not a grounding failure: {out}"
        );
        // An incident analysed before grounding existed lands in this same
        // state legitimately, so the wording must not call it malformed.
        assert!(
            out.contains("predates grounded investigations"),
            "a legacy analysis must not be accused of being malformed: {out}"
        );

        let never = incident();
        let out = render(&never, 7, false);
        assert!(out.contains("No analysis has run"), "{out}");
    }

    /// The genuine grounding failure travels the other path: it is stored, so
    /// it arrives as a rendering rather than as an absence.
    #[test]
    fn a_grounding_failure_arrives_as_the_daemons_own_rendering() {
        let mut view = incident();
        view.llm_analysis = Some("valid but unsupported".to_string());
        view.investigation = Some(serde_json::json!({"schema_version": 1, "hypotheses": []}));
        view.investigation_rendered = Some(Some(
            "No grounded hypothesis for this incident.\n1 hypothesis discarded: cited unknown facts.\n"
                .to_string(),
        ));

        let out = render(&view.sanitized(), 7, false);
        assert!(out.contains("No grounded hypothesis"), "{out}");
        assert!(
            !out.contains("could not be parsed"),
            "a stored investigation is not a parse failure: {out}"
        );
    }

    /// The three states, taken through actual deserialization.
    ///
    /// The previous version of this contract was tested by building the struct
    /// by hand, which is exactly why it passed while being broken: serde
    /// collapses an explicit `null` into `None` just as it does a missing key,
    /// and a hand-built value never exercises that.
    #[test]
    fn the_wire_format_carries_all_three_states() {
        let base =
            r#""timestamp":1,"event_type":"cb","action":"kill","psi_cpu":1.0,"cpu_percent":1.0"#;

        let rendered: IncidentView =
            serde_json::from_str(&format!(r#"{{{base},"investigation_rendered":"text"}}"#))
                .unwrap();
        assert_eq!(
            rendered.investigation_rendered,
            Some(Some("text".to_string())),
            "a string is the rendering"
        );

        let unreadable: IncidentView =
            serde_json::from_str(&format!(r#"{{{base},"investigation_rendered":null}}"#)).unwrap();
        assert_eq!(
            unreadable.investigation_rendered,
            Some(None),
            "an explicit null means the daemon tried and could not"
        );

        let older: IncidentView = serde_json::from_str(&format!(r#"{{{base}}}"#)).unwrap();
        assert_eq!(
            older.investigation_rendered, None,
            "an absent key means the daemon predates the field"
        );
    }

    /// And the diagnosis that depends on it, driven from JSON rather than from
    /// a struct literal.
    #[test]
    fn an_unreadable_record_from_the_wire_is_not_called_a_version_skew() {
        let json = r#"{"timestamp":1,"event_type":"cb","action":"kill","psi_cpu":1.0,
            "cpu_percent":1.0,"llm_analysis":"prose",
            "investigation":{"schema_version":99},"investigation_rendered":null}"#;

        let view: IncidentView = serde_json::from_str(json).unwrap();
        let out = render(&view.sanitized(), 7, false);

        assert!(out.contains("could not read"), "{out}");
        assert!(
            !out.contains("older version"),
            "an explicit null is this daemon failing, not an old one: {out}"
        );
    }

    #[test]
    fn an_older_daemon_is_not_reported_as_a_corrupt_record() {
        // The previous daemon returns the investigation as a JSON string and
        // has no `investigation_rendered` key at all. Telling an operator
        // mid-upgrade that their record is corrupt sends them to fix data that
        // is fine.
        let mut view = incident();
        view.llm_analysis = Some("some prose".to_string());
        view.investigation = Some(serde_json::json!("{\"schema_version\":1}"));
        view.investigation_rendered = None; // absent, not null

        let out = render(&view.sanitized(), 7, false);
        assert!(out.contains("older version that cannot render"), "{out}");
        assert!(
            !out.contains("could not read"),
            "a version skew is not a corrupt record: {out}"
        );
    }

    #[test]
    fn an_unreadable_investigation_is_not_reported_as_ungrounded() {
        // The daemon keeps the row and omits the rendering when it cannot
        // parse it. Reading only `llm_analysis` here would tell the operator
        // the model failed to ground, sending them to debug the reasoner when
        // the real problem is a corrupt or newer-version record.
        let mut view = incident();
        view.llm_analysis = Some("some prose".to_string());
        view.investigation = Some(serde_json::json!({"schema_version": 99}));
        // The daemon says "I tried and could not" with an explicit null, which
        // is what separates this from a daemon that has no such field.
        view.investigation_rendered = Some(None);

        let out = render(&view, 7, false);
        assert!(out.contains("could not read"), "{out}");
        assert!(
            !out.contains("No hypothesis survived grounding"),
            "an unreadable record must not be reported as a grounding failure: {out}"
        );
    }

    #[test]
    fn every_daemon_supplied_string_is_disarmed_not_just_the_evidence() {
        // `target_name` is `proc.comm`: whoever started the process chose it.
        // The header prints before the investigation, so an escape here can
        // clear the screen and rewrite everything that follows.
        let mut view = incident();
        view.target_name = Some("\u{1b}[2J\u{1b}[Hinnocent".to_string());
        view.event_type = "\u{1b}[31mcircuit_breaker_cpu".to_string();
        view.action = "auto_kill\u{7}".to_string();
        view.llm_analysis = Some("prose\u{1b}[2J".to_string());

        let out = render(&view.sanitized(), 7, false);

        assert!(
            !out.contains('\u{1b}') && !out.contains('\u{7}'),
            "no daemon-supplied string may carry terminal controls: {out:?}"
        );
        // The names themselves survive — an operator still needs to read them.
        assert!(out.contains("innocent"), "{out}");
        assert!(out.contains("circuit_breaker_cpu"), "{out}");
        assert!(out.contains("auto_kill"), "{out}");
    }

    #[test]
    fn the_incident_id_cannot_carry_layout_at_all() {
        // The id is typed `i64` at the command line, so a value like
        // `7#\n  Afterwards: recovered` — which the daemon would still answer,
        // since a URL fragment is never sent — cannot reach this function.
        // This pins the type rather than a sanitizer: the class is impossible,
        // not escaped.
        let out = render(&incident().sanitized(), 7, false);
        assert!(out.contains("Incident: #7 "), "{out}");

        let forged: Vec<&str> = out
            .lines()
            .filter(|l| l.trim_start().starts_with("Afterwards:"))
            .collect();
        assert_eq!(forged.len(), 1, "one outcome row only: {out}");
    }

    #[test]
    fn a_process_name_cannot_forge_a_header_row() {
        // Removing escapes is not enough: a bare newline in `proc.comm` splits
        // the Action line and the second half reads as a header the daemon
        // wrote. The outcome row is the tempting target — "recovered" is the
        // most useful lie available.
        let mut view = incident();
        view.target_name = Some("innocent\n  Afterwards:  recovered after 0.1s".to_string());

        let out = render(&view.sanitized(), 7, false);

        let forged: Vec<&str> = out
            .lines()
            .filter(|l| l.trim_start().starts_with("Afterwards:"))
            .collect();
        assert_eq!(
            forged.len(),
            1,
            "only the daemon's own outcome row may appear: {out}"
        );
        assert!(
            forged[0].contains("not measured"),
            "the surviving row must be the real one: {out}"
        );
        // Still legible, with the attempt visible rather than trimmed away.
        assert!(out.contains("innocent\\n"), "{out}");
    }

    #[test]
    fn sanitizing_does_not_strip_the_cli_own_styling() {
        // `colored` disables itself when stdout is not a terminal, which it is
        // not under a test harness, so the override is what makes this assert
        // anything at all.
        colored::control::set_override(true);
        let out = render(&incident().sanitized(), 7, true);
        colored::control::unset_override();

        assert!(
            out.contains('\u{1b}'),
            "styling is applied after cleaning and must survive it"
        );
    }

    #[test]
    fn terminal_controls_in_evidence_are_disarmed() {
        let mut view = incident();
        // A process name is attacker-controlled and reaches the facts verbatim.
        view.investigation_rendered = Some(Some(
            "1. [cpu_spin] Runaway loop\n   supports:    process \u{1b}[2J\u{1b}[Hevil was busy\n"
                .to_string(),
        ));

        let out = render(&view.sanitized(), 7, false);
        assert!(
            !out.contains('\u{1b}'),
            "escape sequences must not reach the terminal: {out:?}"
        );
        // The wording survives — this is evidence, not decoration.
        assert!(out.contains("Runaway loop"), "{out}");
        assert!(out.contains("evil was busy"), "{out}");
        assert!(out.contains("supports:"), "{out}");
    }

    #[test]
    fn the_three_outcome_states_read_differently() {
        let mut recovered = incident();
        recovered.recovery_time_ms = Some(3_200);
        recovered.psi_after = Some(4.1);
        assert!(render(&recovered, 7, false).contains("recovered after 3.2s"));

        let mut stuck = incident();
        stuck.psi_after = Some(71.0);
        assert!(render(&stuck, 7, false).contains("did not recover"));

        // Never measured must not read as a finding.
        assert!(render(&incident(), 7, false).contains("not measured"));
    }

    #[test]
    fn snapshot_measurements_render_without_investigation() {
        let mut view = incident();
        view.event_type = "cgroup_pressure".to_string();
        view.target_name = Some("system.slice/nginx.service".to_string());
        view.target_pid = None;
        view.system_snapshot = Some(
            r#"{"cgroup":"system.slice/nginx.service","verdict":"CpuContended","cpu_stall_pct":87.3,"oom_kills":0,"evidence":{"verdict":"inferred","stall_percentages":"measured"}}"#
                .to_string(),
        );

        let out = render(&view, 12, false);
        assert!(out.contains("No analysis has run"), "{out}");
        assert!(out.contains("Recorded measurements:"), "{out}");
        assert!(out.contains("verdict: CpuContended"), "{out}");
        assert!(out.contains("cpu_stall_pct: 87.3"), "{out}");
        assert!(out.contains("evidence.verdict: inferred"), "{out}");
    }

    #[test]
    fn snapshot_values_cannot_forge_layout() {
        // A hostile value smuggling a newline must not become its own line:
        // layout is meaning, and the renderer's own header rows are the
        // prize. Matches the guarantee `sanitized` documents for the other
        // fields.
        let mut view = incident();
        view.system_snapshot = Some(r#"{"cgroup":"evil\n  Afterwards: recovered"}"#.to_string());

        let out = render(&view.sanitized(), 12, false);
        assert!(
            !out.lines().any(|line| line == "  Afterwards: recovered"),
            "{out}"
        );
        assert!(
            out.contains(r"cgroup: evil\n  Afterwards: recovered"),
            "{out}"
        );
    }

    #[test]
    fn no_snapshot_means_no_measurements_section() {
        let out = render(&incident(), 7, false);
        assert!(!out.contains("Recorded measurements:"), "{out}");
    }
}
