//! Reads a Velociraptor log and summarizes what it says about the collection.

pub mod parse;
pub mod rules;

use std::io::{self, BufRead};
use std::sync::LazyLock;

use regex::Regex;

use crate::model::{Completion, LogFormat, LogReport};

/// A log must identify itself within this many non-empty lines.
const DETECTION_LINES: u32 = 50;

/// Text, in lower case, that tells a Velociraptor log from another program's
/// log with the same line shape.
const MARKERS: [&str; 5] = [
    "velociraptor",
    "loaded embedded config",
    "autoexec with parameters",
    "org manager",
    "root org",
];

static CONTAINER_HASH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^Container hash ([0-9a-fA-F]{64})\b").unwrap());
static OUTPUT_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^Output Prefix\s*:\s*(.+)$").unwrap());
static TEMP_FILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:switch to tempfile backing on|^tempfile: removed tempfile) (.+)$").unwrap()
});

/// Analyzes a log one line at a time. `embedded` marks the `log.json` found
/// inside a capture, which needs no marker. Returns `None` if this is not a Velociraptor log.
pub fn analyze(mut reader: impl BufRead, embedded: bool) -> io::Result<Option<LogReport>> {
    let mut report = LogReport {
        format: LogFormat::Text,
        completion: Completion::Unknown,
        container_hash: None,
        output_prefix: None,
        temp_dir: None,
        started: None,
        ended: None,
        last_message: None,
        lines: 0,
        out_of_space: false,
        findings: Vec::new(),
    };
    let mut format = None;
    let mut identified = false;
    let mut detection_lines = 0;
    let mut collection_completed = false;
    let mut buffer = Vec::new();
    let mut findings = rules::Findings::default();

    while parse::read_line(&mut reader, &mut buffer)? {
        report.lines += 1;
        let text = String::from_utf8_lossy(&buffer);
        let text = text.trim_start_matches('\u{feff}').trim();
        if text.is_empty() {
            continue;
        }

        let line = parse::parse_line(text, embedded);
        format = format.or(line.format);
        if detection_lines < DETECTION_LINES {
            detection_lines += 1;
            identified |= embedded || line.from_log_json || has_marker(text);
            if detection_lines == DETECTION_LINES && !(identified && format.is_some()) {
                return Ok(None);
            }
        }

        if let Some(time) = line.time {
            report.started.get_or_insert_with(|| time.clone());
            report.ended = Some(time);
        }
        if line.message.is_empty() {
            continue;
        }
        collection_completed |= line.message.starts_with("Collection completed in ");
        note_facts(&mut report, &line.message);
        findings.add(&line.message, line.error_level);
        report.last_message = Some(line.message);
    }

    let Some(format) = format.filter(|_| identified) else {
        return Ok(None);
    };
    report.format = format;
    let hashed = report.container_hash.is_some();
    report.completion = match format {
        LogFormat::Embedded => Completion::Unknown,
        LogFormat::Text if hashed => Completion::Complete,
        LogFormat::JsonLines if hashed || collection_completed => Completion::Complete,
        LogFormat::Text | LogFormat::JsonLines => Completion::StoppedEarly,
    };
    report.findings = findings.into_sorted();
    report.out_of_space = report.findings.iter().any(|f| f.code == "out-of-space");
    Ok(Some(report))
}

fn has_marker(text: &str) -> bool {
    let text = text.to_lowercase();
    MARKERS.iter().any(|marker| text.contains(marker))
}

/// Picks up the run settings and results that a message states.
fn note_facts(report: &mut LogReport, message: &str) {
    if let Some(found) = CONTAINER_HASH.captures(message) {
        report.container_hash = Some(found[1].to_string());
    }
    if let Some(found) = OUTPUT_PREFIX.captures(message) {
        report.output_prefix = Some(found[1].to_string());
    }
    // A collected file's name can hold the switch message, so of the progress
    // lines only Velociraptor's own tempfile removal is trusted.
    if report.temp_dir.is_none()
        && (!rules::is_progress(message) || message.starts_with("tempfile: removed"))
        && let Some(found) = TEMP_FILE.captures(message)
    {
        report.temp_dir = windows_parent(&found[1]);
    }
}

/// The folder of a Windows path. `std::path` does not split on `\` elsewhere.
fn windows_parent(path: &str) -> Option<String> {
    let (parent, _file) = path.rsplit_once(['\\', '/'])?;
    if parent.ends_with(':') {
        // `E:` alone means the current folder on E:, not its root.
        Some(format!(r"{parent}\"))
    } else {
        Some(parent.to_string())
    }
}
