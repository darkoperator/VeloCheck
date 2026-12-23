//! Reads a Velociraptor log and summarizes what it says about the collection.

pub mod parse;

use std::io::{self, BufRead};
use std::sync::LazyLock;

use regex::Regex;

use crate::model::{Completion, LogFormat, LogReport};

/// A log must show a recognizable line within this many non-empty lines.
const DETECTION_LINES: u32 = 50;

static CONTAINER_HASH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^Container hash ([0-9a-fA-F]{64})\b").unwrap());
static OUTPUT_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^Output Prefix\s*:\s*(.+)$").unwrap());
static TEMP_FILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:switch to tempfile backing on|^tempfile: removed tempfile) (.+)$").unwrap()
});

/// Analyzes a log one line at a time. `embedded` marks the `log.json` found
/// inside a capture. Returns `None` if this is not a Velociraptor log.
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
    let mut unrecognized_lines = 0;
    let mut collection_completed = false;
    let mut buffer = Vec::new();

    while parse::read_line(&mut reader, &mut buffer)? {
        report.lines += 1;
        let text = String::from_utf8_lossy(&buffer);
        let text = text.trim_start_matches('\u{feff}').trim();
        if text.is_empty() {
            continue;
        }

        let line = parse::parse_line(text, embedded);
        format = format.or(line.format);
        if format.is_none() {
            unrecognized_lines += 1;
            if unrecognized_lines == DETECTION_LINES {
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
        report.last_message = Some(line.message);
    }

    let Some(format) = format else {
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
    Ok(Some(report))
}

/// Picks up the run settings and results that a message states.
fn note_facts(report: &mut LogReport, message: &str) {
    if let Some(found) = CONTAINER_HASH.captures(message) {
        report.container_hash = Some(found[1].to_string());
    }
    if let Some(found) = OUTPUT_PREFIX.captures(message) {
        report.output_prefix = Some(found[1].to_string());
    }
    if report.temp_dir.is_none()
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
