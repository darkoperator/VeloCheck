//! Splits log input into lines and lines into time and message.

use std::io::{self, BufRead};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::model::LogFormat;

/// Longest line kept; the rest of a longer one is discarded.
const MAX_LINE: usize = 1 << 20;

/// The start of a text log line; the message is what follows. Matching the
/// message too would be far slower.
static TEXT_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\[([A-Za-z]+)\] (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))(?: |$)",
    )
    .unwrap()
});

/// Terminal escape sequences and Velociraptor's color tags.
static MARKUP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\x1b\[[0-9;?]*[A-Za-z]|</>|</?(?:black|red|green|yellow|blue|magenta|cyan|white)>")
        .unwrap()
});

pub(super) struct Line {
    /// The format this line is evidence of; `None` for continuation lines and
    /// anything unrecognized.
    pub format: Option<LogFormat>,
    pub time: Option<String>,
    /// A `message`-keyed record with a time in epoch seconds, which only
    /// `log.json` writes, so it needs no marker.
    pub from_log_json: bool,
    /// Whether the line was logged at the ERROR level.
    pub error_level: bool,
    pub message: String,
}

/// Makes log text safe to print: logs are untrusted input.
pub fn clean(text: &str) -> String {
    // Most lines are plain ASCII with nothing to remove, and are just copied.
    if text.bytes().all(|b| matches!(b, b' '..=b'~') && b != b'<') {
        return text.to_string();
    }
    MARKUP
        .replace_all(text, "")
        .chars()
        .filter_map(|c| match c {
            '\t' | '\n' | '\r' => Some(' '),
            '\u{061c}' | '\u{200e}' | '\u{200f}' => None,
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => None,
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect()
}

/// Reads the next line into `line`, keeping at most `MAX_LINE` bytes of it.
/// Returns `false` at the end of the input.
pub(super) fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<bool> {
    line.clear();
    let mut read_any = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if available.is_empty() {
            return Ok(read_any);
        }
        read_any = true;
        let newline = available.iter().position(|&byte| byte == b'\n');
        let content = &available[..newline.unwrap_or(available.len())];
        let room = MAX_LINE - line.len();
        line.extend_from_slice(&content[..content.len().min(room)]);
        let used = content.len() + usize::from(newline.is_some());
        reader.consume(used);
        if newline.is_some() {
            return Ok(true);
        }
    }
}

pub(super) fn parse_line(text: &str, embedded: bool) -> Line {
    if let Some(line) = parse_json(text, embedded) {
        return line;
    }
    if let Some(found) = TEXT_LINE.captures(text) {
        return Line {
            format: Some(LogFormat::Text),
            time: Some(found[2].to_string()),
            from_log_json: false,
            error_level: is_error(&found[1]),
            message: tidy(&text[found[0].len()..]),
        };
    }
    Line {
        format: None,
        time: None,
        from_log_json: false,
        error_level: false,
        message: tidy(text),
    }
}

/// A JSON log record has a `level` and a `msg` or `message`. Only `log.json`
/// uses `message`, even when it has been extracted from its zip.
fn parse_json(text: &str, embedded: bool) -> Option<Line> {
    if !text.starts_with('{') {
        return None;
    }
    let record: Value = serde_json::from_str(text).ok()?;
    let level = record.get("level")?.as_str()?;
    let (message, format) = match record.get("msg").and_then(Value::as_str) {
        Some(message) => (message, LogFormat::JsonLines),
        None => (record.get("message")?.as_str()?, LogFormat::Embedded),
    };
    let epoch = ["client_time", "_ts"]
        .iter()
        .find_map(|key| utc_from_epoch(record.get(key)?.as_i64()?));
    Some(Line {
        format: Some(if embedded {
            LogFormat::Embedded
        } else {
            format
        }),
        from_log_json: format == LogFormat::Embedded && epoch.is_some(),
        time: record
            .get("time")
            .and_then(Value::as_str)
            .map(tidy)
            .or(epoch),
        error_level: is_error(level),
        message: tidy(message),
    })
}

fn is_error(level: &str) -> bool {
    level.eq_ignore_ascii_case("error")
}

/// Formats epoch seconds as `2026-01-01T00:00:00Z`, for years 1970 to 9999.
fn utc_from_epoch(seconds: i64) -> Option<String> {
    if !(0..=253_402_300_799).contains(&seconds) {
        return None;
    }
    let (days, time) = (seconds / 86_400, seconds % 86_400);
    // Howard Hinnant's `civil_from_days`: count in 400-year eras of years that
    // start on 1 March, so that the leap day falls last.
    let days = days + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = (march_month + 2) % 12 + 1;
    let year = era * 400 + year_of_era + i64::from(month <= 2);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        time / 3600,
        time / 60 % 60,
        time % 60
    ))
}

fn tidy(text: &str) -> String {
    clean(text).trim().to_string()
}
