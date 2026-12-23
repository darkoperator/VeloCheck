//! Splits log input into lines and lines into time and message.

use std::io::{self, BufRead};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::model::LogFormat;

/// Longest line kept; the rest of a longer one is discarded.
const MAX_LINE: usize = 1 << 20;

static TEXT_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\[[A-Za-z]+\] (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))(?: (.*))?$",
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
    pub message: String,
}

/// Makes log text safe to print: logs are untrusted input.
pub fn clean(text: &str) -> String {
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
            time: Some(found[1].to_string()),
            message: tidy(found.get(2).map_or("", |message| message.as_str())),
        };
    }
    Line {
        format: None,
        time: None,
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
    record.get("level")?.as_str()?;
    let (message, format) = match record.get("msg").and_then(Value::as_str) {
        Some(message) => (message, LogFormat::JsonLines),
        None => (record.get("message")?.as_str()?, LogFormat::Embedded),
    };
    Some(Line {
        format: Some(if embedded {
            LogFormat::Embedded
        } else {
            format
        }),
        time: record.get("time").and_then(Value::as_str).map(tidy),
        message: tidy(message),
    })
}

fn tidy(text: &str) -> String {
    clean(text).trim().to_string()
}
