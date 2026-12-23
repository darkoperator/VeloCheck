//! Types shared between the checks and the output.

use std::hash::{DefaultHasher, Hash, Hasher};

use serde::Serialize;

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Harmless,
    Info,
    Warning,
    Critical,
}

#[derive(Serialize, Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub code: &'static str,
    pub title: String,
    pub count: u64,
    /// Distinct, in the order found, and at most [`MAX_EXAMPLES`]. `count` is
    /// the total.
    pub examples: Vec<String>,
    /// Whether there were more distinct examples than are kept.
    pub examples_dropped: bool,
}

/// Most examples kept for a finding.
pub const MAX_EXAMPLES: usize = 100;
/// Longest example, in characters.
const MAX_EXAMPLE_LENGTH: usize = 300;

/// A finding whose occurrences are being counted.
pub(crate) struct Tally {
    pub finding: Finding,
    /// Hashes of the examples before they were cut: long ones can differ only
    /// after the part that is kept.
    known: Vec<u64>,
}

impl Tally {
    pub fn new(severity: Severity, code: &'static str, title: &str) -> Self {
        Self {
            finding: Finding {
                severity,
                code,
                title: title.to_string(),
                count: 0,
                examples: Vec::new(),
                examples_dropped: false,
            },
            known: Vec::new(),
        }
    }

    /// Counts an occurrence, and keeps the start of `text` as an example unless
    /// it is known already or there are enough.
    pub fn add(&mut self, text: &str) {
        self.finding.count += 1;
        // Once one was dropped, nothing about the examples can change.
        if self.finding.examples_dropped {
            return;
        }
        let mut hasher = DefaultHasher::new();
        text.hash(&mut hasher);
        let hash = hasher.finish();
        if self.known.contains(&hash) {
            return;
        }
        if self.known.len() == MAX_EXAMPLES {
            self.finding.examples_dropped = true;
            return;
        }
        self.known.push(hash);
        let start = excerpt(text);
        let cut = if start.len() < text.len() { "…" } else { "" };
        self.finding.examples.push(format!("{start}{cut}"));
    }
}

/// The start of a text, cut on a character boundary.
pub(crate) fn excerpt(text: &str) -> &str {
    match text.char_indices().nth(MAX_EXAMPLE_LENGTH) {
        Some((end, _)) => &text[..end],
        None => text,
    }
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// `[LEVEL] time message`
    Text,
    /// JSON lines with `level`, `msg`, `time`.
    JsonLines,
    /// The `log.json` kept inside the capture zip.
    Embedded,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completion {
    Complete,
    StoppedEarly,
    /// The format cannot say whether the collection finished.
    Unknown,
}

#[derive(Serialize, Debug, Clone)]
pub struct LogReport {
    pub format: LogFormat,
    pub completion: Completion,
    pub container_hash: Option<String>,
    pub output_prefix: Option<String>,
    pub temp_dir: Option<String>,
    pub started: Option<String>,
    pub ended: Option<String>,
    pub last_message: Option<String>,
    pub lines: u64,
    pub out_of_space: bool,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipState {
    /// Every entry was read and matches its CRC and size.
    Intact,
    /// Nothing is known to be wrong, but not everything could be checked.
    Partial,
    Damaged,
}

#[derive(Serialize, Debug, Clone)]
pub struct ZipReport {
    pub state: ZipState,
    /// Lowercase hex. `None` in quick mode.
    pub sha256: Option<String>,
    pub size: u64,
    /// Entries in the zip directory, or 0 when it cannot be read.
    pub entries: u64,
    /// Whether this is a Velociraptor capture. `false` when the directory
    /// cannot be read.
    pub is_capture: bool,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Pass,
    Warn,
    Fail,
}

#[derive(Serialize, Debug, Clone)]
pub struct Diagnosis {
    pub verdict: Verdict,
    pub conclusion: String,
    pub actions: Vec<String>,
}
