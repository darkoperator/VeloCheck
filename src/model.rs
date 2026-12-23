//! Types shared between the checks and the output.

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
    pub example: Option<String>,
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
