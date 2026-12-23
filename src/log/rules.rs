//! Classifies log messages and groups them into findings. Velociraptor logs
//! real failures at INFO, so only the message text is matched.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::LazyLock;

use regex::{Regex, RegexSet, RegexSetBuilder};

use crate::model::{Finding, Severity};

/// Most `unrecognized` groups kept; later new messages are counted together.
const MAX_GROUPS: usize = 1000;
/// Longest example, in characters.
const MAX_EXAMPLE: usize = 300;

const UNRECOGNIZED: &str = "unrecognized";
const UNRECOGNIZED_TITLE: &str = "Unrecognized error message";
const OVERFLOW_TITLE: &str = "More unrecognized errors, not listed separately";

/// Ordinary progress. These lines carry file paths, which may hold any words,
/// so they are excluded before the rules are tried.
static PROGRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        "(?i)^(?:Collecting file|Processing Device|Wrote|tempfile: removed|Query Stats|Found \
         |Starting collection|Collected |Autoexec|Output Prefix|Log file is at|Will collect\
         |Container hash)|Selecting glob",
    )
    .unwrap()
});

/// Pattern, severity, code and title. The first that matches wins.
///
/// A file path must not decide a classification, so `Harmless` patterns are tied
/// to the start of their message, and `Critical` phrases that a folder name can
/// hold must follow `: `, which no Windows path contains, or start the message.
#[rustfmt::skip]
const RULES: &[(&str, Severity, &str, &str)] = &[
    (r"(?:^|: )(?:(?:there is )?not enough space on the disk|no space left on device)|(?:^|: )disk full\.?$",
        Severity::Critical, "out-of-space", "Ran out of disk space"),
    (r"(?:^|: )(?:panic|fatal error):",
        Severity::Critical, "crash", "Velociraptor crashed"),
    (r"(?:^|: )(?:MemoryError\b|(?:exceeded )?memory limit)",
        Severity::Critical, "memory-limit", "Memory limit reached"),
    (r"Timeout Error|timed out",
        Severity::Warning, "timeout", "A collection step timed out"),
    (r"^token:.*Access is denied|^modules:.*Module32First",
        Severity::Harmless, "protected-process", "Protected Windows process could not be read"),
    (r"^Materialize of LET.*switch to tempfile backing",
        Severity::Harmless, "tempfile-backing", "Large result set buffered in a temp file"),
    (r"^Unable to open file /uploads/.*not a valid zip file",
        Severity::Harmless, "no-bundled-tools", "No bundled tools inside an uploaded file"),
    (r"^Globber:.*(?:GetFileInformationByHandle.*GLOBALROOT|GLOBALROOT.*GetFileInformationByHandle)",
        Severity::Harmless, "raw-disk-probe", "Raw disk device probe"),
    (r"upload: Unable to open",
        Severity::Warning, "file-not-collected", "A file was not collected"),
    (r"Corruption detected|Unable to parse",
        Severity::Warning, "corrupt-source", "Corrupt or unreadable source data"),
    (r"wmi:.*Invalid namespace",
        Severity::Info, "wmi-namespace", "WMI namespace not present on this host"),
    (r"not enough space on the disk|no space left on device|disk full|MemoryError|memory limit",
        Severity::Warning, "possible-resource-limit", "Possible disk space or memory problem"),
    (r"(?-u:\b)(?:error|failed|failure|denied|unable|cannot|invalid|cancelled)(?-u:\b)|panic:",
        Severity::Warning, UNRECOGNIZED, UNRECOGNIZED_TITLE),
];

static RULE_SET: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSetBuilder::new(RULES.iter().map(|rule| rule.0))
        .case_insensitive(true)
        .build()
        .unwrap()
});

/// A Windows drive or network path, which may hold spaces and so runs to the
/// next colon or quote; or a `/` path, which runs to the next space.
static PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:\b[A-Za-z]:\\|\\\\)[^:"']*|(?P<before>^|\s)/[^\s:"']+"#).unwrap()
});
static DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+").unwrap());

/// Whether a message reports ordinary progress.
pub(super) fn is_progress(message: &str) -> bool {
    PROGRESS.is_match(message)
}

/// The severity, code and title for a cleaned message, or `None` if it is
/// progress or matches no rule.
pub fn classify(message: &str) -> Option<(Severity, &'static str, &'static str)> {
    // `is_match` first: it allocates nothing, and most lines match no rule.
    if is_progress(message) || !RULE_SET.is_match(message) {
        return None;
    }
    let first = RULE_SET.matches(message).iter().next()?;
    let (_, severity, code, title) = RULES[first];
    Some((severity, code, title))
}

/// Findings being grouped: known rules by code, unrecognized messages by their
/// text without paths and digits.
#[derive(Default)]
pub(super) struct Findings {
    list: Vec<Finding>,
    known: HashMap<&'static str, usize>,
    unrecognized: HashMap<String, usize>,
    overflow: Option<usize>,
}

impl Findings {
    /// Counts a message. `error_level` marks a line logged as an error, which
    /// is reported even if no rule matches it.
    pub(super) fn add(&mut self, message: &str, error_level: bool) {
        let class = classify(message).or_else(|| {
            (error_level && !is_progress(message)).then_some((
                Severity::Warning,
                UNRECOGNIZED,
                UNRECOGNIZED_TITLE,
            ))
        });
        let Some((severity, code, title)) = class else {
            return;
        };
        let next = self.list.len();
        let mut title = title;
        let index = if code != UNRECOGNIZED {
            *self.known.entry(code).or_insert(next)
        } else {
            let key = PATH.replace_all(excerpt(message), "${before}<path>");
            let key = DIGITS.replace_all(&key, "#");
            if let Some(&index) = self.unrecognized.get(key.as_ref()) {
                index
            } else if self.unrecognized.len() < MAX_GROUPS {
                self.unrecognized.insert(key.into_owned(), next);
                next
            } else {
                title = OVERFLOW_TITLE;
                *self.overflow.get_or_insert(next)
            }
        };
        if index == next {
            self.list.push(Finding {
                severity,
                code,
                title: title.to_string(),
                count: 0,
                example: Some(excerpt(message).to_string()),
            });
        }
        self.list[index].count += 1;
    }

    /// The findings, worst first and then most frequent.
    pub(super) fn into_sorted(mut self) -> Vec<Finding> {
        self.list
            .sort_by_key(|finding| Reverse((finding.severity, finding.count)));
        self.list
    }
}

/// The start of a message, cut on a character boundary.
fn excerpt(message: &str) -> &str {
    match message.char_indices().nth(MAX_EXAMPLE) {
        Some((end, _)) => &message[..end],
        None => message,
    }
}
