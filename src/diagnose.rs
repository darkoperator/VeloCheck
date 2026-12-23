//! Combines what the zip and the log show into a verdict and advice.
//!
//! A cause the log does not state is worded as "likely".

use crate::model::{
    Completion, Diagnosis, Finding, LogReport, Severity, Verdict, ZipReport, ZipState,
};
use crate::zipcheck::OVERLAPPING_ENTRIES;

/// Log findings that leave holes in an otherwise finished collection.
const GAP_CODES: [&str; 6] = [
    "file-not-collected",
    "file-not-parsed",
    "artifact-error",
    "timeout",
    "corrupt-source",
    "possible-resource-limit",
];

pub(crate) const RE_COLLECT_COMMAND: &str =
    r"`Collector.exe -- --tempdir E:\Temp --args OutputPrefix=E:\`";
const COMMAND_NOTE: &str = "E: is an example. The zip is written to the output folder, so changing only the temp folder may not help.";
const HASH_NOT_COMPARED: &str = "The hash was not compared in this quick check.";
const COPY_WILL_NOT_HELP: &str = "It matches the log's hash, so copying it again will not help.";
const RE_COLLECT: &str = "Re-collect, then run this check on the new capture.";
const SAME_NAME: &str =
    "Give the zip and its log the same name in one folder, then run this check again.";
const GET_ITS_ZIP: &str =
    "To check the run that this log describes, get its zip and run this check on both.";
const REVIEW_LOG: &str = "Review what this log says about that zip too.";
const STOPPED_CAUSES: &str = "a full disk, a removed drive, or a stopped process";

/// Something wrong that does not by itself mean the zip is damaged.
struct Problem {
    /// Completes a sentence such as "The zip is intact, but ...".
    clause: String,
    actions: Vec<String>,
}

pub fn diagnose(zip: Option<&ZipReport>, log: Option<&LogReport>) -> Diagnosis {
    let Some(zip) = zip else {
        return without_zip(log, ZipOfLog::Missing);
    };
    match zip.state {
        ZipState::Intact => intact(zip, log),
        ZipState::Partial => partial(zip, log),
        ZipState::Damaged => damaged(zip, log),
    }
}

/// Diagnoses a zip in a run that also has logs, none of which is known to be
/// its own.
pub(crate) fn diagnose_unmatched(zip: &ZipReport, log: Option<&LogReport>) -> Diagnosis {
    let mut diagnosis = diagnose(Some(zip), log);
    let hashes = match zip.sha256 {
        Some(_) => Hashes::Compared,
        None => Hashes::Quick,
    };
    let unmatched = no_match("No log in this run matches this zip", hashes);
    if diagnosis.verdict == Verdict::Pass {
        // The usual text would say that there is no log.
        let warnings = log.map(warnings_note).unwrap_or_default();
        diagnosis.conclusion = format!("The zip is intact. {unmatched}{warnings}");
    } else {
        diagnosis.conclusion += &format!(" {unmatched}");
    }
    diagnosis.actions.insert(0, SAME_NAME.to_string());
    diagnosis
}

/// Whether every zip's hash could be compared with the logs' hashes.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Hashes {
    #[default]
    Compared,
    /// Some zips could not be read.
    SomeUnread,
    /// A quick check has no hashes.
    Quick,
}

/// Completes a sentence that denies a match, without denying more than was
/// compared.
fn no_match(start: &str, hashes: Hashes) -> String {
    let by_name = format!("{start} by name in the same folder");
    match hashes {
        Hashes::Compared => format!("{by_name}, or by hash."),
        Hashes::SomeUnread => format!(
            "{by_name}. Some zips in the run could not be read, so their hashes were not compared."
        ),
        Hashes::Quick => format!("{by_name}. A quick check does not compare hashes."),
    }
}

fn intact(zip: &ZipReport, log: Option<&LogReport>) -> Diagnosis {
    let problems = problems(Some(zip), log);
    if let Some(worst) = problems.first() {
        let conclusion = format!("The zip is intact, but {}.", worst.clause);
        return warn(conclusion, actions(problems));
    }
    let conclusion = match log {
        None => "The zip is intact. There is no log to compare it with.",
        Some(log) if hashes_match(zip, log) == Some(true) => {
            "The zip is intact and matches the log's hash."
        }
        Some(log) if log.completion == Completion::Complete => {
            "The zip is intact and the log shows a finished collection. There is no hash to compare."
        }
        // Only the log inside the zip, which has no hash.
        Some(_) => {
            "The zip is intact. There is no separate `.log`, so its hash could not be compared."
        }
    };
    Diagnosis {
        verdict: Verdict::Pass,
        conclusion: conclusion.to_string() + &log.map(warnings_note).unwrap_or_default(),
        actions: Vec::new(),
    }
}

/// Points out the warnings in the log of a zip that passes.
fn warnings_note(log: &LogReport) -> String {
    let warnings = log
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Warning);
    match warnings.map(|f| f.count).sum() {
        0 => String::new(),
        1 => " The log also has 1 warning that does not change this result; review it.".to_string(),
        count => format!(
            " The log also has {count} warnings that do not change this result; review them."
        ),
    }
}

fn partial(zip: &ZipReport, log: Option<&LogReport>) -> Diagnosis {
    let mut reasons = Vec::new();
    let mut todo = Vec::new();
    for finding in &zip.findings {
        let (reason, action) = match finding.code {
            "encrypted" => (
                "some files are encrypted",
                "Check those files with the password, by decrypting them and running this check on the result.",
            ),
            "unsupported-method" => (
                "some files use a compression method that VeloCheck cannot read",
                "Extract the zip with a tool that supports its compression, to check those files.",
            ),
            "quick" => (
                "this was a quick check that did not read the file contents",
                "Run the check again without `--quick`.",
            ),
            _ => continue,
        };
        reasons.push(reason);
        todo.push(action.to_string());
    }

    let problems = problems(Some(zip), log);
    let mut conclusion = format!(
        "The zip is only partly verified: {}.",
        reasons.join(", and ")
    );
    if log.is_some_and(|log| hashes_match(zip, log) == Some(true)) {
        conclusion += " Its hash matches the log, so the file is exactly what the collector wrote, but its contents were not fully checked.";
    }
    if let Some(worst) = problems.first() {
        conclusion += &format!(" Also, {}.", worst.clause);
    }
    if log.is_some_and(|log| hash_skipped(zip, log)) {
        conclusion += &format!(" {HASH_NOT_COMPARED}");
    }
    todo.extend(actions(problems));
    warn(conclusion, todo)
}

/// The first cause that applies wins, from the surest to the least sure.
fn damaged(zip: &ZipReport, log: Option<&LogReport>) -> Diagnosis {
    let (mut conclusion, actions) = match log {
        _ if has(zip, "not-a-zip") => not_a_zip(zip, log),
        _ if has(zip, OVERLAPPING_ENTRIES) => overlapping(zip, log),
        _ if let Some(bad) = bad_entries(zip) => damaged_entries(zip, bad, log),
        Some(log) if changed_after_logged(zip, log) => {
            let (mut conclusion, mut actions) = damaged_after_collection(log);
            conclusion += &also_stated(log);
            actions.extend(re_collect_if_same(log));
            (conclusion, actions)
        }
        Some(log) if log.out_of_space => stated_cause(disk_full(log)),
        Some(log) if let Some(problem) = critical(log) => stated_cause(problem),
        Some(log) if hashes_match(zip, log) == Some(true) => (
            "The zip is damaged but matches the log's hash, so it was damaged when it was written. The likely cause is a full disk.".to_string(),
            vec![re_collect_elsewhere(log)],
        ),
        Some(log) if log.completion == Completion::StoppedEarly => (
            format!("The zip is damaged, and the log stops before the collection finished. The likely cause is that the collection was interrupted by {STOPPED_CAUSES}."),
            vec![re_collect_elsewhere(log)],
        ),
        Some(log) if log.completion == Completion::Complete || log.container_hash.is_some() => (
            "The collection finished, but the zip is damaged. It was likely damaged after collection, but this could not be confirmed.".to_string(),
            vec![re_copy(log)],
        ),
        _ => (
            "The zip is damaged and the cause is unknown.".to_string(),
            vec![
                "Ask for the collection's `.log` file, and check the free space on the endpoint."
                    .to_string(),
            ],
        ),
    };
    if log.is_some_and(|log| hash_skipped(zip, log)) {
        conclusion += &format!(" {HASH_NOT_COMPARED}");
    }
    Diagnosis {
        verdict: Verdict::Fail,
        conclusion,
        actions,
    }
}

/// Explains a file that is empty or something else, such as a saved web page.
/// Neither shows that a disk was full.
fn not_a_zip(zip: &ZipReport, log: Option<&LogReport>) -> (String, Vec<String>) {
    let mut conclusion = match zip.size {
        0 => "This file is empty.".to_string(),
        _ => "This file does not look like a zip.".to_string(),
    };
    if let Some(log) = log.filter(|log| hashes_match(zip, log) == Some(true)) {
        conclusion += &format!(" {COPY_WILL_NOT_HELP}{}", also_stated(log));
        return (conclusion, vec![RE_COLLECT.to_string()]);
    }
    let mut actions =
        vec!["Download or copy the zip again, then run this check on the new file.".to_string()];
    if let Some(log) = log {
        conclusion += &also_stated(log);
        actions.extend(re_collect_if_same(log));
        if log.completion == Completion::StoppedEarly {
            conclusion += " Also, the log is incomplete: it stops before the collection finished.";
            if actions.len() == 1 {
                actions.push(
                    "If the endpoint's copy has the same hash as this file, re-collect."
                        .to_string(),
                );
            }
        }
    }
    (conclusion, actions)
}

/// Explains a zip whose contents could not be checked at all.
fn overlapping(zip: &ZipReport, log: Option<&LogReport>) -> (String, Vec<String>) {
    let mut conclusion = "Entries in the zip overlap, so its contents were not checked. The zip is damaged, or was made to mislead or overload tools.".to_string();
    let next = if log.is_some_and(|log| hashes_match(zip, log) == Some(true)) {
        conclusion += &format!(" {COPY_WILL_NOT_HELP}");
        RE_COLLECT
    } else {
        "Copy it again from the endpoint, then run this check on the new copy."
    };
    conclusion += &log.map(also_stated).unwrap_or_default();
    let actions = vec!["Do not extract this zip.".to_string(), next.to_string()];
    (conclusion, actions)
}

/// The finding for damaged entries, if the zip is otherwise whole.
fn bad_entries(zip: &ZipReport) -> Option<&Finding> {
    if has(zip, "truncated") || has(zip, "bad-directory") {
        return None;
    }
    zip.findings.iter().find(|f| f.code == "bad-entry")
}

/// Explains damaged entries in a zip that is otherwise whole. That does not
/// look like a cut-off copy or collection, so the cause is judged differently.
fn damaged_entries(
    zip: &ZipReport,
    bad: &Finding,
    log: Option<&LogReport>,
) -> (String, Vec<String>) {
    let matches = log.and_then(|log| hashes_match(zip, log));
    let split = has(zip, "split-file");
    let (mut conclusion, mut actions) = match log {
        Some(log) if matches == Some(false) => damaged_after_collection(log),
        _ if split || matches == Some(true) => {
            let mut conclusion = format!(
                "{} The likely cause is a failed write to the output drive during collection.",
                damaged_count(zip, bad)
            );
            if matches == Some(true) {
                conclusion += " The zip matches the log's hash, so copying it again will not help.";
            }
            let mut distrust =
                "Do not rely on the listed files, or on any copy extracted from this zip."
                    .to_string();
            if split {
                distrust += " Extracting overwrites copies that share a name.";
            }
            let re_collect = re_collect("Re-collect the listed files to a different drive:", log);
            (conclusion, vec![distrust, re_collect])
        }
        _ => (
            format!(
                "{} It is not known whether this happened during collection or copying.",
                damaged_count(zip, bad)
            ),
            vec!["Ask for the collection's complete `.log`, to compare its `Container hash` with the SHA-256 of this zip, or for a fresh copy of the zip.".to_string()],
        ),
    };

    if let Some(log) = log {
        conclusion += &also_stated(log);
        if !split && changed_after_logged(zip, log) {
            actions.extend(re_collect_if_same(log));
        } else {
            for action in stated(log).flat_map(|problem| problem.actions) {
                // The command is given once.
                if !(action.contains(RE_COLLECT_COMMAND)
                    && actions.iter().any(|a| a.contains(RE_COLLECT_COMMAND)))
                {
                    actions.push(action);
                }
            }
        }
        if log.completion == Completion::StoppedEarly {
            conclusion += " Also, the log is incomplete: it stops before the collection finished, so later artifacts may be missing.";
            actions.push("Get the complete `.log` from the endpoint. If it also stops before the end, re-collect everything, not only the listed files.".to_string());
        }
    }
    (conclusion, actions)
}

/// How many entries are damaged, and whether all others are known to be good.
fn damaged_count(zip: &ZipReport, bad: &Finding) -> String {
    let damaged = match bad.count {
        1 => "1 file inside the zip is damaged".to_string(),
        // A name that is damaged twice is one file.
        count if has(zip, "split-file") && (bad.examples.len() as u64) < count => {
            format!("{count} entries inside the zip are damaged")
        }
        count => format!("{count} files inside the zip are damaged"),
    };
    // An entry that cannot be read may also be among the damaged ones, so
    // nothing is said about how many others were verified.
    let not_verified = match (has(zip, "encrypted"), has(zip, "unsupported-method")) {
        (true, true) => "Encrypted files and files with an unsupported compression method",
        (true, false) => "Encrypted files",
        (false, true) => "Files with an unsupported compression method",
        (false, false) if bad.count < zip.entries => {
            return format!("{damaged}; the rest were verified.");
        }
        (false, false) => return format!("{damaged}."),
    };
    format!("{damaged}. {not_verified} were not verified.")
}

fn damaged_after_collection(log: &LogReport) -> (String, Vec<String>) {
    let start = if log.completion == Completion::StoppedEarly {
        "The zip"
    } else {
        "The collection finished, but the zip"
    };
    (
        format!(
            "{start} is damaged and no longer matches the log. It was likely damaged after collection."
        ),
        vec![re_copy(log)],
    )
}

fn re_copy(log: &LogReport) -> String {
    let check = if log.container_hash.is_some() {
        format!(
            "{} If the endpoint's copy does not match the log either, re-collect.",
            compare_hashes()
        )
    } else {
        "Before re-collecting, compare the SHA-256 of the endpoint's copy with the SHA-256 of your copy. If they are the same, the endpoint's copy is damaged too and you need to re-collect.".to_string()
    };
    format!("Re-copy the zip from the endpoint. {check}")
}

/// Whether the collection finished, and the zip is not the file it wrote.
fn changed_after_logged(zip: &ZipReport, log: &LogReport) -> bool {
    hashes_match(zip, log) == Some(false) && log.completion != Completion::StoppedEarly
}

/// Every cause the log states, the surest first.
fn stated(log: &LogReport) -> impl Iterator<Item = Problem> {
    let full = log.out_of_space.then(|| disk_full(log));
    full.into_iter().chain(critical(log))
}

/// A sentence for each cause the log states.
fn also_stated(log: &LogReport) -> String {
    stated(log)
        .map(|problem| format!(" Also, {}.", problem.clause))
        .collect()
}

/// What to do about the causes the log states if a new copy shows that the zip
/// was not damaged later. A full disk can itself make the hash differ.
fn re_collect_if_same(log: &LogReport) -> Vec<String> {
    const LEAD: &str = "If the endpoint's copy has the same hash as this file, re-collect:";
    const FREE_MEMORY: &str = "close other programs on the endpoint first to free memory. If it fails again, collect fewer artifacts at a time.";
    let memory = has_critical(log, "memory-limit");
    if log.out_of_space {
        let mut actions = vec![re_collect(LEAD, Some(log))];
        if memory {
            actions.push(format!("If you re-collect, {FREE_MEMORY}"));
        }
        actions
    } else if memory {
        vec![format!("{LEAD} {FREE_MEMORY}")]
    } else if critical(log).is_some() {
        vec![format!(
            "{LEAD} start the collection again, then run this check on the new capture."
        )]
    } else {
        Vec::new()
    }
}

fn has_critical(log: &LogReport, code: &str) -> bool {
    log.findings
        .iter()
        .any(|f| f.severity == Severity::Critical && f.code == code)
}

fn stated_cause(problem: Problem) -> (String, Vec<String>) {
    let conclusion = format!("The zip is damaged, and {}.", problem.clause);
    (conclusion, problem.actions)
}

/// Why a log was not used for a zip that it matches by name.
#[derive(Clone, Copy)]
pub(crate) enum NotUsed {
    /// The zip was checked with another log.
    ZipChecked,
    /// Another log was chosen, but the zip could not be checked.
    ZipNotChecked,
    /// The file with the closest name is no use as a log.
    CloserName,
}

impl NotUsed {
    /// Follows the name of the zip.
    pub(crate) fn text(self) -> &'static str {
        match self {
            Self::ZipChecked => ", which was checked with another log",
            Self::ZipNotChecked => ": another log was chosen for it",
            Self::CloserName => ", because another file has a closer name",
        }
    }
}

/// What is known about the zip of a log that was checked without one.
pub(crate) enum ZipOfLog<'a> {
    Missing,
    /// A zip with this name lies beside the log but was not checked.
    Beside(&'a str),
    /// The run has zips without a log, but none is known to be this log's.
    Unmatched(Hashes),
    /// Every zip in the run has another log. `one` tells whether there is only
    /// one zip.
    NotChecked {
        one: bool,
        hashes: Hashes,
    },
    /// The log matches this zip by name, but another file was chosen.
    NotUsed(&'a str, NotUsed),
    /// The log has the hash of this zip, which has another log.
    HashMatches(&'a str),
    /// The log has the name of this zip, but another log has the zip's hash.
    OtherRun(&'a str),
}

/// Diagnoses a log alone.
pub(crate) fn without_zip(log: Option<&LogReport>, zip: ZipOfLog) -> Diagnosis {
    let (mut conclusion, action) = match zip {
        ZipOfLog::Beside(zip) => (
            format!("The zip `{zip}` is beside this log but was not checked."),
            format!("Run VeloCheck on `{zip}`."),
        ),
        ZipOfLog::Unmatched(hashes) => (
            no_match("No zip in this run matches this log", hashes),
            SAME_NAME.to_string(),
        ),
        ZipOfLog::NotChecked { one, hashes } => {
            let zips = if one { "the zip" } else { "any zip" };
            let start = format!("This log does not match {zips} checked in this run");
            let conclusion = match hashes {
                Hashes::Compared => format!("{start}."),
                _ => no_match(&start, hashes),
            };
            (conclusion, GET_ITS_ZIP.to_string())
        }
        ZipOfLog::NotUsed(zip, why) => (
            format!("This log was not used for `{zip}`{}.", why.text()),
            match why {
                NotUsed::CloserName => SAME_NAME.to_string(),
                _ => REVIEW_LOG.to_string(),
            },
        ),
        ZipOfLog::HashMatches(zip) => (
            format!("Its hash matches `{zip}`, which was checked with another log."),
            REVIEW_LOG.to_string(),
        ),
        ZipOfLog::OtherRun(zip) => (
            format!(
                "This log is from another run: it has the name of `{zip}`, but another log has the hash of that zip."
            ),
            GET_ITS_ZIP.to_string(),
        ),
        ZipOfLog::Missing => (
            "There is no zip, so no collected files were checked.".to_string(),
            "Get the capture zip and run this check again.".to_string(),
        ),
    };
    let mut todo = vec![action];
    if let Some(log) = log {
        conclusion += if log.out_of_space {
            " The log says disk full: the collection ran out of space."
        } else {
            match log.completion {
                Completion::Complete => " The log shows a finished collection.",
                Completion::StoppedEarly => " The log shows that the collection stopped early.",
                Completion::Unknown => " The log cannot show whether the collection finished.",
            }
        };
        // The sentence above already covers a full disk and an early stop.
        let other = critical(log)
            .or_else(|| gaps(log))
            .filter(|_| !log.out_of_space);
        if let Some(other) = other {
            conclusion += &format!(" Also, {}.", other.clause);
        }
        todo.extend(actions(problems(None, Some(log))));
    }
    warn(conclusion, todo)
}

/// Everything that makes a readable zip a warning, most serious first.
fn problems(zip: Option<&ZipReport>, log: Option<&LogReport>) -> Vec<Problem> {
    let mut problems = Vec::new();
    if let Some(log) = log {
        if log.out_of_space {
            problems.push(disk_full(log));
        }
        let stated = critical(log);
        // A cause the log states replaces any guess about why it stopped.
        let cause_stated = stated.is_some();
        problems.extend(stated);
        if log.completion == Completion::StoppedEarly {
            let mut clause =
                "the log is incomplete: it stops before the collection finished".to_string();
            let mut action = "Get the complete `.log` from the endpoint.".to_string();
            if !cause_stated {
                clause += &format!(", likely because of {STOPPED_CAUSES}");
                // A full disk already gives the command.
                if !log.out_of_space {
                    action += &format!(
                        " If the complete log also stops before the end: {}",
                        re_collect_elsewhere(log)
                    );
                }
            }
            problems.push(Problem {
                clause,
                actions: vec![action],
            });
        }
    }
    if zip.is_some_and(|zip| has(zip, "missing-member")) {
        problems.push(Problem {
            clause: "files that every collection should have are missing".to_string(),
            actions: vec!["Check that this is the whole collection. If `log.json` or `uploads.json` is missing and you need it, re-collect.".to_string()],
        });
    }
    if let Some((zip, log)) = zip.zip(log)
        && hashes_match(zip, log) == Some(false)
    {
        problems.push(Problem {
            clause: "its hash differs from the log's: the log is likely from another run, or the zip changed after collection".to_string(),
            actions: vec![format!(
                "Confirm that the zip and log are from the same run. {}",
                compare_hashes()
            )],
        });
    }
    problems.extend(log.and_then(gaps));
    if zip.is_some_and(|zip| has(zip, "duplicate-names")) {
        problems.push(Problem {
            clause: "some files share a name: extracting the zip can overwrite one copy with another".to_string(),
            actions: vec!["Extract the zip with a tool that can rename files that share a name, to keep every copy.".to_string()],
        });
    }
    problems
}

fn has(zip: &ZipReport, code: &str) -> bool {
    zip.findings.iter().any(|f| f.code == code)
}

fn disk_full(log: &LogReport) -> Problem {
    Problem {
        clause: "the log says disk full: the collection ran out of space".to_string(),
        actions: vec![re_collect_elsewhere(log)],
    }
}

/// What the log states went wrong, besides a full disk. A memory limit comes
/// first because it has the more useful advice.
fn critical(log: &LogReport) -> Option<Problem> {
    let memory = has_critical(log, "memory-limit");
    let other = log.findings.iter().find(|f| {
        f.severity == Severity::Critical && !matches!(f.code, "out-of-space" | "memory-limit")
    });

    let mut clauses = Vec::new();
    let mut actions = Vec::new();
    if memory {
        clauses.push("the log says the memory limit was reached".to_string());
        actions.push("Close other programs on the endpoint to free memory, then re-collect. If it fails again, collect fewer artifacts at a time.".to_string());
    }
    if let Some(Finding { title, .. }) = other {
        clauses.push(format!("the log reports a critical problem: {title}"));
        actions.push(if memory {
            "After re-collecting, run this check on the new capture.".to_string()
        } else {
            RE_COLLECT.to_string()
        });
    }
    (!clauses.is_empty()).then(|| Problem {
        clause: clauses.join(", and "),
        actions,
    })
}

fn gaps(log: &LogReport) -> Option<Problem> {
    log.findings
        .iter()
        .any(|f| GAP_CODES.contains(&f.code))
        .then(|| Problem {
            clause: "the log shows gaps in what was collected".to_string(),
            actions: vec![
                "Review the listed files or errors, and re-collect only what matters.".to_string(),
            ],
        })
}

/// Whether the zip is the file the log describes, or `None` without both hashes.
fn hashes_match(zip: &ZipReport, log: &LogReport) -> Option<bool> {
    let (actual, logged) = (zip.sha256.as_ref()?, log.container_hash.as_ref()?);
    Some(actual.eq_ignore_ascii_case(logged))
}

/// Whether the log has a hash that a quick check left uncompared.
fn hash_skipped(zip: &ZipReport, log: &LogReport) -> bool {
    zip.sha256.is_none() && log.container_hash.is_some()
}

fn compare_hashes() -> &'static str {
    "Before re-collecting, compare the SHA-256 of the endpoint's copy with the log's `Container hash`."
}

fn re_collect_elsewhere(log: &LogReport) -> String {
    re_collect("Re-collect to a drive with more free space:", Some(log))
}

/// The command to collect again, after `lead`, and the folders this run used.
fn re_collect(lead: &str, log: Option<&LogReport>) -> String {
    let mut action = format!("{lead} {RE_COLLECT_COMMAND} {COMMAND_NOTE}");
    if let Some(output) = log.and_then(|log| log.output_prefix.as_ref()) {
        action += &format!(" This run wrote its output to `{output}`.");
    }
    if let Some(temp) = log.and_then(|log| log.temp_dir.as_ref()) {
        action += &format!(" It used `{temp}` for temporary files.");
    }
    action
}

fn actions(problems: Vec<Problem>) -> Vec<String> {
    problems
        .into_iter()
        .flat_map(|problem| problem.actions)
        .collect()
}

fn warn(conclusion: String, actions: Vec<String>) -> Diagnosis {
    Diagnosis {
        verdict: Verdict::Warn,
        conclusion,
        actions,
    }
}
