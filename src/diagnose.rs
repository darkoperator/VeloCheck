//! Combines what the zip and the log show into a verdict and advice.
//!
//! A cause the log does not state is worded as "likely".

use crate::model::{
    Completion, Diagnosis, Finding, LogReport, Severity, Verdict, ZipReport, ZipState,
};

/// Log findings that leave holes in an otherwise finished collection.
const GAP_CODES: [&str; 4] = [
    "file-not-collected",
    "timeout",
    "corrupt-source",
    "possible-resource-limit",
];

const RE_COLLECT_COMMAND: &str = r"`Collector.exe -- --tempdir E:\Temp --args OutputPrefix=E:\`";
const COMMAND_NOTE: &str = "E: is an example. The zip is written to the output folder, so changing only the temp folder may not help.";
const STOPPED_CAUSES: &str = "a full disk, a removed drive, or a stopped process";

/// Something wrong that does not by itself mean the zip is damaged.
struct Problem {
    /// Completes a sentence such as "The zip is intact, but ...".
    clause: String,
    action: String,
}

pub fn diagnose(zip: Option<&ZipReport>, log: Option<&LogReport>) -> Diagnosis {
    let Some(zip) = zip else {
        return without_zip(log);
    };
    match zip.state {
        ZipState::Intact => intact(zip, log),
        ZipState::Partial => partial(zip, log),
        ZipState::Damaged => damaged(zip, log),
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
        Some(_) => "The zip is intact. Its log cannot show whether the collection finished.",
    };
    Diagnosis {
        verdict: Verdict::Pass,
        conclusion: conclusion.to_string(),
        actions: Vec::new(),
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
    todo.extend(actions(problems));
    warn(conclusion, todo)
}

/// The first cause that applies wins, from the surest to the least sure.
fn damaged(zip: &ZipReport, log: Option<&LogReport>) -> Diagnosis {
    let (conclusion, action) = match log {
        Some(log) if log.out_of_space => stated_cause(disk_full(log)),
        Some(log) if let Some(finding) = critical_finding(log) => stated_cause(critical(finding)),
        Some(log) if hashes_match(zip, log) == Some(true) => (
            "The zip is damaged but matches the log's hash, so it was damaged when it was written. The likely cause is a full disk.".to_string(),
            re_collect_elsewhere(log),
        ),
        Some(log) if log.completion == Completion::StoppedEarly => (
            format!("The zip is damaged because the collection stopped early. The likely cause is {STOPPED_CAUSES}."),
            re_collect_elsewhere(log),
        ),
        Some(log) if log.completion == Completion::Complete || log.container_hash.is_some() => {
            let conclusion = if hashes_match(zip, log) == Some(false) {
                "The collection finished, but the zip is damaged and no longer matches the log. It was likely damaged after collection."
            } else {
                "The collection finished, but the zip is damaged. It was likely damaged after collection, but this could not be confirmed."
            };
            let mut action = format!("Re-copy the zip from the endpoint. {}", compare_hashes());
            if log.container_hash.is_none() {
                action += " This log has no `Container hash` line, so compare it with the SHA-256 of your copy instead.";
            }
            (conclusion.to_string(), action)
        }
        _ => (
            "The zip is damaged and the cause is unknown.".to_string(),
            "Ask for the collection's `.log` file, and check the free space on the endpoint."
                .to_string(),
        ),
    };
    Diagnosis {
        verdict: Verdict::Fail,
        conclusion,
        actions: vec![action],
    }
}

fn stated_cause(problem: Problem) -> (String, String) {
    let conclusion = format!("The zip is damaged, and {}.", problem.clause);
    (conclusion, problem.action)
}

fn without_zip(log: Option<&LogReport>) -> Diagnosis {
    let mut conclusion = "There is no zip, so no collected files were checked.".to_string();
    let mut todo = vec!["Get the capture zip and run this check again.".to_string()];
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
        let other = critical_finding(log)
            .map(critical)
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
        problems.extend(critical_finding(log).map(critical));
        if log.completion == Completion::StoppedEarly {
            let mut action = "Get the complete `.log` from the endpoint.".to_string();
            // A full disk already gives the command.
            if !log.out_of_space {
                action += &format!(" If it still stops early: {}", re_collect_elsewhere(log));
            }
            problems.push(Problem {
                clause: format!(
                    "the log is incomplete: it stops before the collection finished, likely because of {STOPPED_CAUSES}"
                ),
                action,
            });
        }
    }
    if zip.is_some_and(|zip| zip.findings.iter().any(|f| f.code == "missing-member")) {
        problems.push(Problem {
            clause: "files that every collection should have are missing".to_string(),
            action: "Check that this is the whole collection. If `log.json` or `uploads.json` is missing and you need it, re-collect.".to_string(),
        });
    }
    if let Some((zip, log)) = zip.zip(log)
        && hashes_match(zip, log) == Some(false)
    {
        problems.push(Problem {
            clause: "its hash differs from the log's: the log is likely from another run, or the zip changed after collection".to_string(),
            action: format!(
                "Confirm that the zip and log are from the same run. {}",
                compare_hashes()
            ),
        });
    }
    problems.extend(log.and_then(gaps));
    problems
}

fn disk_full(log: &LogReport) -> Problem {
    Problem {
        clause: "the log says disk full: the collection ran out of space".to_string(),
        action: re_collect_elsewhere(log),
    }
}

/// The critical finding to report besides a full disk. A memory limit comes
/// first because it has the more useful advice.
fn critical_finding(log: &LogReport) -> Option<&Finding> {
    let mut critical = log
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical && f.code != "out-of-space");
    let first = critical.next()?;
    Some(critical.find(|f| f.code == "memory-limit").unwrap_or(first))
}

fn critical(finding: &Finding) -> Problem {
    let (clause, action) = if finding.code == "memory-limit" {
        (
            "the log says the memory limit was reached".to_string(),
            "Close other work on the endpoint, or use a machine with more free memory, then re-collect.",
        )
    } else {
        (
            format!("the log reports a critical problem: {}", finding.title),
            "Re-collect, then run this check on the new capture.",
        )
    };
    Problem {
        clause,
        action: action.to_string(),
    }
}

fn gaps(log: &LogReport) -> Option<Problem> {
    log.findings
        .iter()
        .any(|f| GAP_CODES.contains(&f.code))
        .then(|| Problem {
            clause: "the log shows gaps in what was collected".to_string(),
            action: "Review the listed files or errors, and re-collect only what matters."
                .to_string(),
        })
}

/// Whether the zip is the file the log describes, or `None` without both hashes.
fn hashes_match(zip: &ZipReport, log: &LogReport) -> Option<bool> {
    let (actual, logged) = (zip.sha256.as_ref()?, log.container_hash.as_ref()?);
    Some(actual.eq_ignore_ascii_case(logged))
}

fn compare_hashes() -> &'static str {
    "Before re-collecting, compare the SHA-256 of the endpoint's copy with the log's `Container hash`."
}

fn re_collect_elsewhere(log: &LogReport) -> String {
    let mut action =
        format!("Re-collect to a drive with more free space: {RE_COLLECT_COMMAND} {COMMAND_NOTE}");
    if let Some(output) = &log.output_prefix {
        action += &format!(" This run wrote its output to `{output}`.");
    }
    if let Some(temp) = &log.temp_dir {
        action += &format!(" It used `{temp}` for temporary files.");
    }
    action
}

fn actions(problems: Vec<Problem>) -> Vec<String> {
    problems.into_iter().map(|problem| problem.action).collect()
}

fn warn(conclusion: String, actions: Vec<String>) -> Diagnosis {
    Diagnosis {
        verdict: Verdict::Warn,
        conclusion,
        actions,
    }
}
