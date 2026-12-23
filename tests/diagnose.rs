#[allow(dead_code)]
mod common;

use velocheck::diagnose::diagnose;
use velocheck::model::{
    Completion, Diagnosis, Finding, LogFormat, LogReport, Severity, Verdict, ZipReport, ZipState,
};
use velocheck::source::Source;
use velocheck::zipcheck;

use common::{split_zip, write_file};

use Completion::{Complete, StoppedEarly, Unknown};
use Verdict::{Fail, Pass, Warn};
use ZipState::{Damaged, Intact, Partial};

const HASH: &str = "aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44";
const OTHER_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const COMMAND: &str = r"Collector.exe -- --tempdir E:\Temp --args OutputPrefix=E:\";
const MEMORY_ACTION: &str = "Close other programs on the endpoint to free memory, then re-collect. If it fails again, collect fewer artifacts at a time.";
const SAME_COPY: &str =
    "If they are the same, the endpoint's copy is damaged too and you need to re-collect.";
const NOT_COMPARED: &str = "The hash was not compared in this quick check.";
const EXAMPLE_NOTE: &str = "E: is an example. The zip is written to the output folder, so changing only the temp folder may not help.";

fn zip(state: ZipState) -> ZipReport {
    ZipReport {
        state,
        sha256: Some(HASH.to_string()),
        size: 1000,
        entries: 3,
        is_capture: true,
        findings: Vec::new(),
    }
}

fn unhashed(state: ZipState) -> ZipReport {
    ZipReport {
        sha256: None,
        ..zip(state)
    }
}

fn zip_with(state: ZipState, codes: &[&'static str]) -> ZipReport {
    ZipReport {
        findings: codes
            .iter()
            .map(|&code| finding(Severity::Warning, code))
            .collect(),
        ..zip(state)
    }
}

fn log(completion: Completion, hash: Option<&str>) -> LogReport {
    LogReport {
        format: LogFormat::Text,
        completion,
        container_hash: hash.map(str::to_string),
        output_prefix: None,
        temp_dir: None,
        started: None,
        ended: None,
        last_message: None,
        lines: 10,
        out_of_space: false,
        findings: Vec::new(),
    }
}

fn good_log() -> LogReport {
    log(Complete, Some(HASH))
}

fn finding(severity: Severity, code: &'static str) -> Finding {
    Finding {
        severity,
        code,
        title: format!("Title of {code}"),
        count: 1,
        examples: Vec::new(),
        examples_dropped: false,
    }
}

fn with(mut log: LogReport, severity: Severity, code: &'static str) -> LogReport {
    log.out_of_space |= code == "out-of-space";
    log.findings.push(finding(severity, code));
    log
}

fn full_disk(log: LogReport) -> LogReport {
    with(log, Severity::Critical, "out-of-space")
}

#[track_caller]
fn check(zip: Option<&ZipReport>, log: Option<&LogReport>, verdict: Verdict) -> Diagnosis {
    let diagnosis = diagnose(zip, log);
    assert_eq!(diagnosis.verdict, verdict, "{diagnosis:?}");
    diagnosis
}

#[track_caller]
fn says(diagnosis: &Diagnosis, text: &str) {
    assert!(diagnosis.conclusion.contains(text), "{diagnosis:?}");
}

#[track_caller]
fn advises(diagnosis: &Diagnosis, text: &str) {
    assert!(
        diagnosis.actions.iter().any(|a| a.contains(text)),
        "{text}: {diagnosis:?}"
    );
}

#[track_caller]
fn never_advises(diagnosis: &Diagnosis, text: &str) {
    assert!(
        !diagnosis.actions.iter().any(|a| a.contains(text)),
        "{text}: {diagnosis:?}"
    );
}

#[test]
fn intact_and_complete_with_equal_hash_passes() {
    let log = log(Complete, Some(&HASH.to_uppercase()));
    let d = check(Some(&zip(Intact)), Some(&log), Pass);
    says(&d, "matches the log");
    assert!(d.actions.is_empty(), "{d:?}");
}

#[test]
fn intact_without_a_hash_to_compare_passes_but_claims_no_match() {
    let d = check(Some(&zip(Intact)), Some(&log(Complete, None)), Pass);
    says(&d, "no hash to compare");
    assert!(!d.conclusion.contains("matches"), "{d:?}");
}

#[test]
fn intact_with_different_hash_warns() {
    let log = log(Complete, Some(OTHER_HASH));
    let d = check(Some(&zip(Intact)), Some(&log), Warn);
    says(&d, "another run");
    says(&d, "likely");
    advises(&d, "SHA-256 of the endpoint's copy");
    advises(&d, "`Container hash`");
    assert_eq!(d.actions.len(), 1);
}

#[test]
fn intact_with_log_that_stopped_early_warns() {
    let d = check(Some(&zip(Intact)), Some(&log(StoppedEarly, None)), Warn);
    says(&d, "log is incomplete");
    says(&d, "likely");
    says(&d, "a full disk, a removed drive, or a stopped process");
    advises(&d, "If the complete log also stops before the end:");
    advises(&d, COMMAND);
    assert_eq!(d.actions.len(), 1);
}

#[test]
fn intact_without_log_passes() {
    let d = check(Some(&zip(Intact)), None, Pass);
    says(&d, "no log");
    assert!(d.actions.is_empty(), "{d:?}");
}

#[test]
fn intact_with_embedded_log_passes() {
    let d = check(Some(&zip(Intact)), Some(&log(Unknown, None)), Pass);
    assert_eq!(
        d.conclusion,
        "The zip is intact. There is no separate `.log`, so its hash could not be compared."
    );
    assert!(d.actions.is_empty(), "{d:?}");
}

#[test]
fn log_gaps_warn() {
    for code in [
        "file-not-collected",
        "timeout",
        "corrupt-source",
        "possible-resource-limit",
        "artifact-error",
        "file-not-parsed",
    ] {
        let log = with(good_log(), Severity::Warning, code);
        let d = check(Some(&zip(Intact)), Some(&log), Warn);
        says(&d, "gaps");
        advises(&d, "Review the listed files or errors");
        advises(&d, "re-collect only what matters");
        assert_eq!(d.actions.len(), 1);
    }
}

#[test]
fn findings_that_are_not_gaps_pass() {
    for code in ["unrecognized", "file-not-scanned"] {
        let log = with(good_log(), Severity::Warning, code);
        check(Some(&zip(Intact)), Some(&log), Pass);
    }
}

#[test]
fn missing_member_warns() {
    let zip = zip_with(Intact, &["missing-member"]);
    let d = check(Some(&zip), Some(&good_log()), Warn);
    says(&d, "missing");
    advises(&d, "re-collect");
}

#[test]
fn any_critical_log_finding_warns() {
    for (code, text) in [
        ("out-of-space", "disk full"),
        ("crash", "Title of crash"),
        ("memory-limit", "memory limit"),
        ("something-new", "Title of something-new"),
    ] {
        let log = with(good_log(), Severity::Critical, code);
        let d = check(Some(&zip(Intact)), Some(&log), Warn);
        says(&d, text);
        assert_eq!(d.actions.len(), 1, "{d:?}");
    }
}

#[test]
fn several_warnings_conclude_the_most_serious_and_act_on_each() {
    let log = with(
        full_disk(log(StoppedEarly, None)),
        Severity::Warning,
        "timeout",
    );
    let zip = zip_with(Intact, &["missing-member"]);
    let d = check(Some(&zip), Some(&log), Warn);
    says(&d, "disk full");
    assert_eq!(d.actions.len(), 4, "{d:?}");
    advises(&d, COMMAND);
    advises(&d, "complete `.log`");
    advises(&d, "uploads.json");
    advises(&d, "re-collect only what matters");
    // The command is given once.
    assert_eq!(d.actions.iter().filter(|a| a.contains(COMMAND)).count(), 1);
}

#[test]
fn damaged_after_a_complete_collection_fails() {
    let log = log(Complete, Some(OTHER_HASH));
    let d = check(Some(&zip(Damaged)), Some(&log), Fail);
    says(&d, "likely damaged after collection");
    assert!(!d.conclusion.contains(NOT_COMPARED), "{d:?}");
    assert_eq!(
        d.actions,
        [
            "Re-copy the zip from the endpoint. Before re-collecting, compare the SHA-256 of the endpoint's copy with the log's `Container hash`. If the endpoint's copy does not match the log either, re-collect."
        ]
    );
}

#[test]
fn damaged_with_no_hash_in_the_log_compares_the_two_copies() {
    for zip in [zip(Damaged), unhashed(Damaged)] {
        let d = check(Some(&zip), Some(&log(Complete, None)), Fail);
        says(&d, "after collection");
        says(&d, "could not be confirmed");
        assert!(!d.conclusion.contains(NOT_COMPARED), "{d:?}");
        assert_eq!(
            d.actions,
            [format!(
                "Re-copy the zip from the endpoint. Before re-collecting, compare the SHA-256 of the endpoint's copy with the SHA-256 of your copy. {SAME_COPY}"
            )]
        );
    }
}

#[test]
fn damaged_in_quick_mode_says_the_hash_was_not_compared() {
    let d = check(Some(&unhashed(Damaged)), Some(&good_log()), Fail);
    says(&d, "could not be confirmed");
    says(&d, NOT_COMPARED);
    advises(&d, "with the log's `Container hash`");
    never_advises(&d, "--tempdir");
}

#[test]
fn partial_in_quick_mode_says_the_hash_was_not_compared() {
    let zip = ZipReport {
        sha256: None,
        ..zip_with(Partial, &["quick"])
    };
    let d = check(Some(&zip), Some(&good_log()), Warn);
    says(&d, NOT_COMPARED);
    let d = check(Some(&zip), Some(&log(Complete, None)), Warn);
    assert!(!d.conclusion.contains(NOT_COMPARED), "{d:?}");
}

#[test]
fn damaged_with_equal_hash_was_written_damaged() {
    for completion in [Complete, StoppedEarly] {
        let log = log(completion, Some(&HASH.to_uppercase()));
        let d = check(Some(&zip(Damaged)), Some(&log), Fail);
        says(&d, "when it was written");
        says(&d, "likely");
        advises(&d, COMMAND);
        advises(&d, EXAMPLE_NOTE);
    }
}

#[test]
fn damaged_with_log_that_stopped_early_fails() {
    let d = check(Some(&zip(Damaged)), Some(&log(StoppedEarly, None)), Fail);
    assert_eq!(
        d.conclusion,
        "The zip is damaged, and the log stops before the collection finished. The likely cause is that the collection was interrupted by a full disk, a removed drive, or a stopped process."
    );
    advises(&d, COMMAND);
    advises(&d, EXAMPLE_NOTE);
}

#[test]
fn damaged_with_full_disk_says_so_as_fact() {
    for log in [
        full_disk(log(StoppedEarly, None)),
        full_disk(log(StoppedEarly, Some(OTHER_HASH))),
        full_disk(log(Complete, None)),
        full_disk(good_log()),
        with(full_disk(good_log()), Severity::Critical, "memory-limit"),
    ] {
        let d = check(Some(&zip(Damaged)), Some(&log), Fail);
        says(&d, "disk full");
        assert!(!format!("{d:?}").contains("likely"), "{d:?}");
        advises(&d, COMMAND);
    }
}

const AFTER_COLLECTION: &str = "The collection finished, but the zip is damaged and no longer matches the log. It was likely damaged after collection.";
const RE_COPY: &str = "Re-copy the zip from the endpoint. Before re-collecting, compare the SHA-256 of the endpoint's copy with the log's `Container hash`. If the endpoint's copy does not match the log either, re-collect.";
const IF_SAME_HASH: &str = "If the endpoint's copy has the same hash as this file, re-collect:";

#[test]
fn different_hash_comes_before_the_cause_the_log_states() {
    let differs = || log(Complete, Some(OTHER_HASH));
    let starved = "close other programs on the endpoint first to free memory. If it fails again, collect fewer artifacts at a time.";
    for (log, says, re_collect) in [
        (
            full_disk(differs()),
            "Also, the log says disk full: the collection ran out of space.",
            format!("`{COMMAND}` {EXAMPLE_NOTE}"),
        ),
        (
            with(differs(), Severity::Critical, "crash"),
            "Also, the log reports a critical problem: Title of crash.",
            "start the collection again, then run this check on the new capture.".to_string(),
        ),
        (
            with(differs(), Severity::Critical, "memory-limit"),
            "Also, the log says the memory limit was reached.",
            starved.to_string(),
        ),
    ] {
        for zip in [zip(Damaged), bad_entries(2, &[])] {
            let d = check(Some(&zip), Some(&log), Fail);
            assert_eq!(d.conclusion, format!("{AFTER_COLLECTION} {says}"));
            assert_eq!(
                d.actions,
                [RE_COPY.to_string(), format!("{IF_SAME_HASH} {re_collect}")]
            );
        }
    }
    // Each cause is named, and the command is given once.
    let both = with(full_disk(differs()), Severity::Critical, "memory-limit");
    let d = check(Some(&zip(Damaged)), Some(&both), Fail);
    says(&d, "disk full");
    says(&d, "memory limit");
    assert_eq!(d.actions.len(), 3, "{d:?}");
    advises(&d, "close other programs");
}

#[test]
fn split_file_with_different_hash_keeps_the_full_disk_advice() {
    let log = full_disk(log(Complete, Some(OTHER_HASH)));
    let d = check(Some(&split()), Some(&log), Fail);
    advises(&d, "Re-collect to a drive with more free space:");
    never_advises(&d, IF_SAME_HASH);
}

#[test]
fn damaged_with_crash_or_memory_limit_names_it() {
    let crashed = with(good_log(), Severity::Critical, "crash");
    let d = check(Some(&zip(Damaged)), Some(&crashed), Fail);
    says(&d, "Title of crash");
    advises(&d, "Re-collect");
    never_advises(&d, "--tempdir");

    let starved = with(log(StoppedEarly, None), Severity::Critical, "memory-limit");
    let d = check(Some(&zip(Damaged)), Some(&starved), Fail);
    says(&d, "memory limit");
    assert_eq!(d.actions, [MEMORY_ACTION]);
}

#[test]
fn memory_limit_and_crash_are_both_reported_memory_first() {
    let both = with(
        with(good_log(), Severity::Critical, "crash"),
        Severity::Critical,
        "memory-limit",
    );
    for (state, verdict) in [(Intact, Warn), (Damaged, Fail)] {
        let d = check(Some(&zip(state)), Some(&both), verdict);
        says(&d, "memory limit");
        says(&d, "Title of crash");
        assert_eq!(
            d.actions,
            [
                MEMORY_ACTION,
                "After re-collecting, run this check on the new capture."
            ]
        );
    }
}

#[test]
fn stated_cause_of_an_early_stop_replaces_the_disk_advice() {
    for code in ["memory-limit", "crash"] {
        let log = with(log(StoppedEarly, None), Severity::Critical, code);
        let partial = zip_with(Partial, &["encrypted"]);
        for zip in [Some(&zip(Intact)), Some(&partial), None] {
            let d = check(zip, Some(&log), Warn);
            advises(&d, "Get the complete `.log` from the endpoint.");
            advises(&d, "e-collect");
            never_advises(&d, "--tempdir");
            never_advises(&d, "stops before the end");
            assert!(!format!("{d:?}").contains("full disk"), "{d:?}");
            assert!(!format!("{d:?}").contains("likely"), "{d:?}");
        }
    }
}

#[test]
fn damaged_with_unknown_cause_asks_for_the_log() {
    for log in [None, Some(log(Unknown, None))] {
        let d = check(Some(&zip(Damaged)), log.as_ref(), Fail);
        says(&d, "unknown");
        advises(&d, "`.log`");
        never_advises(&d, "--tempdir");
    }
}

#[test]
fn known_output_and_temp_folders_are_quoted() {
    let mut log = log(StoppedEarly, None);
    log.output_prefix = Some(r"D:\Out".to_string());
    log.temp_dir = Some(r"C:\Temp".to_string());
    let d = check(Some(&zip(Damaged)), Some(&log), Fail);
    advises(&d, r"`D:\Out`");
    advises(&d, r"`C:\Temp`");
}

#[test]
fn partial_warns_and_says_why() {
    for (code, why, action) in [
        ("encrypted", "encrypted", "decrypting"),
        ("unsupported-method", "compression", "Extract"),
        ("quick", "quick check", "without `--quick`"),
    ] {
        let zip = zip_with(Partial, &[code]);
        let d = check(Some(&zip), None, Warn);
        says(&d, "partly verified");
        says(&d, why);
        advises(&d, action);
        assert_eq!(d.actions.len(), 1, "{d:?}");
    }
}

#[test]
fn partial_with_equal_hash_says_the_file_is_as_written() {
    let zip = zip_with(Partial, &["encrypted"]);
    let d = check(Some(&zip), Some(&good_log()), Warn);
    says(&d, "exactly what the collector wrote");
    says(&d, "not fully checked");
}

#[test]
fn partial_adds_actions_for_log_problems() {
    let zip = zip_with(Partial, &["encrypted"]);
    let log = full_disk(log(Complete, Some(OTHER_HASH)));
    let d = check(Some(&zip), Some(&log), Warn);
    says(&d, "partly verified");
    says(&d, "disk full");
    assert!(!d.conclusion.contains("exactly what"), "{d:?}");
    advises(&d, "decrypting");
    advises(&d, COMMAND);
    advises(&d, "`Container hash`");
    assert_eq!(d.actions.len(), 3, "{d:?}");
}

#[test]
fn log_without_zip_warns_and_says_how_the_collection_ended() {
    for (log, text) in [
        (good_log(), "finished collection"),
        (log(StoppedEarly, None), "stopped early"),
        (full_disk(log(StoppedEarly, None)), "disk full"),
        (log(Unknown, None), "cannot show whether"),
    ] {
        let d = check(None, Some(&log), Warn);
        says(&d, "no zip");
        says(&d, text);
        advises(&d, "Get the capture zip");
    }
}

#[test]
fn log_without_zip_reports_other_problems() {
    let log = with(good_log(), Severity::Warning, "file-not-collected");
    let d = check(None, Some(&log), Warn);
    says(&d, "finished collection");
    says(&d, "gaps");
    advises(&d, "re-collect only what matters");
}

#[test]
fn nothing_to_check_warns() {
    let d = check(None, None, Warn);
    says(&d, "no zip");
}

const OVERWRITES: &str = "Extracting overwrites copies that share a name.";
const DO_NOT_RELY: &str =
    "Do not rely on the listed files, or on any copy extracted from this zip.";
const FAILED_WRITE: &str =
    "The likely cause is a failed write to the output drive during collection.";
const COPYING_WILL_NOT_HELP: &str =
    "The zip matches the log's hash, so copying it again will not help.";
const NOT_KNOWN_WHEN: &str = "It is not known whether this happened during collection or copying.";

/// The check of a real zip with a file split in two, the first piece damaged.
fn split() -> ZipReport {
    let dir = tempfile::tempdir().unwrap();
    let path = write_file(dir.path(), "HOST01.zip", &split_zip());
    zipcheck::check(&Source::file(&path).unwrap(), false, &|_| {}).unwrap()
}

/// A damaged zip with a readable directory of 10 entries.
fn bad_entries(count: u64, others: &[&'static str]) -> ZipReport {
    let mut zip = zip_with(Damaged, others);
    zip.entries = 10;
    let mut bad = finding(Severity::Critical, "bad-entry");
    bad.count = count;
    zip.findings.insert(0, bad);
    zip
}

fn different_drive() -> String {
    format!("Re-collect the listed files to a different drive: `{COMMAND}` {EXAMPLE_NOTE}")
}

#[test]
fn split_file_with_equal_hash_was_a_failed_write() {
    let zip = split();
    let d = check(
        Some(&zip),
        Some(&log(Complete, zip.sha256.as_deref())),
        Fail,
    );
    assert_eq!(
        d.conclusion,
        format!(
            "1 file inside the zip is damaged; the rest were verified. {FAILED_WRITE} {COPYING_WILL_NOT_HELP}"
        )
    );
    assert_eq!(
        d.actions,
        [format!("{DO_NOT_RELY} {OVERWRITES}"), different_drive()]
    );
    assert!(!format!("{d:?}").contains("full disk"), "{d:?}");
}

#[test]
fn split_file_without_a_hash_to_compare_does_not_mention_one() {
    for log in [None, Some(log(Unknown, None)), Some(log(Complete, None))] {
        let d = check(Some(&split()), log.as_ref(), Fail);
        assert_eq!(
            d.conclusion,
            format!("1 file inside the zip is damaged; the rest were verified. {FAILED_WRITE}")
        );
        assert_eq!(
            d.actions,
            [format!("{DO_NOT_RELY} {OVERWRITES}"), different_drive()]
        );
        assert!(!format!("{d:?}").contains("full disk"), "{d:?}");
    }
}

#[test]
fn split_file_with_different_hash_was_damaged_after_collection() {
    let d = check(Some(&split()), Some(&log(Complete, Some(OTHER_HASH))), Fail);
    says(&d, "likely damaged after collection");
    advises(&d, "Re-copy the zip");
    never_advises(&d, "--tempdir");
    assert!(!format!("{d:?}").contains("full disk"), "{d:?}");
}

#[test]
fn bad_entries_with_equal_hash_were_a_failed_write() {
    let mut log = good_log();
    log.output_prefix = Some(r"D:\Out".to_string());
    let d = check(Some(&bad_entries(3, &[])), Some(&log), Fail);
    assert_eq!(
        d.conclusion,
        format!(
            "3 files inside the zip are damaged; the rest were verified. {FAILED_WRITE} {COPYING_WILL_NOT_HELP}"
        )
    );
    assert_eq!(
        d.actions,
        [
            DO_NOT_RELY.to_string(),
            format!(
                r"{} This run wrote its output to `D:\Out`.",
                different_drive()
            ),
        ]
    );
}

#[test]
fn bad_entries_of_unknown_origin_ask_for_the_log_or_a_fresh_copy() {
    for log in [None, Some(log(Unknown, None)), Some(log(Complete, None))] {
        let d = check(Some(&bad_entries(2, &[])), log.as_ref(), Fail);
        assert_eq!(
            d.conclusion,
            format!("2 files inside the zip are damaged; the rest were verified. {NOT_KNOWN_WHEN}")
        );
        assert_eq!(d.actions.len(), 1, "{d:?}");
        advises(&d, "`.log`");
        advises(&d, "fresh copy");
        never_advises(&d, "--tempdir");
    }
}

#[test]
fn a_log_that_stopped_early_is_named_beside_damaged_entries() {
    let incomplete = "Also, the log is incomplete: it stops before the collection finished, so later artifacts may be missing.";
    let get_log = "Get the complete `.log` from the endpoint. If it also stops before the end, re-collect everything, not only the listed files.";
    for (zip, hash, cause) in [
        (split(), None, FAILED_WRITE),
        (bad_entries(2, &[]), Some(HASH), COPYING_WILL_NOT_HELP),
        (bad_entries(2, &[]), None, NOT_KNOWN_WHEN),
        (
            bad_entries(2, &[]),
            Some(OTHER_HASH),
            "It was likely damaged after collection.",
        ),
    ] {
        let d = check(Some(&zip), Some(&log(StoppedEarly, hash)), Fail);
        assert!(
            d.conclusion.ends_with(&format!("{cause} {incomplete}")),
            "{d:?}"
        );
        assert!(!d.conclusion.contains("The collection finished"), "{d:?}");
        assert_eq!(d.actions.last().unwrap(), get_log);
        assert!(!format!("{d:?}").contains("full disk"), "{d:?}");
    }

    // A cause that the log states is still named.
    let crashed = with(log(StoppedEarly, None), Severity::Critical, "crash");
    let d = check(Some(&split()), Some(&crashed), Fail);
    says(&d, "Title of crash");
    says(&d, incomplete);
    advises(&d, get_log);

    let d = check(Some(&split()), Some(&log(Complete, None)), Fail);
    assert!(!d.conclusion.contains("incomplete"), "{d:?}");
}

#[test]
fn the_rest_were_verified_is_said_only_when_true() {
    let claim = "the rest were verified";
    for (codes, not_verified) in [
        (&["encrypted"][..], "Encrypted files were not verified."),
        (
            &["unsupported-method"],
            "Files with an unsupported compression method were not verified.",
        ),
        (
            &["encrypted", "unsupported-method"],
            "Encrypted files and files with an unsupported compression method were not verified.",
        ),
    ] {
        let d = check(Some(&bad_entries(2, codes)), Some(&good_log()), Fail);
        assert!(!d.conclusion.contains(claim), "{d:?}");
        says(&d, "2 files inside the zip are damaged. ");
        says(&d, not_verified);
    }
    // There is no rest.
    let d = check(Some(&bad_entries(10, &[])), None, Fail);
    says(&d, "10 files inside the zip are damaged. ");
    assert!(!d.conclusion.contains(claim), "{d:?}");
}

#[test]
fn causes_the_log_states_are_named_beside_damaged_entries() {
    let full = full_disk(log(Complete, None));
    let starved = with(log(Complete, None), Severity::Critical, "memory-limit");
    let crashed = with(log(Complete, None), Severity::Critical, "crash");
    let both = with(full_disk(log(Complete, None)), Severity::Critical, "crash");
    for (log, texts) in [
        (full, &["disk full"][..]),
        (starved, &["memory limit"]),
        (crashed, &["Title of crash"]),
        (both, &["disk full", "Title of crash"]),
    ] {
        for hash in [None, Some(HASH), Some(OTHER_HASH)] {
            for others in [&[][..], &["split-file"]] {
                let mut log = log.clone();
                log.container_hash = hash.map(str::to_string);
                let d = check(Some(&bad_entries(2, others)), Some(&log), Fail);
                for text in texts {
                    says(&d, text);
                }
                advises(&d, "e-collect");
                let commands = d.actions.iter().filter(|a| a.contains(COMMAND)).count();
                assert!(commands <= 1, "{d:?}");
                if texts.contains(&"disk full") {
                    assert_eq!(commands, 1, "{d:?}");
                }
            }
        }
    }
}

#[test]
fn unreadable_directory_keeps_the_general_advice() {
    for code in ["truncated", "bad-directory"] {
        let zip = zip_with(Damaged, &[code]);
        let d = check(Some(&zip), Some(&good_log()), Fail);
        says(&d, "when it was written");
        let d = check(Some(&zip), None, Fail);
        says(&d, "unknown");
    }
}

#[test]
fn intact_with_repeated_names_warns_about_extracting() {
    let d = check(
        Some(&zip_with(Intact, &["duplicate-names"])),
        Some(&good_log()),
        Warn,
    );
    says(&d, "The zip is intact, but");
    says(&d, "extracting the zip can overwrite one copy with another");
    assert_eq!(d.actions.len(), 1);
    advises(&d, "share a name");
}

#[test]
fn overlapping_entries_are_not_blamed_on_the_disk() {
    let zip = zip_with(Damaged, &["overlapping-entries"]);
    let overlap = "Entries in the zip overlap, so its contents were not checked. The zip is damaged, or was made to mislead or overload tools.";
    let same = format!("{overlap} It matches the log's hash, so copying it again will not help.");
    for (log, conclusion, action) in [
        (None, overlap, "Copy it again from the endpoint"),
        (
            Some(log(Complete, Some(OTHER_HASH))),
            overlap,
            "Copy it again from the endpoint",
        ),
        (Some(good_log()), &*same, "Re-collect"),
    ] {
        let d = check(Some(&zip), log.as_ref(), Fail);
        assert_eq!(d.conclusion, conclusion);
        assert_eq!(d.actions.len(), 2, "{d:?}");
        advises(&d, "Do not extract this zip.");
        advises(&d, action);
        assert!(!format!("{d:?}").contains("full disk"), "{d:?}");
    }
}

#[test]
fn a_file_that_is_not_a_zip_is_not_blamed_on_the_disk() {
    let zip = zip_with(Damaged, &["not-a-zip"]);
    let empty = ZipReport {
        size: 0,
        ..zip.clone()
    };
    let again = "Download or copy the zip again, then run this check on the new file.";
    for (zip, says) in [
        (&zip, "This file does not look like a zip."),
        (&empty, "This file is empty."),
    ] {
        for log in [None, Some(log(Complete, Some(OTHER_HASH)))] {
            let d = check(Some(zip), log.as_ref(), Fail);
            assert_eq!(d.conclusion, says);
            assert_eq!(d.actions, [again]);
        }
        // What the log states is a fact, but it need not explain the file.
        let d = check(Some(zip), Some(&log(StoppedEarly, None)), Fail);
        assert_eq!(
            d.conclusion,
            format!("{says} Also, the log is incomplete: it stops before the collection finished.")
        );
        assert_eq!(
            d.actions,
            [
                again,
                "If the endpoint's copy has the same hash as this file, re-collect."
            ]
        );
        let d = check(Some(zip), Some(&full_disk(log(StoppedEarly, None))), Fail);
        assert!(d.conclusion.starts_with(says), "{d:?}");
        assert!(
            d.conclusion.contains("Also, the log says disk full"),
            "{d:?}"
        );
        assert_eq!(d.actions[0], again);
        assert!(d.actions[1].starts_with(IF_SAME_HASH), "{d:?}");
        assert_eq!(d.actions.len(), 2, "{d:?}");
    }
}

#[test]
fn pass_counts_the_warnings_in_the_log() {
    let passed = "The zip is intact and matches the log's hash.";
    let warned = with(good_log(), Severity::Warning, "unrecognized");
    let d = check(Some(&zip(Intact)), Some(&warned), Pass);
    assert_eq!(
        d.conclusion,
        format!("{passed} The log also has 1 warning that does not change this result; review it.")
    );
    assert!(d.actions.is_empty(), "{d:?}");

    let mut warned = with(warned, Severity::Warning, "file-not-scanned");
    warned.findings[0].count = 4;
    let d = check(Some(&zip(Intact)), Some(&warned), Pass);
    assert_eq!(
        d.conclusion,
        format!(
            "{passed} The log also has 5 warnings that do not change this result; review them."
        )
    );

    let quiet = with(good_log(), Severity::Harmless, "protected-process");
    let d = check(Some(&zip(Intact)), Some(&quiet), Pass);
    assert_eq!(d.conclusion, passed);
}

#[test]
fn copies_with_one_name_are_not_counted_as_files() {
    let mut zip = bad_entries(3, &["split-file"]);
    zip.findings[0].examples = vec!["a".to_string(), "b".to_string()];
    let d = check(Some(&zip), None, Fail);
    says(
        &d,
        "3 entries inside the zip are damaged; the rest were verified.",
    );

    // One damaged piece each of three files.
    zip.findings[0].examples.push("c".to_string());
    let d = check(Some(&zip), None, Fail);
    says(
        &d,
        "3 files inside the zip are damaged; the rest were verified.",
    );
}
