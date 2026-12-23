use velocheck::diagnose::diagnose;
use velocheck::model::{
    Completion, Diagnosis, Finding, LogFormat, LogReport, Severity, Verdict, ZipReport, ZipState,
};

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
        example: None,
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
    says(&d, "cannot show whether the collection finished");
    assert!(d.actions.is_empty(), "{d:?}");
}

#[test]
fn log_gaps_warn() {
    for code in [
        "file-not-collected",
        "timeout",
        "corrupt-source",
        "possible-resource-limit",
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
fn unrecognized_alone_passes() {
    let log = with(good_log(), Severity::Warning, "unrecognized");
    check(Some(&zip(Intact)), Some(&log), Pass);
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
        full_disk(good_log()),
        with(full_disk(good_log()), Severity::Critical, "memory-limit"),
    ] {
        let d = check(Some(&zip(Damaged)), Some(&log), Fail);
        says(&d, "disk full");
        assert!(!format!("{d:?}").contains("likely"), "{d:?}");
        advises(&d, COMMAND);
    }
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
