use std::io::Cursor;

use velocheck::log::{analyze, parse::clean};
use velocheck::model::{Completion, LogFormat, LogReport};

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn run(log: impl AsRef<[u8]>, embedded: bool) -> Option<LogReport> {
    analyze(Cursor::new(log.as_ref()), embedded).unwrap()
}

fn text(messages: &[&str]) -> LogReport {
    let log: String = messages
        .iter()
        .map(|m| format!("[INFO] 2026-01-01T00:00:00Z {m}\r\n"))
        .collect();
    run(log, false).expect("a Velociraptor log")
}

#[test]
fn text_complete() {
    let log = format!(
        "[INFO] 2026-01-01T00:00:00Z Starting collection on HOST01\n\
         [INFO] 2026-01-01T00:05:00Z Container hash {HASH}\n"
    );
    let report = run(log, false).unwrap();
    assert_eq!(report.format, LogFormat::Text);
    assert_eq!(report.completion, Completion::Complete);
    assert_eq!(report.container_hash.as_deref(), Some(HASH));
    assert_eq!(report.started.as_deref(), Some("2026-01-01T00:00:00Z"));
    assert_eq!(report.ended.as_deref(), Some("2026-01-01T00:05:00Z"));
    assert_eq!(report.lines, 2);
    assert!(!report.out_of_space);
    assert!(report.findings.is_empty());
}

#[test]
fn text_cut_off() {
    let last = r"Collecting file C:\Windows\a into /uploads/a (10 bytes)";
    let report = text(&["Starting collection on HOST01", last]);
    assert_eq!(report.completion, Completion::StoppedEarly);
    assert_eq!(report.container_hash, None);
    assert_eq!(report.last_message.as_deref(), Some(last));
}

#[test]
fn text_facts() {
    let report = text(&[
        "Output Prefix : D:",
        r"VQL will switch to tempfile backing on C:\T\VQL_x_.jsonl123",
    ]);
    assert_eq!(report.output_prefix.as_deref(), Some("D:"));
    assert_eq!(report.temp_dir.as_deref(), Some(r"C:\T"));
}

#[test]
fn temp_dir_from_removed_tempfile() {
    let report = text(&[r"tempfile: removed tempfile C:\T\VQL_x_.jsonl123"]);
    assert_eq!(report.temp_dir.as_deref(), Some(r"C:\T"));
}

#[test]
fn temp_dir_at_drive_root_keeps_separator() {
    let report = text(&[r"tempfile: removed tempfile E:\VQL_x_.jsonl123"]);
    assert_eq!(report.temp_dir.as_deref(), Some(r"E:\"));
}

#[test]
fn facts_inside_collected_paths_are_ignored() {
    let report = text(&[&format!(
        r"Collecting file C:\a\Container hash {HASH} into /uploads/a (1 bytes)"
    )]);
    assert_eq!(report.container_hash, None);
    assert_eq!(report.completion, Completion::StoppedEarly);
}

#[test]
fn empty_and_continued_messages() {
    let log = "[INFO] 2026-01-01T00:00:00Z Query Stats:\n\
               {\"rows\": 1}\n\
               [INFO] 2026-01-01T00:01:00Z\n";
    let report = run(log, false).unwrap();
    assert_eq!(report.format, LogFormat::Text);
    assert_eq!(report.lines, 3);
    assert_eq!(report.last_message.as_deref(), Some("{\"rows\": 1}"));
    assert_eq!(report.ended.as_deref(), Some("2026-01-01T00:01:00Z"));
}

#[test]
fn json_complete() {
    let start =
        r#"{"level":"info","msg":"Starting collection on HOST01\n","time":"2026-01-01T00:00:00Z"}"#;
    let done = r#"{"level":"info","msg":"Collection completed in 229 Seconds\n","time":"2026-01-01T00:03:49Z"}"#;

    let report = run(format!("{start}\n{done}\n"), false).unwrap();
    assert_eq!(report.format, LogFormat::JsonLines);
    assert_eq!(report.completion, Completion::Complete);
    assert_eq!(report.started.as_deref(), Some("2026-01-01T00:00:00Z"));
    assert_eq!(report.ended.as_deref(), Some("2026-01-01T00:03:49Z"));
    assert_eq!(
        report.last_message.as_deref(),
        Some("Collection completed in 229 Seconds")
    );

    let report = run(format!("{start}\n"), false).unwrap();
    assert_eq!(report.completion, Completion::StoppedEarly);
}

#[test]
fn embedded_is_unknown() {
    let log = r#"{"level":"DEFAULT","message":"Starting collection on HOST01"}"#;
    let report = run(log, true).unwrap();
    assert_eq!(report.format, LogFormat::Embedded);
    assert_eq!(report.completion, Completion::Unknown);
    assert_eq!(
        report.last_message.as_deref(),
        Some("Starting collection on HOST01")
    );
}

#[test]
fn extracted_embedded_log_is_unknown() {
    let log = r#"{"level":"DEFAULT","message":"Starting collection on HOST01"}"#;
    let report = run(log, false).unwrap();
    assert_eq!(report.format, LogFormat::Embedded);
    assert_eq!(report.completion, Completion::Unknown);
}

#[test]
fn unrelated_log_is_none() {
    assert!(run("Jan  1 00:00:00 HOST01 sshd[1]: session opened\n", false).is_none());
    assert!(run("{\"event\":\"boot\"}\n", false).is_none());
    assert!(run("", false).is_none());
}

#[test]
fn only_first_50_non_empty_lines_identify_a_log() {
    let log_line = "[INFO] 2026-01-01T00:00:00Z Starting collection on HOST01\n";
    let banner = |n| "banner\n\n".repeat(n) + log_line;
    assert_eq!(run(banner(49), false).unwrap().lines, 99);
    assert!(run(banner(50), false).is_none());
}

#[test]
fn invalid_utf8_and_blank_messages_ok() {
    let log = b"\xef\xbb\xbf[INFO] 2026-01-01T00:00:00Z \n\n\
                [INFO] 2026-01-01T00:00:01Z bad \xff\xfe name\n";
    let report = run(log, false).unwrap();
    assert_eq!(report.lines, 3);
    assert_eq!(report.started.as_deref(), Some("2026-01-01T00:00:00Z"));
    assert_eq!(
        report.last_message.as_deref(),
        Some("bad \u{fffd}\u{fffd} name")
    );
}

#[test]
fn line_over_1mib_is_capped() {
    let log = format!(
        "[INFO] 2026-01-01T00:00:00Z {}\n[INFO] 2026-01-01T00:00:01Z Container hash {HASH}\n",
        "a".repeat(3 << 20)
    );
    let report = run(&log, false).unwrap();
    assert_eq!(report.lines, 2);
    assert_eq!(report.container_hash.as_deref(), Some(HASH));

    let cut_off = &log[..log.find('\n').unwrap()];
    let report = run(cut_off, false).unwrap();
    let prefix = "[INFO] 2026-01-01T00:00:00Z ".len();
    assert_eq!(report.last_message.unwrap().len(), (1 << 20) - prefix);
}

#[test]
fn clean_strips_escapes() {
    let cleaned = clean("\x1b[31m<red>Bad</>\u{202e}");
    assert_eq!(cleaned, "Bad");
    assert_eq!(clean("a\tb\x07 <unknown> \u{2066}c"), "a b <unknown> c");
}
