#[allow(dead_code)]
mod common;

use std::io::Read;
use std::path::Path;
use std::process::{Command as Process, Stdio};

use assert_cmd::Command;
use sha2::{Digest, Sha256};
use velocheck::discover::{CaptureReport, RunReport};
use velocheck::model::{
    Completion, Diagnosis, Finding, LogFormat, LogReport, Severity, Verdict, ZipReport, ZipState,
};
use velocheck::render;

use common::{CAPTURE, split_zip, stored_zip, truncate, write_file};

const ESC: char = '\x1b';

/// Runs the binary with no color settings from the environment.
fn velocheck() -> Command {
    let mut command = Command::cargo_bin("velocheck").unwrap();
    for name in ["NO_COLOR", "CLICOLOR", "CLICOLOR_FORCE"] {
        command.env_remove(name);
    }
    command
}

/// The exit code and stdout of a run on `args`. Nothing may be on stderr.
#[track_caller]
fn run(command: &mut Command) -> (i32, String) {
    let output = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.is_empty(), "{stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    (output.status.code().unwrap(), stdout)
}

fn check(args: &[&str], paths: &[&Path]) -> (i32, String) {
    run(velocheck().args(args).args(paths))
}

/// A log whose lines follow the two that identify it.
fn log(lines: &[&str]) -> Vec<u8> {
    let mut text = "[INFO] 2026-01-01T00:00:00Z This is Velociraptor\n".to_string();
    for line in lines {
        text += &format!("[INFO] 2026-01-01T00:00:01Z {line}\n");
    }
    text.into_bytes()
}

const HARMLESS: &str = "token: OpenProcess for pid 4: Access is denied";

#[test]
fn exit_codes() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    let good = write_file(dir.path(), "good.zip", &zip);
    let cut = write_file(dir.path(), "cut.zip", truncate(&zip, 60));
    let missing = dir.path().join("missing.zip");

    let (code, out) = check(&[], &[&good]);
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("PASS  "), "{out}");
    assert!(out.ends_with("\n1 passed, 0 warned, 0 failed\n"), "{out}");

    let (code, out) = check(&["--quick"], &[&good]);
    assert_eq!(code, 1, "{out}");
    assert!(out.starts_with("WARN  "), "{out}");
    assert!(out.contains("not fully verified"), "{out}");

    let (code, out) = check(&[], &[&cut]);
    assert_eq!(code, 2, "{out}");
    assert!(out.starts_with("FAIL  "), "{out}");
    assert!(out.ends_with("\n0 passed, 0 warned, 1 failed\n"), "{out}");

    let (code, out) = check(&[], &[&missing]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("ERROR     "), "{out}");
    assert!(out.contains("Nothing to check was found."), "{out}");

    // An input that cannot be read outranks a failure, and both are printed.
    let (code, out) = check(&[], &[&cut, &missing]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("FAIL  "), "{out}");
    assert!(out.contains("ERROR     "), "{out}");
    assert!(
        out.ends_with("\n0 passed, 0 warned, 1 failed, 1 error\n"),
        "{out}"
    );
}

#[test]
fn skipped_items_are_printed_when_nothing_is_found() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("results")).unwrap();
    write_file(dir.path(), "collection_context.json", b"{}");

    let (code, out) = check(&[], &[dir.path()]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("SKIPPED   "), "{out}");
    assert!(out.contains("results"), "{out}");
    assert!(
        out.ends_with("\nWARNING   Nothing to check was found.\n"),
        "{out}"
    );
}

#[test]
fn usage_errors_exit_3_and_help_exits_0() {
    for args in [&[][..], &["--nonsense", "x"]] {
        let output = velocheck().args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(3), "{args:?}");
        assert!(!output.stderr.is_empty());
    }
    let (code, out) = check(&["--help"], &[]);
    assert_eq!(code, 0);
    assert!(out.contains("<file-or-folder>..."), "{out}");
    for flag in ["--filter", "--quick", "--verbose", "--json", "--no-color"] {
        assert!(out.contains(flag), "{out}");
    }
    assert!(out.contains("not fully verified"), "{out}");
    assert!(out.contains("harmless messages"), "{out}");
    let (code, out) = check(&["--version"], &[]);
    assert_eq!(code, 0);
    assert!(out.contains(env!("CARGO_PKG_VERSION")), "{out}");
}

#[test]
fn no_ansi_when_piped() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    let cut = write_file(dir.path(), "cut.zip", truncate(&zip, 60));
    // Makes the output colored as on a terminal.
    let forced = || {
        let mut command = velocheck();
        command.env("CLICOLOR_FORCE", "1").arg(&cut);
        command
    };

    assert!(!check(&[], &[&cut]).1.contains(ESC));
    assert!(run(&mut forced()).1.contains(ESC));
    assert!(!run(forced().arg("--no-color")).1.contains(ESC));
    assert!(!run(forced().env("NO_COLOR", "1")).1.contains(ESC));
}

#[test]
fn json_is_valid() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    // Unix allows control characters in file names.
    let name = if cfg!(unix) {
        "a\x1b[2J\u{9b}b.zip"
    } else {
        "ab.zip"
    };
    let path = write_file(dir.path(), name, &zip);

    let (code, out) = check(&["--json"], &[&path]);
    assert_eq!(code, 0, "{out}");
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json["captures"][0]["diagnosis"]["verdict"], "Pass");
    // The name is unchanged, but no control character reaches the terminal.
    assert_eq!(
        json["captures"][0]["name"],
        path.display().to_string().as_str()
    );
    assert!(!out.chars().any(|c| c.is_control() && c != '\n'), "{out:?}");
    if cfg!(unix) {
        assert!(out.contains(r"\u001b"), "{out}");
        assert!(out.contains(r"\u009b"), "{out}");
    }
}

#[test]
fn json_says_on_stderr_when_nothing_is_found() {
    let output = velocheck()
        .args(["--json", "no-such-file.zip"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["errors"].as_array().unwrap().len(), 1);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Nothing to check was found."), "{stderr}");
}

#[test]
fn harmless_hidden_until_verbose() {
    let dir = tempfile::tempdir().unwrap();
    let zip = write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));
    write_file(dir.path(), "C.log", &log(&[HARMLESS, HARMLESS]));

    let (_, out) = check(&[], &[&zip]);
    assert!(
        out.contains("harmless: 2 messages hidden (--verbose to show)"),
        "{out}"
    );
    assert!(!out.contains("OpenProcess"), "{out}");

    let (_, out) = check(&["--verbose"], &[&zip]);
    assert!(!out.contains("hidden"), "{out}");
    assert!(out.contains("HARMLESS  "), "{out}");
    assert!(out.contains("(x2)"), "{out}");
    assert!(out.contains("OpenProcess"), "{out}");
}

#[test]
fn log_facts_and_hash_are_shown() {
    let dir = tempfile::tempdir().unwrap();
    let zip = write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));
    write_file(dir.path(), "C.log", &log(&[r"Output Prefix : D:\"]));

    let (_, out) = check(&[], &[&zip]);
    let hash = out
        .lines()
        .find_map(|line| line.strip_prefix("  SHA-256   "))
        .unwrap();
    assert_eq!(hash.len(), 64, "{out}");
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()), "{out}");
    assert!(out.contains(r"INFO      Output folder D:\"), "{out}");
    // The log stopped early, so its last time is not the collection's end.
    assert!(
        out.contains(
            "INFO      Collection started 2026-01-01T00:00:00Z, last log entry 2026-01-01T00:00:01Z"
        ),
        "{out}"
    );
    // Nothing is said about a temp folder that the log does not state.
    assert!(!out.contains("Temp folder"), "{out}");
    assert!(!out.contains(", temp folder"), "{out}");
}

#[test]
fn children_are_indented() {
    let dir = tempfile::tempdir().unwrap();
    let inner = stored_zip(CAPTURE);
    let cut = truncate(&inner, 60);
    let bundle = stored_zip(&[("a.zip", &inner), ("b.zip", cut)]);
    let path = write_file(dir.path(), "all.zip", &bundle);

    let (code, out) = check(&[], &[&path]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("\n  PASS  a.zip"), "{out}");
    assert!(out.contains("\n  FAIL  b.zip"), "{out}");
    assert!(out.contains("\n    RESULT    "), "{out}");
    assert!(out.ends_with("\n1 passed, 0 warned, 1 failed\n"), "{out}");
}

#[test]
fn closed_pipe_ends_quietly() {
    // Far more output than a pipe holds, so writing has to fail. Too many
    // arguments would do the same, but Windows limits a command line's length.
    let dir = tempfile::tempdir().unwrap();
    for number in 0..1000 {
        write_file(dir.path(), &format!("{number}.zip"), b"not a zip");
    }
    let mut child = Process::new(assert_cmd::cargo::cargo_bin("velocheck"))
        .arg(dir.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut start = [0; 16];
    child.stdout.take().unwrap().read_exact(&mut start).unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(stderr, "");
    assert_eq!(child.wait().unwrap().code(), Some(2));
}

#[test]
fn usage_errors_are_cleaned() {
    for args in [
        &["--x\x1b]0;owned\x07"][..],
        &["a.zip", "--quick=\x1b[2J\u{9b}31m"],
    ] {
        let output = velocheck()
            .env("CLICOLOR_FORCE", "1")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3), "{args:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.starts_with("error: "), "{stderr:?}");
        assert!(stderr.lines().count() > 1, "{stderr:?}");
        assert!(
            !stderr.chars().any(|c| c.is_control() && c != '\n'),
            "{stderr:?}"
        );
    }
}

#[test]
fn split_file_is_explained() {
    let dir = tempfile::tempdir().unwrap();
    let zip = split_zip();
    let path = write_file(dir.path(), "C.zip", &zip);
    let hash: String = Sha256::digest(&zip)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let container = format!("Container hash {hash}");
    write_file(dir.path(), "C.log", &log(&[&container]));

    let (code, out) = check(&[], &[&path]);
    assert_eq!(code, 2, "{out}");
    for text in [
        "CRITICAL  Damaged files in the zip\n            uploads/auto/C%3A/big.db\n",
        "CRITICAL  Damaged files that were written more than once\n            uploads/auto/C%3A/big.db\n",
        "RESULT    1 file inside the zip is damaged; the rest were verified.",
        r"`Collector.exe -- --tempdir E:\Temp --args OutputPrefix=E:\`",
    ] {
        assert!(out.contains(text), "{text}: {out}");
    }
    assert!(!out.contains("full disk"), "{out}");
}

/// A report with the given text in every place that can hold untrusted text.
fn report_of(text: &str) -> RunReport {
    let finding = |severity| Finding {
        severity,
        code: "test",
        title: format!("title {text}"),
        count: 1,
        examples: vec![format!("example {text}")],
        examples_dropped: false,
    };
    let zip = ZipReport {
        state: ZipState::Damaged,
        sha256: Some("ab".repeat(32)),
        size: 1_800_000_000,
        entries: 412,
        is_capture: true,
        findings: vec![finding(Severity::Critical)],
    };
    let log = LogReport {
        format: LogFormat::Text,
        completion: Completion::Complete,
        container_hash: None,
        output_prefix: Some(format!("output {text}")),
        temp_dir: Some(format!("temp {text}")),
        started: Some(format!("start {text}")),
        ended: Some(format!("end {text}")),
        last_message: None,
        lines: 1,
        out_of_space: false,
        findings: vec![finding(Severity::Warning)],
    };
    RunReport {
        captures: vec![CaptureReport {
            name: format!("name {text}"),
            zip: Some(zip),
            log: Some(log),
            diagnosis: Diagnosis {
                verdict: Verdict::Fail,
                conclusion: format!("conclusion {text}"),
                actions: vec![format!("action {text}")],
            },
            children: Vec::new(),
        }],
        errors: vec![format!("error {text}")],
        skipped: vec![format!("skip {text}")],
        filtered_out: 0,
    }
}

fn rendered(report: &RunReport) -> String {
    let mut out = Vec::new();
    render::text(report, false, 100, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

fn finding_of(code: &'static str, count: u64, examples: &[String]) -> Finding {
    Finding {
        severity: Severity::Warning,
        code,
        title: "Title".to_string(),
        count,
        examples: examples.to_vec(),
        examples_dropped: false,
    }
}

/// The lines printed for a log finding, without styles or indentation. The
/// first is its title.
fn log_lines(finding: Finding, verbose: bool) -> Vec<String> {
    let mut report = report_of("x");
    let capture = &mut report.captures[0];
    capture.zip = None;
    capture.log.as_mut().unwrap().findings = vec![finding];
    warning_lines(&report, verbose)
}

/// The same for a zip finding.
fn zip_lines(finding: Finding, verbose: bool) -> Vec<String> {
    let mut report = report_of("x");
    let capture = &mut report.captures[0];
    capture.zip.as_mut().unwrap().findings = vec![finding];
    capture.log.as_mut().unwrap().findings.clear();
    warning_lines(&report, verbose)
}

fn warning_lines(report: &RunReport, verbose: bool) -> Vec<String> {
    let mut out = Vec::new();
    render::text(report, verbose, 100, &mut out).unwrap();
    let out = anstream::adapter::strip_bytes(&out).into_vec();
    let out = String::from_utf8(out).unwrap();
    out.lines()
        .map(str::trim)
        .skip_while(|line| !line.starts_with("WARNING"))
        .take_while(|line| !line.starts_with("INFO"))
        .map(str::to_string)
        .collect()
}

const ZIP_CODES: [&str; 4] = [
    "overlapping-entries",
    "bad-entry",
    "split-file",
    "duplicate-names",
];
const LOG_CODES: [&str; 3] = ["file-not-collected", "file-not-parsed", "file-not-scanned"];

#[test]
fn files_to_review_are_listed() {
    let files: Vec<_> = (0..12).map(|n| format!("file {n}")).collect();
    let assert_listed = |lines: fn(Finding, bool) -> Vec<String>, code, more: &str| {
        let finding = finding_of(code, 12, &files);
        let short = lines(finding.clone(), false);
        assert_eq!(short[0], "WARNING   Title (x12)");
        assert_eq!(short[1..11], files[..10], "{code}");
        assert_eq!(short[11..], [more]);
        assert_eq!(lines(finding, true)[1..], files, "{code}");
    };
    for code in ZIP_CODES {
        assert_listed(
            zip_lines,
            code,
            "... and 2 more (--verbose shows up to 100)",
        );
    }
    for code in LOG_CODES {
        let more = "... and 2 more messages (--verbose shows up to 100)";
        assert_listed(log_lines, code, more);
    }
}

#[test]
fn files_beyond_the_stored_examples_are_counted() {
    let files: Vec<_> = (0..100).map(|n| format!("file {n}")).collect();
    let mut finding = finding_of("bad-entry", 150, &files);
    // The other 50 only repeat names that are listed.
    assert_eq!(zip_lines(finding.clone(), true)[1..], files);

    finding.examples_dropped = true;
    let lines = zip_lines(finding.clone(), false);
    let more = "... and 140 more (--verbose shows up to 100)";
    assert_eq!(lines.last().unwrap(), more);
    let lines = zip_lines(finding.clone(), true);
    assert_eq!(lines[1..101], files);
    assert_eq!(lines[101..], ["... and 50 more"]);

    finding.count = 101;
    let lines = log_lines(finding, true);
    assert_eq!(lines[101..], ["... and 1 more message"]);
}

#[test]
fn other_findings_show_one_example() {
    let messages = ["first".to_string(), "second".to_string()];
    let finding = finding_of("timeout", 7, &messages);
    assert_eq!(
        log_lines(finding.clone(), false),
        [
            "WARNING   Title (x7)   e.g. first",
            "... and 6 more messages (--verbose shows up to 100)"
        ]
    );
    assert_eq!(
        log_lines(finding, true),
        ["WARNING   Title (x7)", "first", "second"]
    );
    // Repeats of the same message leave nothing out.
    let repeated = finding_of("timeout", 7, &messages[..1]);
    assert_eq!(
        log_lines(repeated, false),
        ["WARNING   Title (x7)   e.g. first"]
    );
}

#[test]
fn different_names_that_were_cut_alike_are_all_listed() {
    let cut = "a…".to_string();
    let lines = zip_lines(finding_of("bad-entry", 2, &[cut.clone(), cut]), false);
    assert_eq!(lines, ["WARNING   Title (x2)", "a…", "a…"]);
}

#[test]
fn only_the_path_is_shown_when_it_is_certain() {
    for (code, message, shown) in [
        (
            "file-not-collected",
            r"upload: Unable to open C:\a b\c.dat: open C:\a b\c.dat: Access is denied.",
            r"C:\a b\c.dat",
        ),
        (
            "file-not-parsed",
            r"parse_ese: Unable to open file \\?\GLOBALROOT\a.dat: Access is denied.",
            r"\\?\GLOBALROOT\a.dat",
        ),
        (
            "file-not-parsed",
            r"Unable to open file C:\a.txt:stream: Access is denied.",
            r"C:\a.txt:stream",
        ),
        (
            "file-not-scanned",
            r"yara: Failed to open C:\a\b.dll with accessor auto: Access is denied.",
            r"C:\a\b.dll",
        ),
    ] {
        let lines = log_lines(finding_of(code, 1, &[message.to_string()]), false);
        assert_eq!(lines, ["WARNING   Title", shown], "{message}");
    }
    for (code, message) in [
        // No reason after the path, so its end is not known.
        (
            "file-not-scanned",
            r"yara: Failed to open C:\a.dll for reading",
        ),
        // Outside Windows a path can hold the separator.
        ("file-not-parsed", "Unable to open file /tmp/a: b: denied"),
        ("file-not-collected", "upload: Unable to open x: denied"),
        // Not a message, so nothing is cut from it.
        ("bad-entry", r"Unable to open C:\a: b"),
    ] {
        let lines = log_lines(finding_of(code, 1, &[message.to_string()]), false);
        assert_eq!(lines, ["WARNING   Title", message]);
    }
}

#[test]
fn a_file_with_two_messages_is_listed_once() {
    let messages = [
        r"Unable to open file C:\a.dat: Access is denied.".to_string(),
        r"parse_ese: Unable to open file C:\a.dat: Access is denied.".to_string(),
    ];
    let lines = log_lines(finding_of("file-not-parsed", 2, &messages), false);
    assert_eq!(lines, ["WARNING   Title (x2)", r"C:\a.dat"]);
}

#[test]
fn facts_come_before_harmless_messages() {
    let mut report = report_of("x");
    report.captures[0].log.as_mut().unwrap().findings[0].severity = Severity::Harmless;
    for (verbose, harmless) in [(false, "harmless: 1 message hidden"), (true, "HARMLESS")] {
        let mut out = Vec::new();
        render::text(&report, verbose, 100, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        let facts = out.find("Collection started").unwrap();
        assert!(facts < out.find(harmless).unwrap(), "{out}");
    }
}

#[test]
fn text_is_wrapped_to_the_given_width() {
    let mut report = report_of("x");
    report.captures[0].diagnosis.conclusion = "word ".repeat(50);
    let longest_result = |width| {
        let mut out = Vec::new();
        render::text(&report, false, width, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        let lines = out.lines().filter(|line| line.contains("word word"));
        lines.map(str::len).max().unwrap()
    };
    assert!((30..=40).contains(&longest_result(40)));
    assert!((110..=120).contains(&longest_result(120)));
}

#[test]
fn render_colors() {
    let out = rendered(&report_of("x"));
    let red = "\x1b[31m";
    let yellow = "\x1b[33m";
    let cyan = "\x1b[36m";
    let bold = "\x1b[1m";
    for (style, word) in [
        (red, "FAIL"),
        (red, "CRITICAL"),
        (red, "ERROR"),
        (yellow, "WARNING"),
        (yellow, "SKIPPED"),
        (cyan, "INFO"),
        (bold, "ACTION"),
    ] {
        assert!(out.contains(&format!("{style}{word}")), "{word}: {out:?}");
    }
    assert!(out.contains("1.8 GB, 412 entries"), "{out}");
    assert!(out.contains("Output folder output x, temp folder temp x"));
    assert!(out.contains("Collection started start x, ended end x"));
}

#[test]
fn pass_is_green_and_harmless_is_dim() {
    let mut report = report_of("x");
    let capture = &mut report.captures[0];
    capture.diagnosis.verdict = Verdict::Pass;
    capture.log.as_mut().unwrap().findings[0].severity = Severity::Harmless;
    let mut out = Vec::new();
    render::text(&report, true, 100, &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("\x1b[32mPASS"), "{out:?}");
    assert!(out.contains("\x1b[2mHARMLESS"), "{out:?}");
}

#[test]
fn a_zip_that_is_not_a_capture_is_counted_as_such() {
    let dir = tempfile::tempdir().unwrap();
    let plain = stored_zip(&[("notes.txt", b"hello")]);
    let path = write_file(dir.path(), "plain.zip", &plain);

    let (code, out) = check(&[], &[&path]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 entry\n"), "{out}");
    assert!(
        out.ends_with("\n0 passed, 0 warned, 0 failed, intact zips that are not captures: 1\n"),
        "{out}"
    );
}

#[test]
fn hostile_names() {
    let out = rendered(&report_of(
        "\x1b[2J\x1b]0;owned\x07\u{9b}31m\u{202e}\r\nPASS",
    ));
    assert!(
        !out.contains(['\x07', '\r', '\u{9b}', '\u{202e}']),
        "{out:?}"
    );
    // The only escape sequences left are the styles.
    for sequence in out.split(ESC).skip(1) {
        let style = sequence.strip_prefix('[').and_then(|s| s.split_once('m'));
        assert!(
            style.is_some_and(|(code, _)| code.bytes().all(|b| b.is_ascii_digit())),
            "{sequence:?}"
        );
    }
    // A line break in a name cannot start a line that looks like a result.
    assert!(!out.lines().any(|line| line.starts_with("PASS")), "{out}");
    for place in [
        "name",
        "title",
        "example",
        "output",
        "temp",
        "start",
        "end",
        "conclusion",
        "action",
        "error",
        "skip",
    ] {
        assert!(out.contains(place), "{place}: {out}");
    }
}

#[test]
fn empty_folder_beside_a_good_capture_exits_3() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let good = write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));
    let (code, out) = check(&[], &[&empty, &good]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("PASS  "), "{out}");
    assert!(out.contains("ERROR     "), "{out}");
    assert!(out.contains("no capture zip or log"), "{out}");
}

#[test]
fn filter_is_applied_and_counted() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    write_file(dir.path(), "HOST01.zip", &zip);
    write_file(dir.path(), "HOST02.zip", truncate(&zip, 60));

    let (code, out) = check(&["--filter", "*host01*"], &[dir.path()]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.ends_with("\n1 passed, 0 warned, 0 failed, 1 filtered out\n"),
        "{out}"
    );

    let (code, out) = check(&["--json", "--filter", "*host01*"], &[dir.path()]);
    assert_eq!(code, 0, "{out}");
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json["filtered_out"], 1);

    let (code, out) = check(&["--filter", "HOST03*"], &[dir.path()]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("matches the filter"), "{out}");

    let output = velocheck()
        .args(["--filter", "captures/*.zip"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot have a folder"), "{stderr}");
}
