#[allow(dead_code)]
mod common;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use sha2::{Digest, Sha256};
use velocheck::discover::{CaptureReport, Options, RunReport, run};
use velocheck::model::{LogFormat, Verdict, ZipState};
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipWriter};

use CompressionMethod::{Deflated, Stored};
use Verdict::{Fail, Pass, Warn};
use common::{CAPTURE, deflated_zip, stored_zip, truncate, write_file, zip_with};

const NOT_A_CAPTURE: &str = "The zip is intact. It is not a Velociraptor capture.";
const LOG_JSON: &str = r#"{"client_time":1767225600,"level":"INFO","message":"Starting"}"#;

fn check(inputs: &[&Path]) -> RunReport {
    check_with(inputs, false)
}

fn check_with(inputs: &[&Path], quick: bool) -> RunReport {
    let inputs: Vec<PathBuf> = inputs.iter().map(|path| path.to_path_buf()).collect();
    let filters = Vec::new();
    run(&inputs, &Options { quick, filters }, &|_| {})
}

fn check_filtered(inputs: &[&Path], filters: &[&str]) -> RunReport {
    let inputs: Vec<PathBuf> = inputs.iter().map(|path| path.to_path_buf()).collect();
    let options = Options {
        quick: false,
        filters: filters.iter().map(|f| f.parse().unwrap()).collect(),
    };
    run(&inputs, &options, &|_| {})
}

/// The report's only capture, from a run without errors.
#[track_caller]
fn only(report: &RunReport) -> &CaptureReport {
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(report.captures.len(), 1, "{:?}", names(&report.captures));
    &report.captures[0]
}

#[track_caller]
fn only_line(lines: &[String]) -> &str {
    assert_eq!(lines.len(), 1, "{lines:?}");
    &lines[0]
}

fn names(captures: &[CaptureReport]) -> Vec<&str> {
    captures.iter().map(|c| c.name.as_str()).collect()
}

/// Each capture's file name and verdict.
fn verdicts(captures: &[CaptureReport]) -> Vec<(&str, Verdict)> {
    captures
        .iter()
        .map(|c| {
            let name = c.name.rsplit(['/', '\\']).next().unwrap();
            (name, c.diagnosis.verdict)
        })
        .collect()
}

#[track_caller]
fn assert_not_checked(capture: &CaptureReport) {
    let diagnosis = &capture.diagnosis;
    assert_eq!(diagnosis.verdict, Warn);
    assert!(
        diagnosis.conclusion.contains("not checked"),
        "{diagnosis:?}"
    );
    assert!(diagnosis.conclusion.contains("extract"), "{diagnosis:?}");
    assert!(diagnosis.actions[0].contains("Extract"), "{diagnosis:?}");
    assert!(capture.zip.is_none());
}

#[track_caller]
fn assert_log_unreadable(capture: &CaptureReport) {
    let diagnosis = &capture.diagnosis;
    assert_eq!(diagnosis.verdict, Warn, "{diagnosis:?}");
    let conclusion = &diagnosis.conclusion;
    assert!(
        conclusion.contains("log `C.log` could not be read"),
        "{conclusion}"
    );
    assert!(!conclusion.contains("no log"), "{conclusion}");
    let action = "Get a readable copy of `C.log` and run this check again.";
    assert!(
        diagnosis.actions.iter().any(|a| a == action),
        "{diagnosis:?}"
    );
}

/// The log of a finished collection that wrote `zip`.
fn log_for(zip: &[u8]) -> Vec<u8> {
    let hash: String = Sha256::digest(zip)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(
        "[INFO] 2026-01-01T00:00:00Z This is Velociraptor\n\
         [INFO] 2026-01-01T00:00:01Z Container hash {hash}\n"
    )
    .into_bytes()
}

/// A streamed zip with a compression method for each entry.
fn bundle(entries: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
    let mut writer = ZipWriter::new_stream(Vec::new());
    for (name, data, method) in entries {
        let options = SimpleFileOptions::default().compression_method(*method);
        writer.start_file(*name, options).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// Checks a bundle with these stored entries.
fn check_bundle(entries: &[(&str, &[u8])]) -> RunReport {
    let dir = tempfile::tempdir().unwrap();
    check(&[&write_file(dir.path(), "all.zip", &stored_zip(entries))])
}

fn position(bytes: &[u8], needle: &[u8]) -> usize {
    bytes
        .windows(needle.len())
        .position(|window| window == needle)
        .unwrap()
}

/// Whether the zip `zip_name` is matched to a log called `log_name`.
fn pairs(zip_name: &str, log_name: &str) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    write_file(dir.path(), log_name, &log_for(&zip));
    let path = write_file(dir.path(), zip_name, &zip);
    let report = check(&[&path]);
    let log = only(&report).log.as_ref();
    log.is_some_and(|log| log.format == LogFormat::Text)
}

#[test]
fn pairs_sibling_log() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    let path = write_file(dir.path(), "C.zip", &zip);
    write_file(dir.path(), "C.log", &log_for(&zip));

    let report = check(&[&path]);
    let capture = only(&report);
    assert_eq!(capture.name, path.display().to_string());
    assert_eq!(capture.diagnosis.verdict, Pass);
    assert_eq!(
        capture.diagnosis.conclusion,
        "The zip is intact and matches the log's hash."
    );
}

#[test]
fn pairs_browser_suffix() {
    assert!(pairs("C (1).zip", "C.log"));
    assert!(pairs("C.zip", "C (12).log"));
    assert!(pairs("C (1).zip", "C (2).log"));
    assert!(!pairs("C (x).zip", "C.log"));
    assert!(!pairs("C ().zip", "C.log"));
}

#[test]
fn pairs_other_name_forms() {
    assert!(pairs("C.ZIP", "C.Log"));
    assert!(pairs("C.zip", "C.zip.log"));
    assert!(!pairs("C.zip", "D.log"));
    assert!(!pairs("C.zip", "C.txt"));
}

#[test]
fn closest_log_name_wins() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    let path = write_file(dir.path(), "C (1).zip", &zip);
    write_file(dir.path(), "C (1).zip.log", &log_for(b"third"));
    write_file(dir.path(), "C.log", &log_for(&zip));
    assert_eq!(only(&check(&[&path])).diagnosis.verdict, Pass);

    write_file(dir.path(), "C (1).log", &log_for(b"first"));
    assert_eq!(only(&check(&[&path])).diagnosis.verdict, Warn);
}

const NO_LOG_MATCHES: &str =
    "No log in this run matches this zip by name in the same folder, or by hash.";
const NO_ZIP_MATCHES: &str =
    "No zip in this run matches this log by name in the same folder, or by hash.";
const SAME_NAME: &str =
    "Give the zip and its log the same name in one folder, then run this check again.";
const HASH_MATCHES: &str = "The zip is intact and matches the log's hash.";

/// A folder with `a/C.zip`, which holds `zip`, and `b/D.log`.
fn apart(zip: &[u8], log: &[u8]) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    for folder in ["a", "b"] {
        fs::create_dir(dir.path().join(folder)).unwrap();
    }
    let zip = write_file(dir.path(), "a/C.zip", zip);
    let log = write_file(dir.path(), "b/D.log", log);
    (dir, zip, log)
}

#[test]
fn log_with_the_hash_of_a_zip_is_paired_whatever_their_names() {
    let good = stored_zip(CAPTURE);
    let (dir, zip, log) = apart(&good, &log_for(&good));
    let second = write_file(dir.path(), "copy.zip", &good);
    for inputs in [&[&*zip, &*log][..], &[dir.path()], &[&log, &zip, &second]] {
        let report = check(inputs);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        for capture in &report.captures {
            assert!(capture.name.ends_with(".zip"), "{}", capture.name);
            assert_eq!(capture.diagnosis.verdict, Pass);
            assert_eq!(capture.diagnosis.conclusion, HASH_MATCHES);
        }
    }
}

#[test]
fn unmatched_zip_and_log_do_not_claim_that_the_other_is_missing() {
    let good = stored_zip(&capture_with_log(LOG_JSON.as_bytes()));
    let (dir, zip, _) = apart(&good, &log_for(b"other zip"));
    let report = check(&[dir.path()]);
    assert_eq!(
        verdicts(&report.captures),
        [("C.zip", Pass), ("D.log", Warn)]
    );
    let [first, second] = [0, 1].map(|at| &report.captures[at].diagnosis);
    assert_eq!(
        first.conclusion,
        format!("The zip is intact. {NO_LOG_MATCHES}")
    );
    assert_eq!(first.actions, [SAME_NAME]);
    assert_eq!(
        second.conclusion,
        format!("{NO_ZIP_MATCHES} The log shows a finished collection.")
    );
    assert_eq!(second.actions, [SAME_NAME]);

    // Hashes are not compared in a quick check, so nothing is said about them.
    let report = check_with(&[dir.path()], true);
    for capture in &report.captures {
        let conclusion = &capture.diagnosis.conclusion;
        let text = "by name in the same folder. A quick check does not compare hashes.";
        assert!(conclusion.contains(text), "{conclusion}");
    }

    fs::write(&zip, truncate(&good, 70)).unwrap();
    let report = check(&[dir.path()]);
    let damaged = &report.captures[0].diagnosis;
    assert_eq!(damaged.verdict, Fail);
    assert!(damaged.conclusion.ends_with(NO_LOG_MATCHES), "{damaged:?}");
    assert_eq!(damaged.actions[0], SAME_NAME);

    // A zip that is not a capture has no log to miss.
    fs::write(&zip, stored_zip(&[("notes.txt", b"hello")])).unwrap();
    let report = check(&[dir.path()]);
    assert_eq!(report.captures[0].diagnosis.conclusion, NOT_A_CAPTURE);
    assert!(report.captures[1].diagnosis.conclusion.contains("no zip"));
}

#[test]
fn the_only_zip_and_log_named_are_paired() {
    let good = stored_zip(CAPTURE);
    let (dir, zip, log) = apart(&good, &log_for(b"other zip"));
    for inputs in [[&*zip, &*log], [&log, &zip]] {
        for quick in [false, true] {
            let report = check_with(&inputs, quick);
            let capture = only(&report);
            assert_eq!(capture.name, zip.display().to_string());
            assert!(capture.log.as_ref().unwrap().container_hash.is_some());
            assert_eq!(capture.diagnosis.verdict, Warn);
        }
    }
    // Not with anything else.
    let other = write_file(dir.path(), "E.zip", &good);
    assert_eq!(check(&[&zip, &log, &other]).captures.len(), 3);
    assert_eq!(check(&[&dir.path().join("a"), &log]).captures.len(), 2);
    let missing = dir.path().join("missing.zip");
    assert_eq!(check(&[&zip, &log, &missing]).captures.len(), 2);

    fs::write(&log, b"").unwrap();
    let report = check(&[&zip, &log]);
    assert!(only_line(&report.errors).contains("this log is empty"));
    let conclusion = &report.captures[0].diagnosis.conclusion;
    assert!(conclusion.contains("`D.log` is empty"), "{conclusion}");
}

const FULL_DISK: &str = "There is not enough space on the disk.";

/// Adds a line to a log, before its last line.
fn with_line(log: &[u8], line: &str) -> Vec<u8> {
    let log = String::from_utf8(log.to_vec()).unwrap();
    let (first, rest) = log.split_once('\n').unwrap();
    format!("{first}\n[ERROR] 2026-01-01T00:00:01Z {line}\n{rest}").into_bytes()
}

/// A finished log in the format that states no hash.
const NO_HASH: &[u8] =
    br#"{"level":"info","msg":"This is Velociraptor","time":"2026-01-01T00:00:00Z"}
{"level":"info","msg":"Collection completed in 5 seconds","time":"2026-01-01T00:00:05Z"}
"#;

/// The run on these files, named and then as a folder.
fn both_ways(files: &[(&str, &[u8])], named: &[&str]) -> [RunReport; 2] {
    let dir = tempfile::tempdir().unwrap();
    for (name, data) in files {
        fs::create_dir_all(dir.path().join(name).parent().unwrap()).unwrap();
        write_file(dir.path(), name, data);
    }
    let paths: Vec<_> = named.iter().map(|name| dir.path().join(name)).collect();
    let paths: Vec<_> = paths.iter().map(PathBuf::as_path).collect();
    [check(&paths), check(&[dir.path()])]
}

#[track_caller]
fn assert_says_other_log(log: &CaptureReport, zip: &str) {
    let conclusion = &log.diagnosis.conclusion;
    assert!(conclusion.starts_with("Its hash matches `"), "{conclusion}");
    let text = format!("{zip}`, which was checked with another log.");
    assert!(conclusion.contains(&text), "{conclusion}");
}

#[test]
fn extra_log_with_the_hash_of_a_zip_keeps_its_findings() {
    let good = stored_zip(CAPTURE);
    let full = with_line(&log_for(&good), FULL_DISK);
    let (matching, warned) = (log_for(&good), with_line(&log_for(&good), "odd error"));
    for (first, second, extra) in [
        (("x.log", &*matching), ("y.log", &*full), "y.log"),
        (("x.log", &*matching), ("y.log", &*warned), "y.log"),
    ] {
        let files = [("C.zip", &*good), first, second];
        for report in both_ways(&files, &["C.zip", first.0, second.0]) {
            assert!(report.errors.is_empty(), "{:?}", report.errors);
            assert_eq!(verdicts(&report.captures), [("C.zip", Pass), (extra, Warn)]);
            let log = &report.captures[1];
            assert_says_other_log(log, "C.zip");
            assert!(!log.log.as_ref().unwrap().findings.is_empty());
        }
    }
    // One that adds nothing is only listed.
    let files = [
        ("C.zip", &*good),
        ("x.log", &*matching),
        ("y.log", &*matching),
    ];
    for report in both_ways(&files, &["C.zip", "x.log", "y.log"]) {
        assert_eq!(only(&report).diagnosis.verdict, Pass);
        let skipped = only_line(&report.skipped);
        assert!(skipped.contains("y.log: its hash matches `"), "{skipped}");
    }
}

#[test]
fn extra_log_in_a_bundle_keeps_its_findings() {
    let good = stored_zip(CAPTURE);
    let full = with_line(&log_for(&good), FULL_DISK);
    let report = check_bundle(&[
        ("C.zip", &good),
        ("C.log", &log_for(&good)),
        ("D.log", &full),
    ]);
    let children = &only(&report).children;
    assert_eq!(verdicts(children), [("C.zip", Pass), ("D.log", Warn)]);
    assert_says_other_log(&children[1], "C.zip");
}

/// A log of a collection that was cut off.
const CUT_OFF: &[u8] = b"[INFO] 2026-01-01T00:00:00Z This is Velociraptor\n";

#[test]
fn log_with_the_same_hash_beats_a_same_named_one_without_any() {
    let good = stored_zip(CAPTURE);
    let mut damaged = good.clone();
    let at = position(&damaged, b"quick brown");
    damaged[at] ^= 1;
    let cut = truncate(&good, 70);
    for (zip, verdict) in [(&*good, Pass), (cut, Fail), (&damaged, Fail)] {
        for (stale, is_kept) in [(NO_HASH, false), (CUT_OFF, true)] {
            let right = log_for(zip);
            let files = [("C.zip", zip), ("C.log", stale), ("D.log", &*right)];
            let [named, folder] = both_ways(&files, &["C.zip", "D.log"]);
            let bundle = check_bundle(&files);
            for (captures, skipped) in [
                (&named.captures, &named.skipped),
                (&folder.captures, &folder.skipped),
                (&bundle.captures[0].children, &bundle.skipped),
            ] {
                let capture = captures.last().unwrap();
                assert_eq!(capture.diagnosis.verdict, verdict);
                assert!(capture.log.as_ref().unwrap().container_hash.is_some());
                if verdict == Fail {
                    let conclusion = &capture.diagnosis.conclusion;
                    assert!(
                        conclusion.contains("matches the log's hash"),
                        "{conclusion}"
                    );
                }
                if is_kept {
                    assert_eq!(captures.len(), 2);
                    let conclusion = &captures[0].diagnosis.conclusion;
                    assert!(
                        conclusion.starts_with("This log was not used for `"),
                        "{conclusion}"
                    );
                    assert!(!conclusion.contains("another run"), "{conclusion}");
                } else {
                    assert_eq!(captures.len(), 1);
                    assert!(only_line(skipped).contains("C.log: not used for `"));
                }
            }
        }
    }

    // What the log with the hash says is not lost.
    let full = with_line(&log_for(&good), FULL_DISK);
    let files = [("C.zip", &*good), ("C.log", NO_HASH), ("D.log", &*full)];
    for report in both_ways(&files, &["C.zip", "D.log"]) {
        let diagnosis = &only(&report).diagnosis;
        assert_eq!(diagnosis.verdict, Warn);
        assert!(diagnosis.conclusion.contains("disk full"), "{diagnosis:?}");
    }
}

/// Whether a result anywhere in the report says that the disk was full.
fn mentions_full_disk(captures: &[CaptureReport]) -> bool {
    captures.iter().any(|capture| {
        capture.log.as_ref().is_some_and(|log| log.out_of_space)
            || mentions_full_disk(&capture.children)
    })
}

#[test]
fn logs_in_a_bundle_that_look_like_one_are_told_apart() {
    let c = stored_zip(CAPTURE);
    let d = deflated_zip(CAPTURE);
    let (log_c, log_d) = (log_for(&c), log_for(&d));
    let full = with_line(NO_HASH_TEXT, FULL_DISK);
    let first = stored_zip(&[("C.zip", &c), ("x.log", &log_c)]);
    let second = stored_zip(&[("D.zip", &d), ("D.log", &log_d), ("x.log", &full)]);
    let good = stored_zip(&[("C.zip", &c), ("C.log", &log_c), ("x.log", NO_HASH)]);
    let bad = stored_zip(&[("C.zip", &c), ("C.log", &log_c), ("x.log", &full)]);

    // Zip writers refuse repeated names, so the second is renamed afterwards.
    let mut repeated = stored_zip(&[("in.zip", &good), ("iN.zip", &bad)]);
    common::replace(&mut repeated, b"iN.zip", b"in.zip");
    let dir = tempfile::tempdir().unwrap();
    for outer in [
        stored_zip(&[("a/in.zip", &first), ("a\\in.zip", &second)]),
        stored_zip(&[("in.zip", &first), ("in.zip/x.log", &full)]),
        repeated,
    ] {
        let report = check(&[&write_file(dir.path(), "all.zip", &outer)]);
        assert!(mentions_full_disk(&report.captures), "{report:#?}");
        assert_eq!(report.captures[0].diagnosis.verdict, Warn);
    }
}

/// A log without a hash, in the text format.
const NO_HASH_TEXT: &[u8] =
    b"[INFO] 2026-01-01T00:00:00Z This is Velociraptor\n[INFO] 2026-01-01T00:00:01Z Working\n";

#[test]
fn log_with_a_looser_name_is_not_said_to_match_no_zip() {
    let good = stored_zip(CAPTURE);
    let (right, other) = (log_for(&good), log_for(b"other zip"));
    for name in ["C.zip.log", "C (1).log"] {
        for lost in [&*other, CUT_OFF, NO_HASH] {
            let files = [("C.zip", &*good), ("C.log", &*right), (name, lost)];
            let bundle = check_bundle(&files);
            let [named, folder] = both_ways(&files, &["C.zip", name]);
            for captures in [
                &named.captures,
                &folder.captures,
                &bundle.captures[0].children,
            ] {
                let log = captures.iter().find(|c| c.name.ends_with(name)).unwrap();
                assert_eq!(log.diagnosis.verdict, Warn);
                let conclusion = &log.diagnosis.conclusion;
                assert!(
                    conclusion.starts_with("This log was not used for `"),
                    "{conclusion}"
                );
                let text = "C.zip`, which was checked with another log.";
                assert!(conclusion.contains(text), "{conclusion}");
            }
        }
    }
    // The closest name can belong to a file that is no log.
    let files = [("C.zip", &*good), ("C.log", b""), ("C.zip.log", CUT_OFF)];
    let [_, folder] = both_ways(&files, &["C.zip"]);
    let conclusion = &folder.captures[1].diagnosis.conclusion;
    let text = "C.zip`, because another file has a closer name.";
    assert!(conclusion.contains(text), "{conclusion}");
}

/// Everything a log can say about the zip with `hash`, with whether it must be
/// seen: a log that is cut off, or that reports a full disk. `id` is stated as
/// the output folder, to recognize the log in a report.
fn log_variants(zip: &[u8], id: &str) -> Vec<(Vec<u8>, bool)> {
    let text = |hash: Option<&[u8]>, full: bool| {
        let mut log = match hash {
            Some(zip) => log_for(zip),
            None => CUT_OFF.to_vec(),
        };
        if full {
            log = with_line(&log, FULL_DISK);
        }
        with_line(&log, &format!("Output Prefix : {id}"))
    };
    let json = |full: bool| {
        let mut log = String::from_utf8(NO_HASH.to_vec()).unwrap();
        for message in [&format!("Output Prefix : {id}"), FULL_DISK] {
            if full || message != FULL_DISK {
                log += &format!("{{\"level\":\"info\",\"msg\":\"{message}\"}}\n");
            }
        }
        log.into_bytes()
    };
    vec![
        (text(Some(zip), false), false),
        (text(Some(zip), true), true),
        (text(Some(b"other zip"), false), false),
        (text(Some(b"other zip"), true), true),
        (text(None, false), true),
        (json(false), false),
        (json(true), true),
    ]
}

/// Notes the ids of the logs in the results, and all conclusions.
fn note_results(captures: &[CaptureReport], ids: &mut Vec<String>, conclusions: &mut Vec<String>) {
    for capture in captures {
        let log = capture.log.as_ref();
        ids.extend(log.and_then(|log| log.output_prefix.clone()));
        conclusions.push(capture.diagnosis.conclusion.clone());
        note_results(&capture.children, ids, conclusions);
    }
}

/// A log in a run: where it is, its id in `log_variants`, whether it must be
/// seen, and whether it is a log at all.
struct PlacedLog {
    place: String,
    id: &'static str,
    matters: bool,
    is_log: bool,
}

fn assert_accounted_for(report: &RunReport, logs: &[PlacedLog], context: &str) {
    let context = || format!("{context} {report:#?}");
    let (mut ids, mut conclusions) = (Vec::new(), Vec::new());
    note_results(&report.captures, &mut ids, &mut conclusions);
    let lines = |lines: &[String], place: &str, reasons: &[&str]| {
        let lines = lines
            .iter()
            .filter_map(|l| l.strip_prefix(place)?.strip_prefix(": "));
        let has_reason = |line: &&str| reasons.iter().any(|reason| line.starts_with(reason));
        lines.filter(has_reason).count()
    };
    for PlacedLog { place, .. } in logs {
        // Logs in one bundle can have the same place.
        let here = || logs.iter().filter(|log| log.place == *place);
        let missing = here().filter(|log| log.is_log && !ids.iter().any(|id| id == log.id));
        assert!(missing.clone().all(|log| !log.matters), "{}", context());
        let reasons = ["not used for `", "its hash matches `"];
        let listed = lines(&report.skipped, place, &reasons);
        assert_eq!(missing.count(), listed, "{place} {}", context());

        let useless = here().filter(|log| !log.is_log).count();
        let reasons = ["this log is empty", "this is not a Velociraptor log"];
        let name = Path::new(place).file_name().unwrap().to_str().unwrap();
        let told = format!("Its log `{name}` is ");
        let told = conclusions
            .iter()
            .filter(|text| text.contains(&told))
            .count();
        let listed =
            lines(&report.skipped, place, &reasons) + lines(&report.errors, place, &reasons);
        assert!(told + listed >= useless, "{place} {}", context());
    }
    let passes =
        report.errors.is_empty() && report.captures.iter().all(|c| c.diagnosis.verdict == Pass);
    assert!(
        !passes || logs.iter().all(|log| !log.matters),
        "{}",
        context()
    );
}

/// Every log that is read ends up with a zip, as a result of its own, or as
/// skipped with a reason, and what must be seen is neither skipped nor passed.
#[test]
fn every_log_is_accounted_for() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum State {
        Good,
        Damaged,
        /// Compressed in a bundle, so it is not checked.
        Compressed,
    }
    const NAMES: [[&str; 3]; 5] = [
        ["C.log", "D.log", "C.zip.log"],
        ["C.log", "C.zip.log", "C (1).log"],
        ["D.log", "E.log", "C.log"],
        ["Z.log", "C (1).log", "C (2).log"],
        ["C (1).log", "Z.zip.log", "x.log"],
    ];
    const VARIANTS: usize = 9;
    let good = stored_zip(CAPTURE);
    let mut damaged = good.clone();
    let at = position(&damaged, b"quick brown");
    damaged[at] ^= 1;
    let other = deflated_zip(CAPTURE);

    let check_state = |state: State| {
        let zip = if state == State::Damaged {
            &damaged
        } else {
            &good
        };
        let method = if state == State::Compressed {
            Deflated
        } else {
            Stored
        };
        let variants = ["first", "second", "third"].map(|id| {
            let mut variants: Vec<_> = log_variants(zip, id)
                .into_iter()
                .map(|(data, matters)| (data, matters, true))
                .collect();
            variants.push((Vec::new(), false, false));
            variants.push((b"something else\n".to_vec(), false, false));
            assert_eq!(variants.len(), VARIANTS);
            variants
        });
        let mut runs = 0;
        for case in 0..VARIANTS * VARIANTS * NAMES.len() {
            let (a, rest) = (case % VARIANTS, case / VARIANTS);
            let (b, names) = (rest % VARIANTS, NAMES[rest / VARIANTS]);
            // The rest varies along, so that every pair of values occurs.
            let quick = (a + b + case / 81) % 4 == 0;
            let third = (a * 2 + b * 5 + case / 81) % (VARIANTS + 1);
            let extra = [None, Some(zip), Some(&other)][(a + b * 2 + case / 81) % 3];

            let ids = ["first", "second", "third"];
            let chosen: Vec<_> = [a, b, third]
                .into_iter()
                .enumerate()
                .filter(|(_, variant)| *variant < VARIANTS)
                .map(|(at, variant)| (names[at], ids[at], &variants[at][variant]))
                .collect();
            let placed = |places: &[String]| -> Vec<PlacedLog> {
                let logs = chosen.iter().zip(places);
                logs.map(|((_, id, (_, matters, is_log)), place)| PlacedLog {
                    place: place.clone(),
                    id,
                    matters: *matters,
                    is_log: *is_log,
                })
                .collect()
            };
            let context = format!("{state:?} quick {quick} {names:?} {a} {b} {third}");
            let zips = || {
                let extra = extra.map(|zip| ("Z.zip", &**zip, Stored));
                [("C.zip", &**zip, method)].into_iter().chain(extra)
            };
            let dir = tempfile::tempdir().unwrap();

            // On disk nothing is compressed.
            if state != State::Compressed {
                let folder = dir.path().join("folder");
                fs::create_dir(&folder).unwrap();
                let files = zips().map(|(name, data, _)| (name, data));
                let logs = chosen.iter().map(|(name, _, (data, ..))| (*name, &**data));
                let paths: Vec<_> = files
                    .chain(logs)
                    .map(|(name, data)| write_file(&folder, name, data))
                    .collect();
                let zip_count = zips().count();
                let places: Vec<_> = paths[zip_count..]
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect();
                let mut logs = placed(&places);
                let paths: Vec<_> = paths.iter().map(PathBuf::as_path).collect();
                let report = check_with(&paths, quick);
                assert_accounted_for(&report, &logs, &format!("named {context}"));
                let has_useless = logs.iter().any(|log| !log.is_log);
                assert_eq!(
                    has_useless,
                    !report.errors.is_empty(),
                    "{context} {report:#?}"
                );
                // Other programs' logs are ignored in a folder.
                logs.retain(|log| log.is_log);
                let report = check_with(&[&folder], quick);
                assert_accounted_for(&report, &logs, &format!("folder {context}"));
                runs += 2;
            }

            let with = |logs: &[(&str, &[u8])]| {
                let logs = logs.iter().map(|(name, data)| (*name, *data, Stored));
                bundle(&zips().chain(logs).collect::<Vec<_>>())
            };
            let logs: Vec<_> = chosen
                .iter()
                .map(|(name, _, (data, ..))| (*name, &**data))
                .collect();
            // In the other layouts all logs have the name of the first.
            let each: Vec<_> = logs
                .iter()
                .map(|(_, data)| with(&[(names[0], *data)]))
                .collect();
            let in_zips = |names: [&str; 3]| {
                let zips = names.iter().zip(&each).map(|(name, zip)| (*name, &**zip));
                stored_zip(&zips.collect::<Vec<_>>())
            };
            let slashes = in_zips(["a/b/in.zip", "a\\b/in.zip", "a/b\\in.zip"]);
            let mut repeated = in_zips(["in.zip", "iN.zip", "In.zip"]);
            common::replace(&mut repeated, b"iN.zip", b"in.zip");
            common::replace(&mut repeated, b"In.zip", b"in.zip");
            let mut nested = vec![("in.zip", &*each[0])];
            let inner_names = ["", "in.zip/C.log", "in.zip/D.log"];
            nested.extend(
                logs.iter()
                    .zip(inner_names)
                    .skip(1)
                    .map(|((_, data), name)| (name, *data)),
            );
            let renamed: Vec<_> = logs
                .iter()
                .zip(["C.log", "c.log", "C.loG"])
                .map(|((_, data), name)| (name, *data))
                .collect();
            let mut same_name = with(&renamed);
            common::replace(&mut same_name, b"c.log", b"C.log");
            common::replace(&mut same_name, b"C.loG", b"C.log");

            let first = names[0];
            let layouts = [
                ("bundle", with(&logs), names.map(str::to_string)),
                (
                    "slashes",
                    slashes,
                    [(); 3].map(|()| format!("a/b/in.zip/{first}")),
                ),
                (
                    "repeated",
                    repeated,
                    [(); 3].map(|()| format!("in.zip/{first}")),
                ),
                (
                    "nested",
                    stored_zip(&nested),
                    [
                        format!("in.zip/{first}"),
                        inner_names[1].into(),
                        inner_names[2].into(),
                    ],
                ),
                (
                    "same name",
                    same_name,
                    [(); 3].map(|()| "C.log".to_string()),
                ),
            ];
            for (layout, data, places) in layouts {
                let path = write_file(dir.path(), "all.zip", &data);
                let places = places.map(|place| format!("{}/{place}", path.display()));
                let report = check_with(&[&path], quick);
                let context = format!("{layout} {context}");
                assert_accounted_for(&report, &placed(&places), &context);
                if state == State::Compressed {
                    let (mut ids, mut texts) = (Vec::new(), report.skipped.clone());
                    note_results(&report.captures, &mut ids, &mut texts);
                    let claim = "C.zip`, which was checked";
                    assert!(
                        !texts.iter().any(|text| text.contains(claim)),
                        "{context} {report:#?}"
                    );
                }
                runs += 1;
            }
        }
        runs
    };
    let check_state = &check_state;
    let runs: usize = std::thread::scope(|scope| {
        let states = [State::Good, State::Damaged, State::Compressed];
        let threads = states.map(|state| scope.spawn(move || check_state(state)));
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .sum()
    });
    assert_eq!(runs, 9 * 9 * 5 * (7 + 7 + 5));
}

const NOT_USED_UNCHECKED: &str = "C.zip`: another log was chosen for it";

#[test]
fn unused_log_of_a_compressed_zip_does_not_say_that_the_zip_was_checked() {
    let good = stored_zip(CAPTURE);
    let log = log_for(&good);
    let dir = tempfile::tempdir().unwrap();
    let check_logs = |logs: [(&str, &[u8]); 2]| {
        let mut all = vec![("C.zip", &*good, Deflated)];
        all.extend(logs.map(|(name, data)| (name, data, Stored)));
        let mut all = bundle(&all);
        common::replace(&mut all, b"c.log", b"C.log");
        check(&[&write_file(dir.path(), "all.zip", &all)])
    };
    let report = check_logs([("C.log", &log), ("C.zip.log", &log)]);
    let unused = &report.captures[0].children[1];
    assert_eq!(unused.name, "C.zip.log");
    let conclusion = &unused.diagnosis.conclusion;
    assert!(conclusion.contains(NOT_USED_UNCHECKED), "{conclusion}");

    let report = check_logs([("c.log", &log), ("C.log", &log)]);
    let skipped = only_line(&report.skipped);
    assert!(skipped.ends_with(NOT_USED_UNCHECKED), "{skipped}");
}

#[cfg(unix)]
#[test]
fn unused_log_of_an_unreadable_zip_does_not_say_that_the_zip_was_checked() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let zip = write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));
    let log = log_for(b"zip");
    write_file(dir.path(), "C.log", &log);
    write_file(dir.path(), "C.zip.log", &log);
    fs::set_permissions(&zip, fs::Permissions::from_mode(0o000)).unwrap();
    // Given a folder, a file whose type cannot be read is only an error.
    let report = check(&[
        &zip,
        &dir.path().join("C.log"),
        &dir.path().join("C.zip.log"),
    ]);
    let unused = report
        .captures
        .iter()
        .find(|c| c.name.ends_with("C.zip.log"));
    let conclusion = &unused.unwrap().diagnosis.conclusion;
    assert!(conclusion.contains(NOT_USED_UNCHECKED), "{conclusion}");
}

#[test]
fn useless_logs_in_a_bundle_are_listed_with_the_reason() {
    let good = stored_zip(CAPTURE);
    let log = log_for(&good);
    for (data, reason) in [
        (&b""[..], "this log is empty"),
        (b"something else\n", "this is not a Velociraptor log"),
    ] {
        for name in ["C.zip.log", "x.log", "sub/C.log"] {
            let report = check_bundle(&[("C.zip", &good), ("C.log", &log), (name, data)]);
            assert_eq!(only(&report).diagnosis.verdict, Pass);
            let skipped = only_line(&report.skipped);
            assert!(
                skipped.ends_with(&format!("all.zip/{name}: {reason}")),
                "{skipped}"
            );
        }
        // The zip itself tells about the closest one.
        let report = check_bundle(&[("C.zip", &good), ("C.log", data)]);
        assert_eq!(only(&report).diagnosis.verdict, Warn);
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    }
}

#[cfg(unix)]
#[test]
fn named_useless_log_beside_another_name_of_a_zip_is_an_error() {
    for (data, reason) in [
        (&b""[..], "this log is empty"),
        (b"something else\n", "this is not a Velociraptor log"),
    ] {
        let (other, dir, good) = linked_zip();
        let link = dir.path().join("C.zip");
        let best = write_file(dir.path(), "C.log", &log_for(&good));
        let useless = write_file(other.path(), "D.log", data);
        let report = check(&[&link, &best, &useless]);
        assert_eq!(verdicts(&report.captures)[0].1, Pass);
        let error = only_line(&report.errors);
        assert!(error.ends_with(&format!("D.log: {reason}")), "{error}");
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    }
}

#[test]
fn many_copies_of_one_download_are_paired_quickly() {
    let dir = tempfile::tempdir().unwrap();
    let mut entries = Vec::new();
    for i in 0..600 {
        let zip = stored_zip(&[("a.txt", format!("copy {i}").as_bytes())]);
        entries.push((format!("C ({i}).log"), log_for(&zip)));
        entries.push((format!("C ({i}).zip"), zip));
    }
    for (name, data) in &entries {
        write_file(dir.path(), name, data);
    }
    let start = std::time::Instant::now();
    let report = check(&[dir.path()]);
    assert_eq!(report.captures.len(), 600);
    assert!(report.captures.iter().all(|c| c.log.is_some()));
    // It took over 20 seconds when each zip was compared with every pair.
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
}

#[test]
fn log_with_the_same_hash_beats_a_same_named_one_with_another() {
    let mut damaged = stored_zip(CAPTURE);
    let at = position(&damaged, b"quick brown");
    damaged[at] ^= 1;
    let (stale, right) = (log_for(b"other zip"), log_for(&damaged));
    let files = [("C.zip", &*damaged), ("C.log", &*stale), ("D.log", &*right)];
    // Also when the same-named log was only found beside the zip.
    let [named, folder] = both_ways(&files, &["C.zip", "D.log"]);
    let [all, _] = both_ways(&files, &["C.zip", "C.log", "D.log"]);
    let bundle = check_bundle(&files);
    let captures = [
        &named.captures,
        &folder.captures,
        &all.captures,
        &bundle.captures[0].children,
    ];
    for captures in captures {
        assert_eq!(verdicts(captures), [("C.log", Warn), ("C.zip", Fail)]);
        let zip = &captures[1].diagnosis.conclusion;
        assert!(zip.contains("copying it again will not help"), "{zip}");
        let log = &captures[0].diagnosis.conclusion;
        assert!(log.starts_with("This log is from another run"), "{log}");
        assert!(log.contains("C.zip`"), "{log}");
    }
    assert!(folder.skipped.is_empty(), "{:?}", folder.skipped);
}

#[test]
fn logs_with_swapped_names_are_matched_by_hash() {
    let a = stored_zip(CAPTURE);
    let b = deflated_zip(CAPTURE);
    let (log_a, log_b) = (log_for(&a), log_for(&b));
    let files = [
        ("A.zip", &*a),
        ("B.zip", &*b),
        ("A.log", &*log_b),
        ("B.log", &*log_a),
    ];
    for report in both_ways(&files, &["A.zip", "B.zip"]) {
        assert_eq!(
            verdicts(&report.captures),
            [("A.zip", Pass), ("B.zip", Pass)]
        );
        for capture in &report.captures {
            assert_eq!(capture.diagnosis.conclusion, HASH_MATCHES);
        }
    }
}

#[test]
fn copies_of_a_zip_share_the_log_with_their_hash() {
    let good = stored_zip(CAPTURE);
    let (log, stale) = (log_for(&good), log_for(b"other zip"));
    let files = [
        ("a/C.zip", &*good),
        ("a/C.log", &*log),
        ("b/E.zip", &*good),
        ("c/F.zip", &*good),
        ("c/F.log", &*stale),
    ];
    for report in both_ways(&files, &["a/C.zip", "b/E.zip", "c/F.zip"]) {
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
        assert_eq!(
            verdicts(&report.captures),
            [
                ("C.zip", Pass),
                ("E.zip", Pass),
                ("F.log", Warn),
                ("F.zip", Pass)
            ]
        );
    }
}

#[test]
fn named_file_that_is_not_a_log_is_not_called_the_log_of_the_zip() {
    let dir = tempfile::tempdir().unwrap();
    let zip = write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));
    for data in [&b"0123  C.zip\n"[..], b""] {
        let other = write_file(dir.path(), "C.sha256", data);
        let report = check(&[&zip, &other]);
        assert!(only_line(&report.errors).contains("C.sha256: "));
        assert_eq!(verdicts(&report.captures), [("C.zip", Pass)]);
        let conclusion = &report.captures[0].diagnosis.conclusion;
        assert!(!conclusion.contains("sha256"), "{conclusion}");
    }
}

#[test]
fn same_names_in_different_folders_are_not_denied() {
    let good = stored_zip(CAPTURE);
    let other = log_for(b"other zip");
    let files = [("z/C.zip", &*good), ("l/C.log", &*other)];
    let [_, folder] = both_ways(&files, &["z/C.zip"]);
    let texts = folder.captures.iter().map(|c| &c.diagnosis.conclusion);
    for (conclusion, text) in texts.zip([NO_ZIP_MATCHES, NO_LOG_MATCHES]) {
        assert!(conclusion.contains(text), "{conclusion}");
    }
}

#[test]
fn hash_of_a_zip_that_was_not_read_is_not_denied() {
    let good = stored_zip(CAPTURE);
    let bundle = deflated_zip(&[("x/C.zip", &good)]);
    let log = log_for(&good);
    for named in [&["all.zip", "HOST01.log"][..], &["all.zip"]] {
        let files = [("all.zip", &*bundle), ("HOST01.log", &*log)];
        let [first, folder] = both_ways(&files, named);
        let reports = if named.len() == 2 {
            vec![first, folder]
        } else {
            vec![folder]
        };
        for report in reports {
            assert_eq!(
                verdicts(&report.captures),
                [("HOST01.log", Warn), ("all.zip", Warn)]
            );
            let conclusion = &report.captures[0].diagnosis.conclusion;
            let text = "No zip in this run matches this log by name in the same folder. Some zips in the run could not be read, so their hashes were not compared.";
            assert!(conclusion.starts_with(text), "{conclusion}");
            let zip = &report.captures[1].diagnosis.conclusion;
            assert!(!zip.contains("hash differs"), "{zip}");
        }
    }
}

#[test]
fn named_log_that_lost_to_a_same_named_one_does_not_deny_the_zip() {
    let good = stored_zip(CAPTURE);
    let (right, other) = (log_for(&good), log_for(b"other zip"));
    for lost in [&*other, NO_HASH] {
        let files = [("C.zip", &*good), ("C.log", &*right), ("D.log", lost)];
        for report in both_ways(&files, &["C.zip", "D.log"]) {
            assert_eq!(
                verdicts(&report.captures),
                [("C.zip", Pass), ("D.log", Warn)]
            );
            let conclusion = &report.captures[1].diagnosis.conclusion;
            let text = "This log does not match the zip checked in this run.";
            assert!(conclusion.starts_with(text), "{conclusion}");
        }
    }
}

#[test]
fn zip_in_a_bundle_is_paired_with_a_log_beside_the_bundle() {
    let good = stored_zip(CAPTURE);
    let bundle = stored_zip(&[("x/C.zip", &good), ("notes.txt", b"hello")]);
    let (dir, zip, log) = apart(&bundle, &log_for(&good));
    for inputs in [&[dir.path()][..], &[&zip, &log]] {
        let report = check(inputs);
        let capture = only(&report);
        assert_eq!(capture.diagnosis.verdict, Pass);
        assert!(capture.log.is_none());
        assert_eq!(capture.children[0].diagnosis.conclusion, HASH_MATCHES);
    }
}

#[test]
fn one_log_serves_several_zips_and_is_not_reported_alone() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    let paths = [
        write_file(dir.path(), "C.zip", &zip),
        write_file(dir.path(), "C (1).zip", &zip),
        write_file(dir.path(), "C.log", &log_for(&zip)),
    ];
    let explicit = check(&[&paths[0], &paths[1], &paths[2]]);
    for report in [check(&[dir.path()]), explicit] {
        assert!(report.errors.is_empty());
        assert_eq!(
            verdicts(&report.captures),
            [("C (1).zip", Pass), ("C.zip", Pass)]
        );
        assert!(report.captures.iter().all(|c| c.log.is_some()));
    }
}

#[test]
fn named_paired_file_that_is_not_a_velociraptor_log_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let zip = write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));
    let log = write_file(dir.path(), "C.log", b"something else\n");

    assert!(only(&check(&[&zip])).log.is_none());

    // Named by the user, it must still be accounted for.
    let report = check(&[&zip, &log]);
    assert_eq!(report.captures.len(), 1);
    let error = only_line(&report.errors);
    assert!(error.contains("C.log"), "{error}");
    assert!(error.contains("not a Velociraptor log"), "{error}");
}

/// The members of a capture whose `log.json` has these contents.
fn capture_with_log(log: &[u8]) -> Vec<(&str, &[u8])> {
    CAPTURE
        .iter()
        .map(|&(name, data)| (name, if name == "log.json" { log } else { data }))
        .collect()
}

#[test]
fn uses_embedded_log() {
    let dir = tempfile::tempdir().unwrap();
    let entries = capture_with_log(LOG_JSON.as_bytes());
    for zip in [stored_zip(&entries), deflated_zip(&entries)] {
        let path = write_file(dir.path(), "C.zip", &zip);
        let report = check(&[&path]);
        let capture = only(&report);
        let log = capture.log.as_ref().unwrap();
        assert_eq!(log.format, LogFormat::Embedded);
        assert_eq!(log.last_message.as_deref(), Some("Starting"));
        assert_eq!(capture.diagnosis.verdict, Pass);
    }
}

#[test]
fn damaged_embedded_log_is_read_up_to_the_damage() {
    let dir = tempfile::tempdir().unwrap();
    let log: String = (0..50_000)
        .map(|i: u32| {
            let noise = i.wrapping_mul(2_654_435_761);
            format!("{{\"level\":\"INFO\",\"message\":\"row {noise}\"}}\n")
        })
        .collect();
    let mut zip = deflated_zip(&capture_with_log(log.as_bytes()));
    let middle = zip.len() / 2;
    zip[middle..middle + 4096].fill(0xff);
    let path = write_file(dir.path(), "C.zip", &zip);

    let report = check(&[&path]);
    let capture = only(&report);
    let lines = capture.log.as_ref().unwrap().lines;
    assert!((1000..50_000).contains(&lines), "{lines}");
    assert_eq!(capture.diagnosis.verdict, Fail);
}

#[test]
fn explicit_file_that_is_not_a_velociraptor_log_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["app.log", "notes.txt"] {
        let path = write_file(dir.path(), name, b"2026-01-01 service started\n");
        let report = check(&[&path]);
        assert!(report.captures.is_empty());
        let error = only_line(&report.errors);
        assert!(error.contains(name), "{error}");
        assert!(error.contains("Velociraptor log"), "{error}");
    }
}

#[test]
fn explicit_file_with_another_extension_is_checked_by_content() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    let renamed = write_file(dir.path(), "C.bin", &zip);
    assert!(only(&check(&[&renamed])).zip.is_some());
    let log = write_file(dir.path(), "C.txt", &log_for(&zip));
    assert!(only(&check(&[&log])).log.is_some());
}

#[test]
fn bundle_children_are_checked_and_paired() {
    let good = stored_zip(CAPTURE);
    let cut = truncate(&good, 70);
    let log = log_for(&good);
    let outer = bundle(&[
        ("host/B.zip", cut, Stored),
        ("host/A.zip", &good, Stored),
        ("host/A.log", &log, Deflated),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let path = write_file(dir.path(), "all.zip", &outer);

    let report = check(&[&path]);
    let capture = only(&report);
    assert_eq!(names(&capture.children), ["host/A.zip", "host/B.zip"]);
    assert_eq!(
        verdicts(&capture.children),
        [("A.zip", Pass), ("B.zip", Fail)]
    );
    assert_eq!(
        capture.children[0].diagnosis.conclusion,
        "The zip is intact and matches the log's hash."
    );
    assert!(capture.children[1].log.is_none());
    assert_eq!(capture.zip.as_ref().unwrap().state, ZipState::Intact);
    assert_eq!(capture.diagnosis.verdict, Fail);
    assert_eq!(
        capture.diagnosis.conclusion,
        "The zip is intact. Captures inside: 1 passed, 0 with warnings, 1 failed."
    );
}

#[test]
fn bundle_pairs_names_only_within_a_folder_and_reports_lone_logs() {
    let good = stored_zip(CAPTURE);
    let log = log_for(b"other zip");
    let report = check_bundle(&[
        ("a/C.zip", &good),
        ("b/C.log", &log),
        ("b/app.log", b"unrelated\n"),
    ]);
    let capture = only(&report);
    assert_eq!(names(&capture.children), ["a/C.zip", "b/C.log"]);
    assert!(capture.children[0].log.is_none());
    assert!(capture.children[1].zip.is_none());
    assert!(capture.children[1].log.is_some());
    assert_eq!(capture.diagnosis.verdict, Warn);
    let conclusions = capture.children.iter().map(|c| &c.diagnosis.conclusion);
    for (conclusion, text) in conclusions.zip([NO_LOG_MATCHES, NO_ZIP_MATCHES]) {
        assert!(conclusion.contains(text), "{conclusion}");
    }

    let report = check_bundle(&[("a/C.zip", &good), ("b/D.log", &log_for(&good))]);
    let capture = only(&report);
    assert_eq!(names(&capture.children), ["a/C.zip"]);
    assert_eq!(capture.children[0].diagnosis.conclusion, HASH_MATCHES);
    assert_eq!(capture.diagnosis.verdict, Pass);
}

#[test]
fn bundle_with_a_bad_entry_is_still_searched() {
    let good = stored_zip(CAPTURE);
    let mut outer = stored_zip(&[("C.zip", &good), ("notes.txt", b"some notes")]);
    let at = position(&outer, b"some notes");
    outer[at] ^= 1;
    let dir = tempfile::tempdir().unwrap();
    let report = check(&[&write_file(dir.path(), "all.zip", &outer)]);
    let capture = only(&report);
    assert_eq!(verdicts(&capture.children), [("C.zip", Pass)]);
    assert_eq!(capture.diagnosis.verdict, Fail);
    let conclusion = &capture.diagnosis.conclusion;
    assert!(
        conclusion.starts_with("1 file inside the zip is damaged"),
        "{conclusion}"
    );
    assert!(conclusion.contains("1 passed"), "{conclusion}");
}

#[test]
fn repeated_names_in_a_zip_that_is_not_a_capture_are_explained() {
    let mut zip = stored_zip(&[("a1", b"one"), ("a2", b"two")]);
    while let Some(at) = zip.windows(2).position(|window| window == b"a2") {
        zip[at + 1] = b'1';
    }
    let dir = tempfile::tempdir().unwrap();
    let report = check(&[&write_file(dir.path(), "notes.zip", &zip)]);
    let diagnosis = &only(&report).diagnosis;
    assert_eq!(diagnosis.verdict, Warn);
    assert!(
        diagnosis.conclusion.contains("overwrite one copy"),
        "{diagnosis:?}"
    );
    assert_eq!(diagnosis.actions.len(), 1, "{diagnosis:?}");
}

#[test]
fn inner_zip_with_a_damaged_header_fails() {
    let good = stored_zip(CAPTURE);
    let mut outer = stored_zip(&[("C.zip", &good)]);
    outer[0] = 0;
    let dir = tempfile::tempdir().unwrap();
    let path = write_file(dir.path(), "all.zip", &outer);
    for quick in [false, true] {
        let report = check_with(&[&path], quick);
        let capture = only(&report);
        assert_eq!(verdicts(&capture.children), [("C.zip", Fail)]);
        assert_eq!(capture.diagnosis.verdict, Fail);
    }
}

#[test]
fn damaged_log_in_a_bundle_is_an_error() {
    let good = stored_zip(CAPTURE);
    let log = log_for(&good);
    let mut outer = bundle(&[("C.log", &log, Deflated), ("C.zip", &good, Stored)]);
    let data = 30 + "C.log".len();
    outer[data..data + 40].fill(0xff);
    let dir = tempfile::tempdir().unwrap();
    let report = check(&[&write_file(dir.path(), "all.zip", &outer)]);
    let error = only_line(&report.errors);
    assert!(error.contains("all.zip/C.log"), "{error}");
    assert_eq!(report.captures[0].diagnosis.verdict, Fail);
    let child = &report.captures[0].children[0];
    assert!(child.log.is_none());
    assert_log_unreadable(child);
    assert_eq!(
        child.diagnosis.conclusion,
        "The zip is intact. Its log `C.log` could not be read."
    );
}

#[test]
fn quick_mode_searches_bundles_and_never_passes() {
    let good = stored_zip(CAPTURE);
    let dir = tempfile::tempdir().unwrap();
    let path = write_file(dir.path(), "all.zip", &stored_zip(&[("C.zip", &good)]));
    let report = check_with(&[&path], true);
    let capture = only(&report);
    assert_eq!(verdicts(&capture.children), [("C.zip", Warn)]);
    assert_eq!(capture.diagnosis.verdict, Warn);
    assert!(capture.diagnosis.conclusion.contains("quick check"));
}

#[test]
fn compressed_inner_zip() {
    let good = stored_zip(CAPTURE);
    let dir = tempfile::tempdir().unwrap();
    let path = write_file(dir.path(), "all.zip", &deflated_zip(&[("C.zip", &good)]));
    let report = check(&[&path]);
    let capture = only(&report);
    assert_eq!(capture.children.len(), 1);
    assert_not_checked(&capture.children[0]);
    assert_eq!(capture.diagnosis.verdict, Warn);
}

#[test]
fn encrypted_inner_zip() {
    let good = stored_zip(CAPTURE);
    let options = SimpleFileOptions::default()
        .compression_method(Stored)
        .with_aes_encryption(AesMode::Aes256, "secret");
    let dir = tempfile::tempdir().unwrap();
    let path = write_file(
        dir.path(),
        "all.zip",
        &zip_with(&[("C.zip", &good)], options),
    );
    let report = check(&[&path]);
    let child = &only(&report).children[0];
    assert_not_checked(child);
    assert!(child.diagnosis.conclusion.contains("encrypted"));
}

#[test]
fn encrypted_log_in_a_bundle_is_an_error() {
    let good = stored_zip(CAPTURE);
    let options = SimpleFileOptions::default().with_aes_encryption(AesMode::Aes256, "secret");
    let outer = zip_with(&[("C.zip", &good), ("C.log", b"log")], options);
    let dir = tempfile::tempdir().unwrap();
    let report = check(&[&write_file(dir.path(), "all.zip", &outer)]);
    let error = only_line(&report.errors);
    assert!(error.contains("C.log: it is encrypted"), "{error}");
    let child = &report.captures[0].children[0];
    assert_log_unreadable(child);
    assert!(child.diagnosis.conclusion.contains("not checked"));
}

#[test]
fn nesting_stops_after_four_levels() {
    let mut zip = stored_zip(CAPTURE);
    for _ in 0..5 {
        zip = stored_zip(&[("inner.zip", &zip)]);
    }
    let dir = tempfile::tempdir().unwrap();
    let report = check(&[&write_file(dir.path(), "all.zip", &zip)]);
    let mut capture = only(&report);
    for _ in 0..4 {
        assert_eq!(capture.diagnosis.verdict, Warn);
        capture = &capture.children[0];
        assert!(capture.zip.is_some());
    }
    assert_not_checked(&capture.children[0]);
}

#[test]
fn nested_bundles_count_their_captures() {
    let good = stored_zip(CAPTURE);
    let inner = stored_zip(&[("A.zip", &good), ("B.zip", &good)]);
    let mut damaged = stored_zip(&[("A.zip", &good), ("notes.txt", b"some notes")]);
    let at = position(&damaged, b"some notes");
    damaged[at] ^= 1;
    let report = check_bundle(&[("x.zip", &inner), ("y.zip", &damaged)]);
    // The second bundle is itself damaged, though the capture in it is not.
    assert_eq!(
        only(&report).diagnosis.conclusion,
        "The zip is intact. Captures inside: 3 passed, 0 with warnings, 1 failed."
    );
}

#[test]
fn unrelated_zip_in_a_bundle_is_not_counted_as_a_capture() {
    let good = stored_zip(CAPTURE);
    let other = stored_zip(&[("notes.txt", b"hello")]);
    let report = check_bundle(&[("C.zip", &good), ("other.zip", &other)]);
    let capture = only(&report);
    assert_eq!(capture.children[1].diagnosis.conclusion, NOT_A_CAPTURE);
    assert_eq!(capture.diagnosis.verdict, Pass);
    assert_eq!(
        capture.diagnosis.conclusion,
        "The zip is intact. Captures inside: 1 passed, 0 with warnings, 0 failed. Intact zips that are not captures: 1."
    );
}

#[test]
fn unrelated_zip_passes_as_not_a_capture() {
    let report = check_bundle(&[("notes.txt", b"hello")]);
    let capture = only(&report);
    assert_eq!(capture.diagnosis.verdict, Pass);
    assert_eq!(capture.diagnosis.conclusion, NOT_A_CAPTURE);
    assert!(capture.children.is_empty());
}

#[test]
fn evidence_zip_not_descended() {
    let mut entries = CAPTURE.to_vec();
    entries.push(("uploads/auto/C%3A/broken.zip", b"PK\x03\x04 cut off"));
    let report = check_bundle(&entries);
    let capture = only(&report);
    assert_eq!(capture.diagnosis.verdict, Pass);
    assert!(capture.children.is_empty());
}

#[test]
fn macos_stub_ignored() {
    let good = stored_zip(CAPTURE);
    let report = check_bundle(&[("C.zip", &good), ("__MACOSX/._C.zip", b"stub")]);
    assert_eq!(names(&only(&report).children), ["C.zip"]);

    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "C.zip", &good);
    write_file(dir.path(), "._C.zip", b"stub");
    only(&check(&[dir.path()]));
}

#[test]
fn extracted_capture_in_a_bundle_is_skipped_visibly() {
    let good = stored_zip(CAPTURE);
    let report = check_bundle(&[
        ("C.zip", &good),
        ("host/C/collection_context.json", b"{}"),
        ("host/C/uploads/broken.zip", b"PK"),
        ("host/C/uploads/x/collection_context.json", b"{}"),
    ]);
    assert_eq!(names(&only(&report).children), ["C.zip"]);
    let skipped = only_line(&report.skipped);
    assert!(skipped.contains("all.zip/host/C/uploads:"), "{skipped}");
    assert!(skipped.contains("extracted"), "{skipped}");
}

#[test]
fn extracted_capture_folder_is_skipped_visibly() {
    let dir = tempfile::tempdir().unwrap();
    let extracted = dir.path().join("C");
    fs::create_dir_all(extracted.join("uploads")).unwrap();
    write_file(&extracted, "collection_context.json", b"{}");
    write_file(&extracted, "uploads/broken.zip", b"PK");
    write_file(dir.path(), "D.zip", &stored_zip(CAPTURE));

    // Naming the folder too must not list it twice.
    let report = check(&[dir.path(), &extracted]);
    assert_eq!(verdicts(&report.captures), [("D.zip", Pass)]);
    let skipped = only_line(&report.skipped);
    let expected = extracted.join("uploads").display().to_string();
    assert!(skipped.starts_with(&expected), "{skipped}");
}

#[test]
fn folder_ignores_unrelated_logs() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));
    write_file(dir.path(), "app.log", b"2026-01-01 service started\n");
    write_file(dir.path(), "notes.txt", b"hello");
    assert!(only(&check(&[dir.path()])).name.ends_with("C.zip"));
}

#[test]
fn lone_velociraptor_log_reported() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_file(dir.path(), "C.log", &log_for(b"zip"));
    for input in [dir.path(), &path] {
        let report = check(&[input]);
        let capture = only(&report);
        assert!(capture.zip.is_none());
        assert!(capture.log.is_some());
        assert_eq!(capture.diagnosis.verdict, Warn);
        assert!(capture.diagnosis.conclusion.contains("no zip"));
    }
}

#[test]
fn missing_input_continues() {
    let dir = tempfile::tempdir().unwrap();
    let good = write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));
    let report = check(&[&dir.path().join("absent.zip"), &good]);
    assert_eq!(verdicts(&report.captures), [("C.zip", Pass)]);
    let error = only_line(&report.errors);
    assert!(error.contains("absent.zip"), "{error}");
}

#[cfg(unix)]
#[test]
fn unreadable_inputs_are_errors() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    write_file(dir.path(), "A.zip", &zip);
    let locked = [
        write_file(dir.path(), "B.zip", &zip),
        write_file(dir.path(), "C.log", b""),
        dir.path().join("folder"),
    ];
    fs::create_dir(&locked[2]).unwrap();
    for path in &locked {
        fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
    }
    let report = check(&[dir.path()]);
    fs::set_permissions(&locked[2], fs::Permissions::from_mode(0o700)).unwrap();

    assert_eq!(report.errors.len(), 3, "{:?}", report.errors);
    for path in &locked {
        let path = path.display().to_string();
        let error = report.errors.iter().find(|e| e.starts_with(&path)).unwrap();
        assert!(error.contains("denied"), "{error}");
    }
    assert_eq!(
        verdicts(&report.captures),
        [("A.zip", Pass), ("B.zip", Warn)]
    );
    let conclusion = &report.captures[1].diagnosis.conclusion;
    assert!(conclusion.contains("not checked"), "{conclusion}");
}

#[cfg(unix)]
#[test]
fn symlinks_are_followed_only_when_named() {
    use std::os::unix::fs::symlink;

    let real = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    let target = write_file(real.path(), "C.zip", &zip);
    write_file(real.path(), "C.log", &log_for(&zip));
    let links = tempfile::tempdir().unwrap();
    let file_link = links.path().join("link.zip");
    let folder_link = links.path().join("folder");
    symlink(&target, &file_link).unwrap();
    symlink(real.path(), &folder_link).unwrap();

    let report = check(&[links.path()]);
    assert!(report.captures.is_empty());
    assert_eq!(report.skipped.len(), 2, "{:?}", report.skipped);

    assert!(only(&check(&[&folder_link])).zip.is_some());
    // The log lies beside the link's target.
    let report = check(&[&file_link, &target, real.path()]);
    let capture = only(&report);
    assert_eq!(capture.name, file_link.display().to_string());
    assert!(capture.log.as_ref().unwrap().container_hash.is_some());
}

#[test]
fn file_reached_twice_is_checked_once() {
    let dir = tempfile::tempdir().unwrap();
    let zip = write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));
    let log = write_file(dir.path(), "D.log", &log_for(b"zip"));
    let respelled = dir.path().join(".").join("C.zip");
    let report = check(&[&zip, dir.path(), &respelled, &log]);
    assert_eq!(
        verdicts(&report.captures),
        [("C.zip", Pass), ("D.log", Warn)]
    );
}

#[test]
fn unrelated_log_found_first_and_then_named_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let log = write_file(dir.path(), "app.log", b"unrelated\n");
    let report = check(&[dir.path(), &log]);
    assert!(only_line(&report.errors).contains("app.log"));
}

#[test]
fn results_are_sorted_by_path() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    let b = write_file(dir.path(), "B.zip", &zip);
    let a = write_file(dir.path(), "A.zip", &zip);
    let log = write_file(dir.path(), "AB.log", &log_for(b"zip"));
    assert_eq!(
        verdicts(&check(&[&log, &b, &a]).captures),
        [("A.zip", Pass), ("AB.log", Warn), ("B.zip", Pass)]
    );
}

#[test]
fn progress_receives_every_hashed_byte() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    let paths = [
        write_file(dir.path(), "A.zip", &zip),
        write_file(dir.path(), "B.zip", &zip),
    ];
    let total = AtomicU64::new(0);
    let options = Options {
        quick: false,
        filters: Vec::new(),
    };
    run(&paths, &options, &|bytes| {
        total.fetch_add(bytes, Ordering::Relaxed);
    });
    assert_eq!(total.into_inner(), 2 * zip.len() as u64);
}

/// Every path under `dir`, with its size and modification time.
fn snapshot(dir: &Path) -> Vec<(PathBuf, u64, SystemTime)> {
    walkdir::WalkDir::new(dir)
        .sort_by_file_name()
        .into_iter()
        .map(|entry| {
            let entry = entry.unwrap();
            let metadata = entry.metadata().unwrap();
            let modified = metadata.modified().unwrap();
            (entry.into_path(), metadata.len(), modified)
        })
        .collect()
}

#[test]
fn inputs_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let good = stored_zip(CAPTURE);
    let log = log_for(&good);
    let outer = bundle(&[
        ("A.zip", &good, Stored),
        ("A.log", &log, Deflated),
        ("B.zip", &good, Deflated),
    ]);
    write_file(dir.path(), "all.zip", &outer);
    write_file(dir.path(), "C.zip", truncate(&good, 70));
    write_file(dir.path(), "C.log", &log);
    let before = snapshot(dir.path());
    assert_eq!(check(&[dir.path()]).captures.len(), 2);
    assert_eq!(snapshot(dir.path()), before);
}

const ORIGINAL_ACTION: &str = "Ask for the original capture zip and its `.log`. Copies of an extracted capture cannot be checked against the collector's hash.";

#[test]
fn zip_of_an_extracted_capture_warns() {
    let entries: Vec<(String, &[u8])> = CAPTURE
        .iter()
        .map(|&(name, data)| (format!("X/{name}"), data))
        .collect();
    let entries: Vec<(&str, &[u8])> = entries.iter().map(|(n, d)| (n.as_str(), *d)).collect();
    let report = check_bundle(&entries);
    let capture = only(&report);
    assert_eq!(capture.diagnosis.verdict, Warn);
    assert_eq!(
        capture.diagnosis.conclusion,
        "The zip is intact, but it holds an extracted capture whose log was not checked."
    );
    assert_eq!(capture.diagnosis.actions, [ORIGINAL_ACTION]);
    assert!(only_line(&report.skipped).contains("all.zip/X/uploads:"));
}

#[test]
fn zip_of_an_extracted_capture_keeps_what_its_own_log_says() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(&[("X/collection_context.json", b"{}")]);
    write_file(dir.path(), "C.log", &log_for(&zip));
    let path = write_file(dir.path(), "C.zip", &zip);
    let report = check(&[&path]);
    let diagnosis = &only(&report).diagnosis;
    assert_eq!(diagnosis.verdict, Warn);
    assert_eq!(
        diagnosis.conclusion,
        "The zip is intact and matches the log's hash. It holds an extracted capture whose log was not checked."
    );
    assert_eq!(diagnosis.actions, [ORIGINAL_ACTION]);
}

#[test]
fn bundle_that_also_holds_an_extracted_capture_warns() {
    let good = stored_zip(CAPTURE);
    let report = check_bundle(&[("C.zip", &good), ("X/collection_context.json", b"{}")]);
    let capture = only(&report);
    assert_eq!(verdicts(&capture.children), [("C.zip", Pass)]);
    assert_eq!(capture.diagnosis.verdict, Warn);
    assert_eq!(
        capture.diagnosis.conclusion,
        "The zip is intact. Captures inside: 1 passed, 0 with warnings, 0 failed. It holds an extracted capture whose log was not checked."
    );
    assert_eq!(capture.diagnosis.actions, [ORIGINAL_ACTION]);
}

#[test]
fn zip_that_holds_only_a_velociraptor_log_is_a_bundle() {
    let log = log_for(b"zip");
    let report = check_bundle(&[("a/C.log", &log), ("a/app.log", b"unrelated\n")]);
    let capture = only(&report);
    assert_eq!(names(&capture.children), ["a/C.log"]);
    assert!(capture.children[0].log.is_some());
    assert!(capture.children[0].diagnosis.conclusion.contains("no zip"));
    assert_eq!(capture.diagnosis.verdict, Warn);
}

#[test]
fn unrelated_log_does_not_make_a_zip_a_bundle() {
    let report = check_bundle(&[("app.log", b"unrelated\n")]);
    let capture = only(&report);
    assert!(capture.children.is_empty());
    assert_eq!(capture.diagnosis.verdict, Pass);
    assert_eq!(capture.diagnosis.conclusion, NOT_A_CAPTURE);
}

#[test]
fn named_log_mentions_the_unchecked_zip_beside_it() {
    let dir = tempfile::tempdir().unwrap();
    let good = stored_zip(CAPTURE);
    let zip = write_file(dir.path(), "C (1).zip", &good);
    write_file(dir.path(), "D.zip", &good);
    let log = write_file(dir.path(), "C.log", &log_for(&good));

    let report = check(&[&log]);
    let capture = only(&report);
    assert!(capture.zip.is_none());
    assert_eq!(capture.diagnosis.verdict, Warn);
    assert_eq!(
        capture.diagnosis.conclusion,
        "The zip `C (1).zip` is beside this log but was not checked. The log shows a finished collection."
    );
    assert_eq!(capture.diagnosis.actions, ["Run VeloCheck on `C (1).zip`."]);

    let report = check(&[&log, &zip]);
    assert_eq!(only(&report).name, zip.display().to_string());
    assert_eq!(only(&report).diagnosis.verdict, Pass);
}

#[test]
fn named_log_ignores_a_zip_that_belongs_to_another_log() {
    let dir = tempfile::tempdir().unwrap();
    let good = stored_zip(CAPTURE);
    write_file(dir.path(), "C (1).zip", &good);
    write_file(dir.path(), "C (1).log", &log_for(&good));
    let log = write_file(dir.path(), "C.log", &log_for(b"zip"));
    let report = check(&[&log]);
    assert!(only(&report).diagnosis.conclusion.contains("no zip"));
}

#[cfg(unix)]
#[test]
fn unreadable_paired_log_is_never_a_pass() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));
    let log = write_file(dir.path(), "C.log", b"");
    fs::set_permissions(&log, fs::Permissions::from_mode(0o000)).unwrap();

    let report = check(&[&path]);
    assert!(only_line(&report.errors).contains("C.log"));
    assert_log_unreadable(&report.captures[0]);
    assert!(report.captures[0].log.is_none());

    // The embedded log still gives findings.
    let entries = capture_with_log(LOG_JSON.as_bytes());
    write_file(dir.path(), "C.zip", &stored_zip(&entries));
    let report = check(&[&path]);
    assert_eq!(report.errors.len(), 1);
    assert_log_unreadable(&report.captures[0]);
    let log = report.captures[0].log.as_ref().unwrap();
    assert_eq!(log.format, LogFormat::Embedded);
}

#[cfg(unix)]
#[test]
fn named_symlinked_log_is_paired() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let zip = write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));
    let target = write_file(elsewhere.path(), "other.log", &log_for(b"other zip"));
    let link = dir.path().join("C.log");
    symlink(&target, &link).unwrap();

    let report = check(&[&zip, &link]);
    let capture = only(&report);
    assert_eq!(capture.diagnosis.verdict, Warn);
    let conclusion = &capture.diagnosis.conclusion;
    assert!(conclusion.contains("hash differs"), "{conclusion}");
    assert!(report.skipped.is_empty());

    let report = check(&[&link]);
    let conclusion = &only(&report).diagnosis.conclusion;
    assert!(
        conclusion.starts_with("The zip `C.zip` is beside this log"),
        "{conclusion}"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_log_that_was_not_named_is_mentioned() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let good = stored_zip(CAPTURE);
    let zip = write_file(dir.path(), "C.zip", &good);
    let target = write_file(elsewhere.path(), "other.log", &log_for(&good));
    symlink(&target, dir.path().join("C.log")).unwrap();

    for input in [&*zip, dir.path()] {
        let report = check(&[input]);
        let capture = only(&report);
        assert_eq!(capture.diagnosis.verdict, Warn);
        assert_eq!(
            capture.diagnosis.conclusion,
            "The zip is intact. Its log `C.log` is a symbolic link, which was found but not followed."
        );
        assert_eq!(
            capture.diagnosis.actions,
            ["Run this check again and name both the zip and `C.log`."]
        );
        assert!(only_line(&report.skipped).contains("C.log: a symbolic link"));
    }
}

#[cfg(unix)]
#[test]
fn log_beside_a_symlinked_zip_does_not_say_there_is_no_zip() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let good = stored_zip(CAPTURE);
    let target = write_file(elsewhere.path(), "D.zip", &good);
    symlink(&target, dir.path().join("C.zip")).unwrap();
    write_file(dir.path(), "C.log", &log_for(&good));

    let report = check(&[dir.path()]);
    let conclusion = &only(&report).diagnosis.conclusion;
    assert!(
        conclusion.starts_with("The zip `C.zip` is beside this log"),
        "{conclusion}"
    );
    assert!(only_line(&report.skipped).contains("C.zip: a symbolic link"));
}

#[test]
fn repeated_logs_in_a_bundle_are_visible() {
    let good = stored_zip(CAPTURE);
    let (first, last) = (log_for(b"other zip"), log_for(&good));
    // Zip writers refuse repeated names, so the first is renamed afterwards.
    let mut outer = stored_zip(&[("B.log", &first), ("C.log", &last), ("C.zip", &good)]);
    while let Some(at) = outer.windows(5).position(|window| window == b"B.log") {
        outer[at] = b'C';
    }
    let dir = tempfile::tempdir().unwrap();
    let report = check(&[&write_file(dir.path(), "all.zip", &outer)]);
    let error = only_line(&report.errors);
    assert!(error.contains("all.zip/C.log"), "{error}");
    assert!(error.contains("same name"), "{error}");
    assert_eq!(verdicts(&report.captures[0].children), [("C.zip", Pass)]);
}

#[test]
fn log_json_counts_only_in_a_capture() {
    let report = check_bundle(&[("log.json", LOG_JSON.as_bytes())]);
    let capture = only(&report);
    assert!(capture.log.is_none());
    assert_eq!(capture.diagnosis.conclusion, NOT_A_CAPTURE);
}

#[cfg(unix)]
#[test]
fn zip_also_reached_under_a_log_name_is_checked_as_a_zip() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let zip = write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));
    let link = dir.path().join("link.log");
    symlink(&zip, &link).unwrap();
    for inputs in [[&*link, &*zip], [&*zip, &*link], [&*link, dir.path()]] {
        let report = check(&inputs);
        assert_eq!(verdicts(&report.captures), [("C.zip", Pass)]);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }
}

#[test]
fn captures_beside_an_extracted_one_are_checked() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "collection_context.json", b"{}");
    for folder in ["uploads", "results", "more/uploads"] {
        fs::create_dir_all(dir.path().join(folder)).unwrap();
        write_file(dir.path(), &format!("{folder}/{}.zip", folder.len()), b"PK");
    }
    write_file(dir.path(), "C.zip", &stored_zip(CAPTURE));

    let report = check(&[dir.path()]);
    // `more/uploads` belongs to no capture.
    assert_eq!(
        verdicts(&report.captures),
        [("C.zip", Pass), ("12.zip", Fail)]
    );
    let expected = ["results", "uploads"].map(|name| dir.path().join(name).display().to_string());
    assert_eq!(report.skipped.len(), 2, "{:?}", report.skipped);
    for (line, folder) in report.skipped.iter().zip(expected) {
        assert!(line.starts_with(&format!("{folder}: ")), "{line}");
    }
}

#[test]
fn captures_beside_an_extracted_one_in_a_bundle_are_checked() {
    let good = stored_zip(CAPTURE);
    let report = check_bundle(&[
        ("X/C.zip", &good),
        ("X/collection_context.json", b"{}"),
        ("X/results/broken.zip", b"PK"),
        ("X/uploads/broken.zip", b"PK"),
    ]);
    assert_eq!(names(&only(&report).children), ["X/C.zip"]);
    assert_eq!(report.skipped.len(), 2, "{:?}", report.skipped);
    assert!(report.skipped[0].contains("all.zip/X/results:"));
    assert!(report.skipped[1].contains("all.zip/X/uploads:"));
}

#[test]
fn captures_beside_one_extracted_at_the_root_of_a_bundle_are_checked() {
    let good = stored_zip(CAPTURE);
    let mut entries = CAPTURE.to_vec();
    entries.push(("C.zip", truncate(&good, 70)));
    let report = check_bundle(&entries);
    let capture = only(&report);
    assert_eq!(verdicts(&capture.children), [("C.zip", Fail)]);
    assert_eq!(capture.diagnosis.verdict, Fail);
    assert!(only_line(&report.skipped).contains("all.zip/uploads:"));

    // An ordinary capture's own evidence is not worth a line.
    assert!(check_bundle(CAPTURE).skipped.is_empty());
}

#[cfg(unix)]
#[test]
fn closest_log_that_was_not_followed_is_not_replaced_by_a_looser_one() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let good = stored_zip(CAPTURE);
    let zip = write_file(dir.path(), "C (1).zip", &good);
    let target = write_file(elsewhere.path(), "right.log", &log_for(&good));
    symlink(&target, dir.path().join("C (1).log")).unwrap();
    write_file(dir.path(), "C.log", &log_for(&good));

    let report = check(&[&zip]);
    let capture = only(&report);
    assert!(capture.log.is_none());
    assert_eq!(capture.diagnosis.verdict, Warn);
    assert_eq!(
        capture.diagnosis.conclusion,
        "The zip is intact. Its log `C (1).log` is a symbolic link, which was found but not followed."
    );
    assert!(only_line(&report.skipped).contains("C (1).log: a symbolic link"));
}

/// A folder with `D.zip`, and one with a symlink to it named `C.zip`.
#[cfg(unix)]
fn linked_zip() -> (tempfile::TempDir, tempfile::TempDir, Vec<u8>) {
    let other = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let good = stored_zip(CAPTURE);
    let target = write_file(other.path(), "D.zip", &good);
    std::os::unix::fs::symlink(&target, dir.path().join("C.zip")).unwrap();
    (other, dir, good)
}

#[cfg(unix)]
#[test]
fn logs_are_found_beside_every_name_of_a_zip() {
    let (other, dir, _) = linked_zip();
    let link = dir.path().join("C.zip");
    write_file(dir.path(), "C.log", &log_for(b"other zip"));
    for inputs in [[other.path(), &link], [&link, other.path()]] {
        let report = check(&inputs);
        let capture = only(&report);
        assert_eq!(capture.diagnosis.verdict, Warn);
        let conclusion = &capture.diagnosis.conclusion;
        assert!(conclusion.contains("hash differs"), "{conclusion}");
    }
}

#[cfg(unix)]
#[test]
fn named_one_of_two_logs_for_a_zip_is_used() {
    let (other, dir, good) = linked_zip();
    let link = dir.path().join("C.zip");
    let beside_link = write_file(dir.path(), "C.log", &log_for(&good));
    let beside_target = write_file(other.path(), "D.log", &log_for(b"other zip"));

    // Only the link is named, so the log beside it is preferred.
    for inputs in [[other.path(), &link], [&link, other.path()]] {
        let report = check(&inputs);
        assert_eq!(only(&report).diagnosis.verdict, Pass);
        let skipped = only_line(&report.skipped);
        assert!(skipped.contains("D.log: not used"), "{skipped}");
    }
    // The hash decides, even against a named log. That one is still reported.
    for inputs in [[&beside_target, &link], [&link, &beside_target]] {
        let report = check(&inputs.map(|path| path.as_path()));
        // The folders' names are random, and so is the order.
        let mut found = verdicts(&report.captures);
        found.sort();
        assert_eq!(found, [("C.zip", Pass), ("D.log", Warn)]);
        assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    }
    fs::write(&beside_target, NO_HASH).unwrap();
    let report = check(&[&beside_target, &link]);
    assert_eq!(only(&report).diagnosis.verdict, Pass);
    assert!(only_line(&report.skipped).contains("D.log: not used for `"));
    // Without a hash to decide, the named log comes first.
    fs::write(&beside_link, NO_HASH).unwrap();
    let report = check(&[&beside_target, &link]);
    assert_eq!(only(&report).diagnosis.verdict, Pass);
    assert!(only_line(&report.skipped).contains("C.log: not used for `"));
}

#[cfg(unix)]
#[test]
fn useless_log_beside_another_name_of_a_zip_is_listed_with_the_reason() {
    for (data, reason) in [
        (&b""[..], "this log is empty"),
        (b"something else\n", "this is not a Velociraptor log"),
    ] {
        for best in [CUT_OFF, b""] {
            let (other, dir, _) = linked_zip();
            write_file(dir.path(), "C.log", best);
            let useless = write_file(other.path(), "D.log", data);
            let report = check(&[&dir.path().join("C.zip")]);
            assert_eq!(only(&report).diagnosis.verdict, Warn);
            let skipped = only_line(&report.skipped);
            assert!(skipped.ends_with(&format!("D.log: {reason}")), "{skipped}");
            let report = check(&[&dir.path().join("C.zip"), &useless]);
            let lines = [report.skipped, report.errors].concat();
            assert!(!lines.is_empty());
            assert!(
                !lines.iter().any(|l| l.contains("another log")),
                "{lines:?}"
            );
            assert!(lines.iter().any(|l| l.contains(reason)), "{lines:?}");
        }
    }
}

#[cfg(unix)]
#[test]
fn unused_log_beside_another_name_of_a_zip_keeps_its_findings() {
    let (other, dir, good) = linked_zip();
    write_file(dir.path(), "C.log", &log_for(&good));
    let full = with_line(&log_for(b"other zip"), FULL_DISK);
    write_file(other.path(), "D.log", &full);
    let report = check(&[&dir.path().join("C.zip")]);
    let mut found = verdicts(&report.captures);
    found.sort();
    assert_eq!(found, [("C.zip", Pass), ("D.log", Warn)]);
}

#[cfg(unix)]
#[test]
fn unusable_preferred_log_still_warns_when_another_log_is_used() {
    let (other, dir, good) = linked_zip();
    write_file(dir.path(), "C.log", b"");
    write_file(other.path(), "D.log", &log_for(&good));
    let report = check(&[&dir.path().join("C.zip")]);
    let capture = only(&report);
    assert!(capture.log.as_ref().unwrap().container_hash.is_some());
    assert_eq!(capture.diagnosis.verdict, Warn);
    let conclusion = &capture.diagnosis.conclusion;
    assert!(conclusion.contains("`C.log` is empty"), "{conclusion}");
}

const EMPTY_LOG: &str = " Its log `C.log` is empty. A full disk is a likely cause.";
const NOT_A_LOG: &str = " Its log `C.log` is not a Velociraptor log.";

#[test]
fn empty_or_unrecognized_paired_log_warns() {
    let good = stored_zip(CAPTURE);
    let dir = tempfile::tempdir().unwrap();
    for (log, sentence) in [(&b""[..], EMPTY_LOG), (b"something else\n", NOT_A_LOG)] {
        write_file(dir.path(), "C.log", log);

        let zip = write_file(dir.path(), "C.zip", &good);
        let report = check(&[&zip]);
        let diagnosis = &only(&report).diagnosis;
        assert_eq!(diagnosis.verdict, Warn);
        assert_eq!(
            diagnosis.conclusion,
            format!("The zip is intact.{sentence}")
        );
        assert_eq!(
            diagnosis.actions,
            ["Get the original `C.log` from the endpoint and run this check again."]
        );

        write_file(dir.path(), "C.zip", truncate(&good, 70));
        let report = check(&[&zip]);
        let diagnosis = &only(&report).diagnosis;
        assert_eq!(diagnosis.verdict, Fail);
        assert!(diagnosis.conclusion.ends_with(sentence), "{diagnosis:?}");

        // A log beside an ordinary zip need not belong to it.
        write_file(dir.path(), "C.zip", &stored_zip(&[("notes.txt", b"hello")]));
        let report = check(&[&zip]);
        let diagnosis = &only(&report).diagnosis;
        assert_eq!(diagnosis.verdict, Pass);
        assert_eq!(diagnosis.conclusion, NOT_A_CAPTURE);

        let report = check_bundle(&[("a/C.zip", &good), ("a/C.log", log)]);
        let child = &only(&report).children[0].diagnosis;
        assert_eq!(child.verdict, Warn);
        assert_eq!(child.conclusion, format!("The zip is intact.{sentence}"));
    }
}

#[test]
fn named_empty_log_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let log = write_file(dir.path(), "C.log", b"");
    let report = check(&[&log]);
    assert!(report.captures.is_empty());
    assert!(only_line(&report.errors).contains("C.log: this log is empty"));
}

#[test]
fn extracted_capture_without_evidence_folders_is_visible() {
    let dir = tempfile::tempdir().unwrap();
    let extracted = dir.path().join("X");
    fs::create_dir(&extracted).unwrap();
    write_file(&extracted, "collection_context.json", b"{}");
    let report = check(&[dir.path()]);
    let expected = format!(
        "{}: an extracted capture that was not checked",
        extracted.display()
    );
    assert_eq!(report.skipped, [expected]);

    let report = check_bundle(&[("X/collection_context.json", b"{}")]);
    let skipped = only_line(&report.skipped);
    assert!(
        skipped.ends_with("all.zip/X: an extracted capture that was not checked"),
        "{skipped}"
    );
}

#[test]
fn evidence_folder_that_was_searched_is_not_listed_as_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let uploads = dir.path().join("uploads");
    fs::create_dir(&uploads).unwrap();
    write_file(dir.path(), "collection_context.json", b"{}");
    write_file(&uploads, "C.zip", &stored_zip(CAPTURE));
    for inputs in [[dir.path(), &uploads], [&uploads, dir.path()]] {
        let report = check(&inputs);
        assert_eq!(verdicts(&report.captures), [("C.zip", Pass)]);
        let listed = report.skipped.iter().any(|line| line.contains("uploads"));
        assert!(!listed, "{:?}", report.skipped);
        // What is not in `uploads` was still not checked.
        assert!(only_line(&report.skipped).ends_with("an extracted capture that was not checked"));
    }
}

/// A stored bundle whose `data.zip` is encrypted, as in a protected capture.
fn with_encrypted_data_zip(others: &[(&str, &[u8])]) -> Vec<u8> {
    let options = SimpleFileOptions::default().compression_method(Stored);
    let mut writer = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    writer
        .start_file(
            "data.zip",
            options.with_aes_encryption(AesMode::Aes256, "secret"),
        )
        .unwrap();
    writer.write_all(b"protected").unwrap();
    for (name, data) in others {
        writer.start_file(*name, options).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

#[test]
fn data_zip_that_is_not_encrypted_is_checked_with_its_siblings() {
    let good = stored_zip(CAPTURE);
    let cut = truncate(&good, 70);
    let report = check_bundle(&[
        ("metadata.json", b"{}"),
        ("data.zip", cut),
        ("HOST02.zip", cut),
    ]);
    let capture = only(&report);
    assert_eq!(
        verdicts(&capture.children),
        [("HOST02.zip", Fail), ("data.zip", Fail)]
    );
    assert_eq!(capture.diagnosis.verdict, Fail);
}

#[test]
fn siblings_of_an_encrypted_data_zip_are_checked() {
    let good = stored_zip(CAPTURE);
    let zip = with_encrypted_data_zip(&[
        ("metadata.json", b"{}"),
        ("HOST02.zip", truncate(&good, 70)),
        ("HOST03.log", &log_for(b"zip")),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let report = check(&[&write_file(dir.path(), "C.zip", &zip)]);
    let capture = only(&report);
    assert!(capture.zip.as_ref().unwrap().is_capture);
    assert_eq!(
        verdicts(&capture.children),
        [("HOST02.zip", Fail), ("HOST03.log", Warn)]
    );
    assert_eq!(capture.diagnosis.verdict, Fail);

    // On its own, a protected capture is only partly verified.
    // Without a certificate, it has no `metadata.json`.
    for others in [&[("metadata.json", &b"{}"[..])][..], &[]] {
        let zip = with_encrypted_data_zip(others);
        let report = check(&[&write_file(dir.path(), "C.zip", &zip)]);
        assert!(only(&report).children.is_empty());
        assert_eq!(only(&report).diagnosis.verdict, Warn);
    }
}

#[test]
fn zips_inside_a_zip_with_overlapping_entries_are_not_opened() {
    let inner = stored_zip(CAPTURE);
    let mut outer = stored_zip(&[("C1.zip", &inner), ("C2.zip", b"")]);
    // Both directory entries now point at the first one's data.
    let headers = common::positions(&outer, b"PK\x01\x02");
    let [first, second] = headers[headers.len() - 2..] else {
        unreachable!()
    };
    let same = outer[first..second].to_vec();
    outer[second..second + same.len()].copy_from_slice(&same);
    let dir = tempfile::tempdir().unwrap();
    let path = write_file(dir.path(), "all.zip", &outer);
    for quick in [false, true] {
        let report = check_with(&[&path], quick);
        let capture = only(&report);
        assert_eq!(capture.diagnosis.verdict, Fail);
        assert!(capture.children.is_empty());
        let conclusion = &capture.diagnosis.conclusion;
        assert!(conclusion.contains("not checked"), "{conclusion}");
    }
}

#[test]
fn named_folder_with_nothing_to_check_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let folder = |name: &str| {
        let path = dir.path().join(name);
        fs::create_dir_all(&path).unwrap();
        path
    };
    let (empty, notes, good) = (folder("empty/deeper"), folder("notes"), folder("good"));
    let empty = empty.parent().unwrap();
    write_file(&notes, "notes.txt", b"hello");
    write_file(&notes, "._C.zip", b"stub");
    write_file(&good, "C.zip", &stored_zip(CAPTURE));

    let report = check(&[empty, &good, &notes]);
    assert_eq!(verdicts(&report.captures), [("C.zip", Pass)]);
    let expected = [empty, &notes].map(|folder| {
        format!(
            "{}: no capture zip or log was found in this folder",
            folder.display()
        )
    });
    assert_eq!(report.errors, expected);

    // Searched before, or holding something that is listed as skipped.
    let skipped = folder("skipped");
    write_file(&skipped, "C.zip.part", b"PK");
    let extracted = folder("extracted");
    write_file(&extracted, "collection_context.json", b"{}");
    for inputs in [
        &[&*good, &good][..],
        &[dir.path(), &good, &notes],
        &[&skipped],
        &[&extracted],
    ] {
        let report = check(inputs);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }
}

#[test]
fn unfinished_downloads_and_empty_lone_logs_are_skipped_visibly() {
    let dir = tempfile::tempdir().unwrap();
    let good = stored_zip(CAPTURE);
    write_file(dir.path(), "C.zip", &good);
    let unfinished = ["A.zip.PART", "B.zip.crdownload", "D.zip.partial"];
    for name in unfinished {
        write_file(dir.path(), name, truncate(&good, 50));
    }
    write_file(dir.path(), "E.log", b"");
    write_file(dir.path(), "notes.part", b"hello");
    fs::create_dir(dir.path().join("F.zip.part")).unwrap();

    let report = check(&[dir.path()]);
    assert_eq!(verdicts(&report.captures), [("C.zip", Pass)]);
    let place = |name: &str| dir.path().join(name).display().to_string();
    let mut expected = unfinished
        .map(|name| format!("{}: an unfinished download; download it again", place(name)))
        .to_vec();
    expected.push(format!("{}: this log is empty", place("E.log")));
    assert_eq!(report.skipped, expected);

    // The report of the zip already says it.
    fs::rename(place("E.log"), place("C.log")).unwrap();
    let report = check(&[dir.path()]);
    assert_eq!(report.skipped.len(), 3, "{:?}", report.skipped);
}

#[test]
fn warnings_are_counted_for_an_unmatched_zip_too() {
    let warning = r#"{"client_time":1767225600,"level":"ERROR","message":"Something odd"}"#;
    let good = stored_zip(&capture_with_log(warning.as_bytes()));
    let (dir, _, _) = apart(&good, &log_for(b"other zip"));
    let report = check(&[dir.path()]);
    let diagnosis = &report.captures[0].diagnosis;
    assert_eq!(diagnosis.verdict, Pass);
    assert_eq!(
        diagnosis.conclusion,
        format!(
            "The zip is intact. {NO_LOG_MATCHES} The log also has 1 warning that does not change this result; review it."
        )
    );
}

#[test]
fn filter_chooses_files_in_folders_and_subfolders() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let zip = stored_zip(CAPTURE);
    write_file(dir.path(), "HOST01.zip", &zip);
    write_file(dir.path(), "HOST02.zip", &zip);
    write_file(&sub, "host01-b.ZIP", &zip);
    write_file(&sub, "DC1.zip", &zip);
    write_file(&sub, "notes.txt", b"not counted");

    let report = check_filtered(&[dir.path()], &["host01*"]);
    let expected = [("HOST01.zip", Pass), ("host01-b.ZIP", Pass)];
    assert_eq!(verdicts(&report.captures), expected);
    assert_eq!(report.filtered_out, 2);
    assert!(report.errors.is_empty(), "{:?}", report.errors);

    let report = check_filtered(&[dir.path()], &["host01.*", "DC?.zip"]);
    let expected = [("HOST01.zip", Pass), ("DC1.zip", Pass)];
    assert_eq!(verdicts(&report.captures), expected);
    assert_eq!(report.filtered_out, 2);
}

#[test]
fn filtered_zip_keeps_the_log_with_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    write_file(dir.path(), "C.zip", &zip);
    write_file(dir.path(), "C.log", &log_for(&zip));
    write_file(dir.path(), "other.log", &log_for(b"other"));

    let report = check_filtered(&[dir.path()], &["*.zip"]);
    assert!(only(&report).log.is_some());
    // The log that was used is not one that was left out.
    assert_eq!(report.filtered_out, 1);
}

#[test]
fn filter_leaves_named_files_alone() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    let named = write_file(dir.path(), "A.zip", &zip);
    write_file(dir.path(), "B.zip", &zip);

    for inputs in [[named.as_path(), dir.path()], [dir.path(), &named]] {
        let report = check_filtered(&inputs, &["B*"]);
        assert_eq!(
            verdicts(&report.captures),
            [("A.zip", Pass), ("B.zip", Pass)]
        );
        assert_eq!(report.filtered_out, 0);
    }
}

#[test]
fn filter_checks_everything_in_a_matching_bundle() {
    let dir = tempfile::tempdir().unwrap();
    let zip = stored_zip(CAPTURE);
    let outer = stored_zip(&[("A.zip", &zip), ("B.zip", &zip)]);
    write_file(dir.path(), "bundle.zip", &outer);

    let report = check_filtered(&[dir.path()], &["bundle*"]);
    assert_eq!(only(&report).children.len(), 2);
}

#[test]
fn folder_in_which_nothing_matches_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "A.zip", &stored_zip(CAPTURE));

    let report = check_filtered(&[dir.path()], &["B*"]);
    assert!(report.captures.is_empty());
    assert!(only_line(&report.errors).contains("matches the filter"));
    assert_eq!(report.filtered_out, 1);
}

#[test]
fn filter_applies_to_unfinished_downloads() {
    let dir = tempfile::tempdir().unwrap();
    write_file(dir.path(), "A.zip", &stored_zip(CAPTURE));
    write_file(dir.path(), "A2.zip.part", b"PK");
    write_file(dir.path(), "B.zip.part", b"PK");

    let report = check_filtered(&[dir.path()], &["A*.zip"]);
    assert!(only_line(&report.skipped).contains("A2.zip.part"));
    assert_eq!(report.filtered_out, 1);
}
