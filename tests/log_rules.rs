use std::io::Cursor;

use velocheck::log::{analyze, rules::classify};
use velocheck::model::{Finding, LogReport, Severity};

use Severity::{Critical, Harmless, Info, Warning};

fn assert_class(message: &str, severity: Severity, code: &str) {
    let found = classify(message).map(|(severity, code, _title)| (severity, code));
    assert_eq!(found, Some((severity, code)), "{message}");
}

fn leveled(lines: &[(&str, &str)]) -> LogReport {
    let mut log = String::from("[INFO] 2026-01-01T00:00:00Z Loaded embedded config\n");
    for (level, message) in lines {
        log += &format!("[{level}] 2026-01-01T00:00:00Z {message}\n");
    }
    analyze(Cursor::new(log), false)
        .unwrap()
        .expect("a Velociraptor log")
}

fn text(messages: &[&str]) -> LogReport {
    let lines: Vec<_> = messages.iter().map(|&message| ("INFO", message)).collect();
    leveled(&lines)
}

fn codes(findings: &[Finding]) -> Vec<&str> {
    findings.iter().map(|finding| finding.code).collect()
}

#[test]
fn out_of_space() {
    for message in [
        "write: There is NOT ENOUGH SPACE ON THE DISK.",
        "write /tmp/x: no space left on device",
        "zip: Disk full",
    ] {
        assert_class(message, Critical, "out-of-space");
    }
}

#[test]
fn crash() {
    assert_class(
        "panic: runtime error: index out of range",
        Critical,
        "crash",
    );
    assert_class("fatal error: out of memory", Critical, "crash");
}

#[test]
fn memory_limit() {
    assert_class("vql: MemoryError", Critical, "memory-limit");
    assert_class(
        "Exceeded memory limit, cancelling",
        Critical,
        "memory-limit",
    );
}

#[test]
fn progress_is_not_classified() {
    for start in [
        "Collecting file",
        "Processing Device",
        "Wrote",
        "tempfile: removed",
        "Query Stats",
        "Found ",
        "Starting collection",
        "Collected ",
        "Autoexec",
        "Output Prefix",
        "Log file is at",
        "Will collect",
        "Container hash",
    ] {
        // Every word that a later rule looks for, to show this one comes first.
        let message = format!(r"{start} C:\disk full\panic: fatal error timed out denied");
        assert_eq!(classify(&message), None, "{message}");
    }
    assert_eq!(classify(r"glob: Selecting glob C:\unable\disk full"), None);
    assert_eq!(classify("Compiled all artifacts."), None);
}

#[test]
fn errorlog_path_not_flagged() {
    let glob = r"auto: Selecting glob C:\Program Files\SQL\LOG\ERRORLOG";
    let file = r"Collecting file C:\disk full\error.log into /uploads/error.log (1 bytes)";
    assert_eq!(classify(glob), None);
    assert_eq!(classify(file), None);
    let report = leveled(&[("ERROR", glob), ("ERROR", file)]);
    assert!(report.findings.is_empty());
    assert!(!report.out_of_space);
}

#[test]
fn timeout() {
    assert_class(
        "collect: Timeout Error: Collection timed out after 10s",
        Warning,
        "timeout",
    );
    assert_class("Query TIMED OUT", Warning, "timeout");
}

#[test]
fn protected_process() {
    for message in [
        "token: OpenProcess for 4 (System) : Access is denied.",
        "token: Access is denied.",
        "modules: GetProcessModules 4 (System) : Module32First for pid 4: The handle is invalid.",
        "modules: Module32First for pid 4: The handle is invalid.",
    ] {
        assert_class(message, Harmless, "protected-process");
    }
}

#[test]
fn tempfile_backing() {
    assert_class(
        r"Materialize of LET x: Expand larger than 1000 rows, VQL will switch to tempfile backing on C:\T\VQL_x_.jsonl1",
        Harmless,
        "tempfile-backing",
    );
}

#[test]
fn no_bundled_tools() {
    for message in [
        "Unable to open file /uploads/inventory.csv zip: not a valid zip file",
        "Unable to open file /uploads/inventory.csv: zip: not a valid zip file",
    ] {
        assert_class(message, Harmless, "no-bundled-tools");
    }
}

#[test]
fn raw_disk_probe() {
    assert_class(
        r"Globber: GetFileInformationByHandle \\?\GLOBALROOT\Device\Harddisk0: Incorrect function.",
        Harmless,
        "raw-disk-probe",
    );
}

#[test]
fn file_not_collected() {
    assert_class(
        r"upload: Unable to open C:\a\b.dat: open ...: The system cannot find the file specified.",
        Warning,
        "file-not-collected",
    );
}

#[test]
fn corrupt_source() {
    assert_class(
        "lzxpress_decompress: Corruption detected",
        Warning,
        "corrupt-source",
    );
    assert_class(
        r"prefetch: Unable to parse file C:\Windows\Prefetch\A.pf",
        Warning,
        "corrupt-source",
    );
}

#[test]
fn wmi_namespace() {
    assert_class("wmi: Invalid namespace", Info, "wmi-namespace");
}

#[test]
fn error_words_are_unrecognized() {
    for word in [
        "error",
        "FAILED",
        "failure",
        "denied",
        "unable",
        "cannot",
        "invalid",
        "cancelled",
    ] {
        assert_class(&format!("x: {word}."), Warning, "unrecognized");
    }
    // Only whole words count.
    assert_eq!(classify("Reading errorlog of the terrorist_unabled"), None);
}

#[test]
fn unknown_error_visible() {
    let message = "sigma: something failed badly";
    let report = text(&[message]);
    assert_eq!(codes(&report.findings), ["unrecognized"]);
    let finding = &report.findings[0];
    assert_eq!(finding.severity, Warning);
    assert_eq!(finding.count, 1);
    assert_eq!(finding.examples, [message]);
}

#[test]
fn error_level_without_an_error_word_is_unrecognized() {
    for level in ["ERROR", "error", "Error"] {
        let report = leveled(&[(level, "sigma: rule 7 gave up")]);
        assert_eq!(codes(&report.findings), ["unrecognized"], "{level}");
    }
    assert!(text(&["sigma: rule 7 gave up"]).findings.is_empty());

    let json = concat!(
        r#"{"level":"info","msg":"Autoexec with parameters","time":"2026-01-01T00:00:00Z"}"#,
        "\n",
        r#"{"level":"error","msg":"sigma: gave up","time":"2026-01-01T00:00:00Z"}"#,
    );
    let report = analyze(Cursor::new(json), false).unwrap().unwrap();
    assert_eq!(codes(&report.findings), ["unrecognized"]);
}

#[test]
fn out_of_space_sets_the_flag() {
    assert!(!text(&["sigma: failed"]).out_of_space);
    assert!(text(&["zip: There is not enough space on the disk."]).out_of_space);
}

#[test]
fn groups_repeats() {
    let messages: Vec<_> = (0..500)
        .map(|pid| format!("token: OpenProcess for {pid} (System) : Access is denied."))
        .collect();
    let messages: Vec<_> = messages.iter().map(String::as_str).collect();
    let report = text(&messages);
    assert_eq!(codes(&report.findings), ["protected-process"]);
    assert_eq!(report.findings[0].count, 500);
    assert_eq!(report.findings[0].examples, messages[..100]);
}

#[test]
fn examples_are_distinct_and_in_order() {
    let report = text(&["plugin 2 failed", "plugin 1 failed", "plugin 2 failed"]);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].count, 3);
    assert_eq!(
        report.findings[0].examples,
        ["plugin 2 failed", "plugin 1 failed"]
    );
}

#[test]
fn unrecognized_groups_ignore_paths_and_digits() {
    let report = text(&[
        r"yara: cannot scan C:\Program Files (x86)\a\my file.dll: code 5",
        r"yara: cannot scan D:\b.sys: code 1234",
        r"yara: cannot scan \\server\share\c: code 1",
        "yara: cannot scan /var/log/d: code 2",
        r"yara: cannot scan C:\b.sys: bad header",
    ]);
    let counts: Vec<_> = report.findings.iter().map(|f| f.count).collect();
    assert_eq!(counts, [4, 1]);
}

#[test]
fn findings_are_worst_first_then_most_frequent() {
    let report = text(&[
        "wmi: Invalid namespace",
        "token: Access is denied.",
        "sigma: failed",
        "lzxpress_decompress: Corruption detected",
        "lzxpress_decompress: Corruption detected",
        "panic: boom",
    ]);
    assert_eq!(
        codes(&report.findings),
        [
            "crash",
            "corrupt-source",
            "unrecognized",
            "wmi-namespace",
            "protected-process"
        ]
    );
}

#[test]
fn long_example_is_cut_on_a_char_boundary() {
    let message = format!("failed {}", "é".repeat(1000));
    let example = text(&[&message]).findings[0].examples[0].clone();
    let start = example.strip_suffix('…').unwrap();
    assert_eq!(start.chars().count(), 300);
    assert!(message.starts_with(start));
}

#[test]
fn group_cap() {
    // Distinct in letters, since digits do not make a new group.
    let messages: Vec<_> = (0..5000)
        .map(|n: u32| {
            let name: String = n
                .to_string()
                .bytes()
                .map(|digit| char::from(digit - b'0' + b'a'))
                .collect();
            format!("plugin {name} failed")
        })
        .collect();
    let mut messages: Vec<_> = messages.iter().map(String::as_str).collect();
    // Known rules are still reported once the groups are full.
    messages.push("panic: boom");
    let report = text(&messages);
    assert_eq!(report.findings.len(), 1002);
    assert_eq!(report.findings[0].code, "crash");
    let unrecognized = report.findings.iter().filter(|f| f.code == "unrecognized");
    assert_eq!(unrecognized.map(|f| f.count).sum::<u64>(), 5000);
    let overflow = report.findings.iter().find(|f| f.count == 4000).unwrap();
    assert_eq!(overflow.examples[0], "plugin baaa failed");
}

#[test]
fn a_path_cannot_make_a_message_harmless() {
    for message in [
        r"upload: Unable to open C:\x\Module32First.txt: open x: The system cannot find the file specified.",
        r"upload: Unable to open C:\x\token: Access is denied",
        r"upload: Unable to open C:\x\OpenProcess.log: Access is denied.",
        r"upload: Unable to open C:\GLOBALROOT\GetFileInformationByHandle.txt: Access is denied.",
        r"upload: Unable to open C:\switch to tempfile backing\a: Access is denied.",
        r"upload: Unable to open C:\Unable to open file /uploads/ not a valid zip file: denied",
    ] {
        assert_class(message, Warning, "file-not-collected");
    }
}

#[test]
fn a_path_cannot_make_a_message_critical() {
    for folder in [
        "disk full",
        "not enough space on the disk",
        "no space left on device",
        "MemoryError",
        "old memory limit",
    ] {
        let message = format!(
            r"upload: Unable to open C:\{folder}\a.txt: open x: The system cannot find the file specified."
        );
        assert_class(&message, Warning, "file-not-collected");
    }
    assert_class(
        r"upload: Unable to open C:\a\disk full",
        Warning,
        "file-not-collected",
    );
    assert_class(
        r"upload: Unable to open C:\logs\panic: open x: Access is denied.",
        Warning,
        "file-not-collected",
    );
}

#[test]
fn out_of_space_after_a_path_is_still_found() {
    for message in [
        r"upload: Unable to open C:\a.txt: write D:\out.zip: There is not enough space on the disk.",
        "Disk full.",
        "There is not enough space on the disk.",
        "write /tmp/x: no space left on device (retrying)",
    ] {
        assert_class(message, Critical, "out-of-space");
    }
}

#[test]
fn resource_phrases_outside_the_critical_shapes_are_warnings() {
    for message in [
        "the disk full",
        "zip: disk full while writing",
        "write x - no space left on device",
        "Query exceeded memory limit",
        "Got MemoryError while parsing",
        "zip says not enough space on the disk here",
    ] {
        assert_class(message, Warning, "possible-resource-limit");
        assert!(!text(&[message]).out_of_space, "{message}");
    }
    assert_eq!(classify(r"Collecting file C:\the disk full\a"), None);
}

#[test]
fn crash_words_elsewhere_are_still_reported() {
    for message in ["plugin x hit panic: boom", "goroutine panic: boom"] {
        assert_class(message, Warning, "unrecognized");
    }
    assert_class("plugin x: panic: boom", Critical, "crash");
}

#[test]
fn unprefixed_crash_line_in_a_text_log_is_classified() {
    for line in [
        "panic: runtime error: invalid memory address or nil pointer dereference",
        "fatal error: concurrent map writes",
    ] {
        let log = format!("[INFO] 2026-01-01T00:00:00Z Loaded embedded config\n{line}\n");
        let report = analyze(Cursor::new(log), false).unwrap().unwrap();
        assert_eq!(codes(&report.findings), ["crash"], "{line}");
        assert_eq!(report.findings[0].severity, Critical);
    }
}

#[test]
fn recovered_panic_is_not_a_crash() {
    for message in [
        "PANIC: runtime error: invalid memory address or nil pointer dereference",
        "PANIC runtime error: index out of range [3] with length 3",
    ] {
        assert_class(message, Warning, "artifact-error");
        let report = text(&[message]);
        assert_eq!(
            report.findings[0].title,
            "Part of an artifact failed inside Velociraptor"
        );
    }
    assert_class(
        "panic: runtime error: index out of range",
        Critical,
        "crash",
    );
    assert_class("fatal error: concurrent map writes", Critical, "crash");
    // A stated critical cause still wins.
    assert_class(
        "PANIC: write: no space left on device",
        Critical,
        "out-of-space",
    );
}

#[test]
fn missing_fields_are_one_finding() {
    let messages: Vec<_> = (0..200)
        .map(|n| format!("Symbol Field{n} not found. Current Scope is [Error, denied]"))
        .collect();
    assert_class(&messages[0], Info, "missing-field");
    let messages: Vec<_> = messages.iter().map(String::as_str).collect();
    let report = text(&messages);
    assert_eq!(codes(&report.findings), ["missing-field"]);
    let finding = &report.findings[0];
    assert_eq!(
        finding.title,
        "An artifact's query used a field that does not exist"
    );
    assert_eq!(finding.count, 200);
    assert_eq!(finding.examples, messages[..100]);
    // Only at the start of a message.
    assert_eq!(classify("x: Symbol a not found. Current Scope is []"), None);
    assert_eq!(classify("Symbol server found. Current Scope is []"), None);
    // The name is one word, or this is another message.
    assert_eq!(classify("Symbol table for a.dll not found."), None);
    assert_eq!(classify("Symbol  not found."), None);
    assert_class(
        "Symbol server failed: a.pdb not found.",
        Warning,
        "unrecognized",
    );
}

#[test]
fn protected_process_memory() {
    assert_class(
        "vad: OpenProcess for pid  1 (a.exe) : Access is denied.",
        Harmless,
        "protected-process",
    );
    assert_class(
        "vad: OpenProcess for pid  1 (a.exe) : Operation failed.",
        Warning,
        "unrecognized",
    );
}

#[test]
fn file_not_scanned() {
    for message in [
        r"yara: Failed to open C:\a\b.dll: Access is denied.",
        r"yara: Failed to open C:\timed out\b.dll with accessor auto: Access is denied.",
    ] {
        assert_class(message, Warning, "file-not-scanned");
    }
    let report = text(&[r"yara: Failed to open C:\a.dll: Access is denied."]);
    assert_eq!(report.findings[0].title, "A file could not be scanned");
}

#[test]
fn scan_retry() {
    for message in [
        r"Directly scanning file C:\a\b.dll failed, will use accessor",
        r"yara: Directly scanning file C:\a\b.dll failed, will use accessor",
        r"Directly scanning file C:\timed out\a.dll failed, will use accessor",
    ] {
        assert_class(message, Harmless, "scan-retry");
    }
}

#[test]
fn file_not_parsed() {
    for message in [
        r"Unable to open file C:\a\b.dat: The system cannot find the file specified.",
        r"parse_ese: Unable to open file C:\a\b.dat: Access is denied.",
        r"Unable to open file C:\timed out\b.dat: Access is denied.",
        r"srum_lookup_id: ReadCatalog: Unable to open file C:\a\b.dat: Access is denied.",
        r"Unable to open file C:\uploads\inventory.csv: zip: not a valid zip file",
    ] {
        assert_class(message, Warning, "file-not-parsed");
    }
    let report = text(&[r"Unable to open file C:\a.dat: Access is denied."]);
    assert_eq!(
        report.findings[0].title,
        "A file could not be opened for parsing"
    );
    // An upload is a file that was not collected, whatever its path.
    assert_class(
        r"upload: Unable to open file C:\a.dat: Access is denied.",
        Warning,
        "file-not-collected",
    );
}

#[test]
fn a_path_cannot_make_a_new_rule_match() {
    for (message, code) in [
        (
            r"upload: Unable to open C:\x\Directly scanning file a failed, will use accessor",
            "file-not-collected",
        ),
        (
            r"yara: Failed to open C:\vad OpenProcess for pid 1\Access is denied: x",
            "file-not-scanned",
        ),
        (
            r"parse_ese: Unable to open file C:\PANIC\panic\fatal error\a: x",
            "file-not-parsed",
        ),
    ] {
        assert_class(message, Warning, code);
    }
}

#[test]
fn dropped_examples_are_noted() {
    let messages: Vec<_> = (0..101).map(|n| format!("plugin {n} failed")).collect();
    let mut messages: Vec<_> = messages.iter().map(String::as_str).collect();
    let last = messages.pop().unwrap();
    // Repeats of kept examples drop nothing.
    messages.extend_from_within(..);
    let report = text(&messages);
    assert_eq!(report.findings[0].count, 200);
    assert_eq!(report.findings[0].examples.len(), 100);
    assert!(!report.findings[0].examples_dropped);

    messages.push(last);
    let report = text(&messages);
    assert_eq!(report.findings[0].examples.len(), 100);
    assert!(report.findings[0].examples_dropped);
}
