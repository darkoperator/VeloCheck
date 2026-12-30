mod common;

use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use velocheck::model::{Finding, Severity, ZipReport, ZipState};
use velocheck::source::Source;
use velocheck::zipcheck::check;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipWriter};

use common::{
    CAPTURE, SPLIT_NAME, deflated_zip, positions, replace, split_zip, stored_zip, truncate,
    write_file, zip_with,
};

const LOCAL_HEADER: &[u8] = b"PK\x03\x04";
const DIRECTORY_HEADER: &[u8] = b"PK\x01\x02";
const END_RECORD: &[u8] = b"PK\x05\x06";
const ZIP64_RECORD: &[u8] = b"PK\x06\x06";

fn check_with(bytes: &[u8], quick: bool) -> ZipReport {
    let dir = tempfile::tempdir().unwrap();
    let path = write_file(dir.path(), "HOST01.zip", bytes);
    check(&Source::file(&path).unwrap(), quick, &|_| {}).unwrap()
}

fn full(bytes: &[u8]) -> ZipReport {
    check_with(bytes, false)
}

fn sha256(bytes: &[u8]) -> Option<String> {
    let digest = Sha256::digest(bytes);
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

fn codes(report: &ZipReport) -> Vec<&str> {
    report.findings.iter().map(|f| f.code).collect()
}

/// The report's only finding.
fn only(report: &ZipReport) -> &Finding {
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    &report.findings[0]
}

#[test]
fn intact_stored() {
    let zip = stored_zip(CAPTURE);
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Intact);
    assert_eq!(report.sha256, sha256(&zip));
    assert_eq!(report.size, zip.len() as u64);
    assert_eq!(report.entries, CAPTURE.len() as u64);
    assert!(report.is_capture);
    assert!(report.findings.is_empty());
}

#[test]
fn intact_deflated() {
    let zip = deflated_zip(CAPTURE);
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Intact);
    assert_eq!(report.sha256, sha256(&zip));
    assert!(report.is_capture);
}

#[test]
fn intact_with_archive_comment() {
    let mut zip = stored_zip(CAPTURE);
    let comment_len = zip.len() - 2;
    zip[comment_len] = 5;
    zip.extend_from_slice(b"notes");
    assert_eq!(full(&zip).state, ZipState::Intact);
}

#[test]
fn unrelated_zip_is_not_a_capture() {
    let report = full(&stored_zip(&[("notes.txt", b"hello")]));
    assert_eq!(report.state, ZipState::Intact);
    assert!(!report.is_capture);
    assert!(report.findings.is_empty());
}

/// What Velociraptor writes when a collection is protected: the capture itself
/// is in an encrypted `data.zip`.
fn encrypted_capture() -> Vec<u8> {
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.start_file("metadata.json", options).unwrap();
    writer.write_all(b"{}").unwrap();
    let encrypted = options.with_aes_encryption(AesMode::Aes256, "password");
    writer.start_file("data.zip", encrypted).unwrap();
    writer.write_all(b"x").unwrap();
    writer.finish().unwrap().into_inner()
}

#[test]
fn encrypted_container_is_a_capture_without_member_check() {
    let report = full(&encrypted_capture());
    assert_eq!(report.state, ZipState::Partial);
    assert!(report.is_capture);
    assert_eq!(codes(&report), ["encrypted"]);
}

/// A zip whose first entry is an encrypted `data.zip`.
fn password_protected(others: &[&str]) -> Vec<u8> {
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let encrypted = options.with_aes_encryption(AesMode::Aes256, "password");
    writer.start_file("data.zip", encrypted).unwrap();
    writer.write_all(b"x").unwrap();
    for name in others {
        writer.start_file(*name, options).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// With a password instead of a certificate, there is no `metadata.json`.
#[test]
fn lone_encrypted_data_zip_is_a_capture() {
    let report = full(&password_protected(&[]));
    assert_eq!(report.state, ZipState::Partial);
    assert!(report.is_capture);
    assert_eq!(codes(&report), ["encrypted"]);
}

#[test]
fn encrypted_data_zip_beside_other_files_is_not_a_capture() {
    assert!(!full(&password_protected(&["notes.txt"])).is_capture);
}

#[test]
fn data_zip_that_is_not_encrypted_does_not_make_a_capture() {
    assert!(!full(&stored_zip(&[("data.zip", b"x")])).is_capture);
    let report = full(&stored_zip(&[("metadata.json", b"{}"), ("data.zip", b"x")]));
    assert_eq!(report.state, ZipState::Intact);
    assert!(!report.is_capture);
}

#[test]
fn truncated() {
    let zip = stored_zip(CAPTURE);
    let cut = truncate(&zip, 70);
    let report = full(cut);
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(only(&report).code, "truncated");
    assert_eq!(only(&report).severity, Severity::Critical);
    assert_eq!(
        only(&report).title,
        "The end of the zip is missing or damaged"
    );
    assert_eq!(report.sha256, sha256(cut));
}

#[test]
fn every_truncation_is_damaged() {
    let zip = stored_zip(CAPTURE);
    for len in 0..zip.len() {
        let report = full(&zip[..len]);
        assert_eq!(report.state, ZipState::Damaged, "cut to {len} bytes");
    }
}

#[test]
fn truncated_with_inner_zip() {
    let inner = stored_zip(CAPTURE);
    let mut entries = CAPTURE.to_vec();
    entries.push(("uploads/auto/C%3A/inner.zip", &inner));
    let mut zip = stored_zip(&entries);
    let inner_at = positions(&zip, &inner)[0];
    zip.truncate(inner_at + inner.len());
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(codes(&report), ["truncated"]);
}

#[test]
fn trailing_bytes_are_damage() {
    let mut zip = stored_zip(CAPTURE);
    zip.extend_from_slice(&[0; 100]);
    assert_eq!(full(&zip).state, ZipState::Damaged);
}

#[test]
fn bad_crc() {
    let mut zip = stored_zip(CAPTURE);
    let at = positions(&zip, b"quick brown")[0];
    zip[at] ^= 1;
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Damaged);
    let finding = only(&report);
    assert_eq!(finding.code, "bad-entry");
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.count, 1);
    assert_eq!(finding.examples, ["uploads/auto/C%3A/a.txt"]);
    assert_eq!(report.sha256, sha256(&zip));
}

#[test]
fn damaged_deflate_data() {
    let data = b"abcdefgh".repeat(100);
    let mut zip = deflated_zip(&[("big.txt", &data)]);
    let data_at = 30 + "big.txt".len();
    zip[data_at] = 0xff;
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(only(&report).code, "bad-entry");
}

/// Hostile bytes anywhere give a report, and never pass for good contents or names.
#[test]
fn any_changed_byte_is_survived_and_changed_data_or_name_is_found() {
    let zip = stored_zip(CAPTURE);
    // Each name appears in the local header and in the directory.
    let covered: Vec<_> = CAPTURE
        .iter()
        .flat_map(|(name, data)| {
            let names = positions(&zip, name.as_bytes());
            assert_eq!(names.len(), 2);
            let names = names.into_iter().map(|at| at..at + name.len());
            let at = positions(&zip, data)[0];
            names.chain(std::iter::once(at..at + data.len()))
        })
        .collect();
    for at in 0..zip.len() {
        for value in [0x00, 0x7f, 0xff] {
            let mut changed = zip.clone();
            changed[at] = value;
            let report = full(&changed);
            if changed != zip && covered.iter().any(|range| range.contains(&at)) {
                assert_eq!(report.state, ZipState::Damaged, "byte {at}");
            }
        }
    }
}

#[test]
fn many_bad_entries_give_one_finding() {
    let mut zip = stored_zip(&[
        ("a\x1b[31m.txt", b"damage"),
        ("fine.txt", b"fine"),
        ("b.txt", b"damage"),
    ]);
    replace(&mut zip, b"damage", b"DAMAGE");
    let report = full(&zip);
    let finding = only(&report);
    assert_eq!(finding.code, "bad-entry");
    assert_eq!(finding.count, 2);
    let example = &finding.examples[0];
    assert!(example.starts_with('a') && !example.contains('\x1b'));
}

#[test]
fn wrong_uncompressed_size() {
    // A CRC cannot catch a size that is only declared wrong.
    let mut zip = stored_zip(&[("a.txt", b"hello")]);
    let header = positions(&zip, DIRECTORY_HEADER)[0];
    assert_eq!(zip[header + 24], 5);
    zip[header + 24] = 6;
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(only(&report).code, "bad-entry");
}

#[test]
fn name_that_differs_from_the_local_header() {
    let mut entries = CAPTURE.to_vec();
    entries.push(("uploads/evil.exe", b"MZ"));
    let zip = stored_zip(&entries);
    for name in ["uploads/evil.exe", "collection_context.json"] {
        for at in positions(&zip, name.as_bytes()) {
            let mut changed = zip.clone();
            changed[at + 8] ^= 1;
            let report = full(&changed);
            assert_eq!(report.state, ZipState::Damaged, "{name} at {at}");
            assert_eq!(report.findings[0].code, "bad-entry");
            assert_eq!(report.findings[0].count, 1);
        }
    }
}

#[test]
fn method_that_differs_from_the_local_header() {
    let mut zip = stored_zip(&[("a.txt", b"hello")]);
    let local = positions(&zip, LOCAL_HEADER)[0];
    zip[local + 8] = 8;
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(only(&report).code, "bad-entry");
}

/// A zip with one compressed entry, and `extra` after its compressed data.
/// The data has no long repeats, so it reads the same as Deflate and Deflate64.
fn compressed_zip(method: u8, extra: &[u8]) -> Vec<u8> {
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    let mut zip = zip_with(&[("a.txt", b"some words, some more words")], options);
    let directory = positions(&zip, DIRECTORY_HEADER)[0];
    zip.splice(directory..directory, extra.iter().copied());

    let directory = directory + extra.len();
    zip[8] = method;
    zip[directory + 10] = method;
    zip[directory + 20] += extra.len() as u8; // compressed size
    let end = positions(&zip, END_RECORD)[0];
    zip[end + 16] += extra.len() as u8; // directory offset
    zip
}

#[test]
fn compressed_data_must_use_its_whole_size() {
    for method in [8, 9] {
        let report = full(&compressed_zip(method, b""));
        assert_eq!(report.state, ZipState::Intact, "method {method}");
        for extra in [b"x".as_slice(), &[b'x'; 20]] {
            let report = full(&compressed_zip(method, extra));
            assert_eq!(report.state, ZipState::Damaged, "method {method}");
            assert_eq!(only(&report).code, "bad-entry");
        }
    }
}

/// A zip whose only directory entry keeps its sizes and offset in a Zip64 field.
fn zip64_entry(sizes_and_offset: [u64; 3]) -> Vec<u8> {
    let mut zip = stored_zip(&[("a.txt", b"hello")]);
    let directory = positions(&zip, DIRECTORY_HEADER)[0];
    zip[directory + 20..directory + 28].fill(0xff);
    zip[directory + 42..directory + 46].fill(0xff);
    zip[directory + 30] = 28;
    let mut field = vec![1, 0, 24, 0];
    field.extend(
        sizes_and_offset
            .iter()
            .flat_map(|value| value.to_le_bytes()),
    );
    let end = positions(&zip, END_RECORD)[0];
    zip[end + 12] += 28; // directory size
    zip.splice(end..end, field);
    zip
}

#[test]
fn zip64_entry_sizes_and_offset() {
    let report = full(&zip64_entry([5, 5, 0]));
    assert_eq!(report.state, ZipState::Intact, "{:?}", report.findings);
    for wrong in [
        [6, 5, 0],
        [5, 6, 0],
        [5, 5, 1],
        [u64::MAX, u64::MAX, 0],
        [5, 5, u64::MAX],
    ] {
        let report = full(&zip64_entry(wrong));
        assert_eq!(report.state, ZipState::Damaged, "{wrong:?}");
        assert_eq!(only(&report).code, "bad-entry");
    }
}

#[test]
fn missing_local_header() {
    let mut zip = stored_zip(CAPTURE);
    let header = positions(&zip, LOCAL_HEADER)[1];
    zip[header] = 0;
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(only(&report).code, "bad-entry");
}

#[test]
fn damaged_directory() {
    let mut zip = stored_zip(CAPTURE);
    let header = positions(&zip, DIRECTORY_HEADER)[2];
    zip[header] = 0;
    for quick in [false, true] {
        let report = check_with(&zip, quick);
        assert_eq!(report.state, ZipState::Damaged);
        assert!(codes(&report).contains(&"bad-directory"));
        assert_eq!(report.sha256, if quick { None } else { sha256(&zip) });
    }
}

#[test]
fn directory_with_more_entries_than_declared() {
    let mut zip = stored_zip(CAPTURE);
    let end = positions(&zip, END_RECORD)[0];
    let fewer = CAPTURE.len() as u8 - 1;
    zip[end + 8] = fewer;
    zip[end + 10] = fewer;
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(only(&report).code, "bad-directory");
}

#[test]
fn empty_directory_after_data_is_damaged() {
    let mut zip = stored_zip(CAPTURE);
    let directory = positions(&zip, DIRECTORY_HEADER)[0];
    zip.truncate(directory);
    zip.extend_from_slice(END_RECORD);
    zip.extend_from_slice(&[0; 12]);
    zip.extend_from_slice(&(directory as u32).to_le_bytes());
    zip.extend_from_slice(&[0; 2]);
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(only(&report).code, "bad-directory");
}

#[test]
fn zip64() {
    let names: Vec<String> = (0..70_000).map(|i| format!("{i}")).collect();
    let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b""[..])).collect();
    let mut zip = stored_zip(&entries);
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Intact, "{:?}", report.findings);
    assert_eq!(report.entries, 70_000);

    // Hostile values in the Zip64 record: entry counts, size, directory size and offset.
    let record = *positions(&zip, ZIP64_RECORD).last().unwrap();
    for field in [4, 24, 32, 40, 48] {
        let original = zip.clone();
        zip[record + field..record + field + 8].fill(0xff);
        assert_eq!(full(&zip).state, ZipState::Damaged, "field at {field}");
        zip = original;
    }
}

/// Three entries, the first and last with the same name.
fn zip_with_duplicates() -> Vec<u8> {
    let mut zip = stored_zip(&[("a1", b"first"), ("b", b"other"), ("a2", b"second")]);
    replace(&mut zip, b"a2", b"a1");
    zip
}

#[test]
fn duplicate_names() {
    let report = full(&zip_with_duplicates());
    assert_eq!(report.state, ZipState::Intact);
    let finding = only(&report);
    assert_eq!(finding.code, "duplicate-names");
    assert_eq!(finding.severity, Severity::Warning);
    assert_eq!(finding.count, 1);
    assert_eq!(finding.examples, ["a1"]);
    assert!(finding.title.contains("overwrite"));
    assert_eq!(report.entries, 3);
}

#[test]
fn damage_in_either_duplicate_is_a_split_file() {
    for data in [b"first".as_slice(), b"second"] {
        let mut zip = zip_with_duplicates();
        let at = positions(&zip, data)[0];
        zip[at] ^= 1;
        let report = full(&zip);
        assert_eq!(report.state, ZipState::Damaged);
        assert_eq!(codes(&report), ["bad-entry", "split-file"]);
        for finding in &report.findings {
            assert_eq!(finding.severity, Severity::Critical);
            assert_eq!(finding.count, 1);
            assert_eq!(finding.examples, ["a1"]);
        }
        assert_eq!(
            report.findings[1].title,
            "Damaged files that were written more than once"
        );
    }
}

#[test]
fn repeated_names_are_split_files_only_when_a_copy_is_damaged() {
    // Three copies of the split file, two of them damaged, and a sound pair.
    let mut zip = stored_zip(&[
        ("s1", b"damage"),
        ("s2", b"damage"),
        ("s3", b"fine"),
        ("d1", b"fine"),
        ("d2", b"fine"),
    ]);
    for (from, to) in [(b"s2", b"s1"), (b"s3", b"s1"), (b"d2", b"d1")] {
        replace(&mut zip, from, to);
    }
    replace(&mut zip, b"damage", b"DAMAGE");
    let report = full(&zip);
    assert_eq!(
        codes(&report),
        ["bad-entry", "split-file", "duplicate-names"]
    );
    let counts: Vec<_> = report.findings.iter().map(|f| f.count).collect();
    assert_eq!(counts, [2, 1, 1]);
    assert_eq!(report.findings[0].examples, ["s1"]);
    assert_eq!(report.findings[1].examples, ["s1"]);
    assert_eq!(report.findings[2].examples, ["d1"]);
}

#[test]
fn quick_mode_cannot_see_that_a_repeated_file_is_damaged() {
    let report = check_with(&split_zip(), true);
    assert_eq!(report.state, ZipState::Partial);
    assert_eq!(codes(&report), ["quick", "duplicate-names"]);
    assert_eq!(report.findings[1].examples, [SPLIT_NAME]);
}

#[test]
fn long_names_with_the_same_start_are_both_kept() {
    let start = "a".repeat(400);
    let names = [format!("{start}1"), format!("{start}2")];
    let mut zip = stored_zip(&[(&names[0], b"damage"), (&names[1], b"damage")]);
    replace(&mut zip, b"damage", b"DAMAGE");
    let report = full(&zip);
    let cut = format!("{}…", "a".repeat(300));
    assert_eq!(only(&report).examples, [cut.clone(), cut]);
    assert!(!only(&report).examples_dropped);
}

#[test]
fn at_most_100_examples_are_kept_in_order() {
    let mut names: Vec<_> = (0..150).map(|n| format!("bad{n}.txt")).collect();
    names[0] = "é".repeat(400);
    let entries: Vec<_> = names.iter().map(|n| (n.as_str(), &b"damage"[..])).collect();
    let mut zip = stored_zip(&entries);
    replace(&mut zip, b"damage", b"DAMAGE");
    let report = full(&zip);
    let finding = only(&report);
    assert_eq!(finding.count, 150);
    assert_eq!(finding.examples.len(), 100);
    assert_eq!(finding.examples[0], format!("{}…", "é".repeat(300)));
    assert!(finding.examples_dropped);
    assert_eq!(finding.examples[1..], names[1..100]);
}

#[test]
fn encrypted() {
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let zip = zip_with(
        &[("secret1", b"x"), ("secret2", b"y")],
        options.with_aes_encryption(AesMode::Aes256, "password"),
    );
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Partial);
    let finding = only(&report);
    assert_eq!(finding.code, "encrypted");
    assert_eq!(finding.severity, Severity::Warning);
    assert_eq!(finding.count, 2);
    assert_eq!(finding.examples, ["secret1", "secret2"]);
}

#[test]
fn encrypted_entry_without_its_data_is_damaged() {
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let mut zip = zip_with(
        &[("secret", b"x")],
        options.with_aes_encryption(AesMode::Aes256, "password"),
    );
    let header = positions(&zip, DIRECTORY_HEADER)[0];
    zip[header + 22] = 0x7f; // compressed size
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(codes(&report), ["bad-entry", "encrypted"]);
}

#[test]
fn unsupported_method() {
    let mut zip = stored_zip(&[("a.txt", b"hello")]);
    let local = positions(&zip, LOCAL_HEADER)[0];
    let central = positions(&zip, DIRECTORY_HEADER)[0];
    zip[local + 8] = 98; // PPMd
    zip[central + 10] = 98;
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Partial);
    assert_eq!(only(&report).code, "unsupported-method");
    assert_eq!(only(&report).severity, Severity::Warning);
    assert_eq!(only(&report).examples, ["a.txt"]);
}

#[test]
fn damage_outranks_partial() {
    let mut zip = stored_zip(&[("a", b"one"), ("b", b"damage")]);
    replace(&mut zip, b"damage", b"DAMAGE");
    let directory = positions(&zip, DIRECTORY_HEADER)[0];
    zip[directory + 8] |= 1; // encrypted
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(codes(&report), ["bad-entry", "encrypted"]);
}

#[test]
fn quick() {
    let report = check_with(&stored_zip(CAPTURE), true);
    assert_eq!(report.state, ZipState::Partial);
    assert_eq!(report.sha256, None);
    assert!(report.is_capture);
    assert_eq!(report.entries, CAPTURE.len() as u64);
    assert_eq!(only(&report).code, "quick");
    assert_eq!(only(&report).severity, Severity::Warning);
}

#[test]
fn quick_truncated() {
    let zip = stored_zip(CAPTURE);
    let report = check_with(truncate(&zip, 70), true);
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(report.sha256, None);
    assert!(codes(&report).contains(&"truncated"));
}

#[test]
fn missing_member() {
    let without = |name: &str| -> ZipReport {
        let entries: Vec<_> = CAPTURE.iter().copied().filter(|e| e.0 != name).collect();
        full(&stored_zip(&entries))
    };
    let report = without("uploads.json");
    assert_eq!(report.state, ZipState::Intact);
    assert_eq!(only(&report).code, "missing-member");
    assert_eq!(only(&report).severity, Severity::Warning);
    assert_eq!(only(&report).examples, ["uploads.json"]);

    let report = without("client_info.json");
    assert_eq!(report.state, ZipState::Intact);
    assert!(report.findings.is_empty());
}

#[test]
fn empty_file() {
    let report = full(b"");
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(only(&report).code, "not-a-zip");
    assert_eq!(only(&report).severity, Severity::Critical);
    assert_eq!(only(&report).title, "The file is empty");
    assert_eq!(report.sha256, sha256(b""));
}

#[test]
fn file_that_does_not_start_like_a_zip() {
    for bytes in [&b"<!DOCTYPE html><title>Sign in</title>"[..], b"P"] {
        let report = full(bytes);
        assert_eq!(report.state, ZipState::Damaged);
        assert_eq!(only(&report).code, "not-a-zip");
        assert_eq!(only(&report).severity, Severity::Critical);
        assert_eq!(only(&report).title, "The file does not start like a zip");
        assert_eq!(report.sha256, sha256(bytes));
    }
    // A readable directory proves that it is a zip, whatever comes first.
    let mut zip = stored_zip(CAPTURE);
    zip[0] = 0;
    assert_eq!(codes(&full(&zip)), ["bad-entry"]);
}

#[test]
fn progress_adds_up_to_the_size() {
    let dir = tempfile::tempdir().unwrap();
    let data = vec![7; 3 << 20];
    let zip = stored_zip(&[("big.bin", &data)]);
    let source = Source::file(&write_file(dir.path(), "HOST01.zip", &zip)).unwrap();

    let total = AtomicU64::new(0);
    let progress = |bytes| {
        total.fetch_add(bytes, Ordering::Relaxed);
    };
    check(&source, true, &progress).unwrap();
    assert_eq!(total.load(Ordering::Relaxed), 0);
    check(&source, false, &progress).unwrap();
    assert_eq!(total.load(Ordering::Relaxed), source.len);
}

#[test]
fn unreadable_input_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    assert!(Source::file(&dir.path().join("missing.zip")).is_err());

    // The file became shorter after its size was read.
    let path = write_file(dir.path(), "HOST01.zip", &stored_zip(CAPTURE));
    let mut source = Source::file(&path).unwrap();
    source.len += 100;
    for quick in [false, true] {
        assert!(check(&source, quick, &|_| {}).is_err());
    }
}

#[test]
fn zip_inside_a_zip_is_checked_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let inner = stored_zip(CAPTURE);
    let outer = stored_zip(&[("inner.zip", &inner), ("after.txt", b"after")]);
    let source = Source::file(&write_file(dir.path(), "outer.zip", &outer)).unwrap();
    let inner_at = positions(&outer, &inner)[0] as u64;

    let whole = source.slice(inner_at, inner.len() as u64);
    let report = check(&whole, false, &|_| {}).unwrap();
    assert_eq!(report.state, ZipState::Intact);
    assert_eq!(report.sha256, sha256(&inner));

    let short = source.slice(inner_at, inner.len() as u64 - 1);
    let report = check(&short, false, &|_| {}).unwrap();
    assert_eq!(report.state, ZipState::Damaged);
}

#[test]
fn source_reader_stays_in_its_range() {
    let dir = tempfile::tempdir().unwrap();
    let source = Source::file(&write_file(dir.path(), "a", b"0123456789")).unwrap();
    let slice = source.slice(2, 5);
    let mut reader = slice.open().unwrap();
    let mut other = slice.open().unwrap();

    let mut text = String::new();
    reader.read_to_string(&mut text).unwrap();
    assert_eq!(text, "23456");

    assert_eq!(reader.seek(SeekFrom::End(-2)).unwrap(), 3);
    assert_eq!(reader.seek(SeekFrom::Current(1)).unwrap(), 4);
    assert!(reader.seek(SeekFrom::Start(6)).is_err());
    assert!(reader.seek(SeekFrom::Current(i64::MIN)).is_err());
    assert_eq!(reader.stream_position().unwrap(), 4);
    text.clear();
    reader.read_to_string(&mut text).unwrap();
    assert_eq!(text, "6");

    // Each handle has its own position.
    text.clear();
    other.read_to_string(&mut text).unwrap();
    assert_eq!(text, "23456");

    // A slice cannot reach past its parent.
    let nested = slice.slice(3, u64::MAX);
    assert_eq!((nested.offset, nested.len), (5, 2));
    assert_eq!(slice.slice(u64::MAX, 1).len, 0);
}

/// A zip with one deflated entry that its directory lists `count` times.
fn overlapping_zip(count: u16) -> Vec<u8> {
    let mut zip = deflated_zip(&[("a.txt", &[b'x'; 5000])]);
    let directory = positions(&zip, DIRECTORY_HEADER)[0];
    let end = positions(&zip, END_RECORD)[0];
    let entry = zip[directory..end].to_vec();
    let mut record = zip.split_off(end);
    for _ in 1..count {
        zip.extend_from_slice(&entry);
    }
    let size = (entry.len() * usize::from(count)) as u32;
    record[8..10].copy_from_slice(&count.to_le_bytes());
    record[10..12].copy_from_slice(&count.to_le_bytes());
    record[12..16].copy_from_slice(&size.to_le_bytes());
    zip.extend(record);
    zip
}

#[test]
fn overlapping_entries_are_damage_and_are_not_read() {
    let mut zip = overlapping_zip(3);
    // Reading the data would also report this.
    let data = 30 + "a.txt".len();
    zip[data] = 0xff;
    for quick in [false, true] {
        let report = check_with(&zip, quick);
        assert_eq!(report.state, ZipState::Damaged);
        let finding = &report.findings[0];
        assert_eq!(finding.code, "overlapping-entries");
        assert_eq!(finding.severity, Severity::Critical);
        assert_eq!(finding.title, "Entries in the zip overlap");
        assert_eq!(finding.count, 2);
        assert_eq!(finding.examples, ["a.txt"]);
        assert!(!codes(&report).contains(&"bad-entry"));
        assert_eq!(report.sha256, if quick { None } else { sha256(&zip) });
    }
}

#[test]
fn an_entry_that_reaches_one_byte_into_the_next_overlaps() {
    // An unknown extra field, as long as is needed to reach the next header.
    let mut zip = zip_with(
        &[("a", b"one"), ("b", b"two")],
        SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
    );
    let next = positions(&zip, LOCAL_HEADER)[1];
    assert_eq!(next, 30 + 1 + 3);
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Intact, "{:?}", report.findings);
    zip[28] = 1;
    let report = full(&zip);
    assert_eq!(report.state, ZipState::Damaged);
    assert_eq!(only(&report).code, "overlapping-entries");
    assert_eq!(only(&report).examples, ["b"]);
}

#[test]
fn entries_that_do_not_overlap_are_intact() {
    let options = SimpleFileOptions::default();
    // Data descriptors, and entries without data.
    let descriptors = |method| {
        let options = options.compression_method(method);
        let mut writer = ZipWriter::new_stream(Vec::new());
        for number in 0..3 {
            writer
                .add_directory(format!("folder{number}/"), options)
                .unwrap();
            for (name, data) in [("empty", &b""[..]), ("file", b"some data"), ("last", b"")] {
                writer
                    .start_file(format!("folder{number}/{name}"), options.large_file(true))
                    .unwrap();
                writer.write_all(data).unwrap();
            }
        }
        writer.finish().unwrap().into_inner()
    };
    let small = [("a", &b"one"[..]), ("empty", b""), ("b", b"two")];
    let mut reversed = stored_zip(&small);
    // The directory may list the entries in any order.
    let headers = positions(&reversed, DIRECTORY_HEADER);
    let end = positions(&reversed, END_RECORD)[0];
    let first = reversed[headers[0]..headers[1]].to_vec();
    reversed.splice(end..end, first.iter().copied());
    reversed.drain(headers[0]..headers[1]);

    for zip in [
        descriptors(CompressionMethod::Stored),
        descriptors(CompressionMethod::Deflated),
        // Zip64 fields in the local headers.
        zip_with(&small, options.large_file(true)),
        zip64_entry([5, 5, 0]),
        reversed,
    ] {
        let report = full(&zip);
        assert_eq!(report.state, ZipState::Intact, "{:?}", report.findings);
        let report = check_with(&zip, true);
        assert_eq!(codes(&report), ["quick"]);
    }
}
