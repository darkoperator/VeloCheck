//! Checks that a zip is whole: its directory, and every entry's data.

use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::panic::resume_unwind;
use std::thread;

use sha2::{Digest, Sha256};
use zip::read::{ArchiveOffset, Config};
use zip::result::ZipError;
use zip::{CompressionMethod, ZipArchive};

use crate::log::parse::clean;
use crate::model::{Finding, Severity, ZipReport, ZipState};
use crate::source::{Source, SourceReader};

/// Bytes read at a time when hashing and when checking entries.
const READ_SIZE: usize = 1 << 20;
/// Small, because every jump to another entry discards what is buffered.
const HEADER_BUFFER: usize = 32 << 10;

const END_RECORD: usize = 22;
const MAX_COMMENT: usize = u16::MAX as usize;
const ZIP64_LOCATOR: usize = 20;
const ZIP64_RECORD: usize = 56;
const DIRECTORY_HEADER: usize = 46;

/// Members every collection has, whatever the Velociraptor version.
const EXPECTED_MEMBERS: [&str; 2] = ["log.json", "uploads.json"];

type Archive = ZipArchive<BufReader<SourceReader>>;

/// Checks the zip in `src`. A damaged zip is a normal result; `Err` means the
/// file could not be read.
///
/// With `quick`, only the directory is checked: there is no hash, and the
/// result is at best `Partial`. `progress` receives the number of bytes hashed
/// since its last call.
pub fn check(src: &Source, quick: bool, progress: &(dyn Fn(u64) + Sync)) -> io::Result<ZipReport> {
    let mut report = ZipReport {
        state: ZipState::Damaged,
        sha256: None,
        size: src.len,
        entries: 0,
        is_capture: false,
        findings: Vec::new(),
    };

    let mut archive = open_archive(src, &mut report)?;
    if quick {
        if let Some(archive) = &mut archive {
            check_entries(archive, true, &mut report.findings)?;
        }
        report.findings.push(Finding {
            severity: Severity::Warning,
            code: "quick",
            title: "Quick check: file contents were not verified".to_string(),
            count: 1,
            example: None,
        });
    } else {
        let hash = thread::scope(|scope| {
            let hash = scope.spawn(|| hash(src, progress));
            let entries = match &mut archive {
                Some(archive) => check_entries(archive, false, &mut report.findings),
                None => Ok(()),
            };
            let hash = hash.join().unwrap_or_else(|panic| resume_unwind(panic))?;
            entries.map(|()| hash)
        })?;
        report.sha256 = Some(hash);
    }
    if let Some(archive) = &archive {
        check_names(archive, &mut report);
    }

    report.state = state(&report.findings);
    Ok(report)
}

/// The worst state any finding calls for.
fn state(findings: &[Finding]) -> ZipState {
    let has = |test: fn(&Finding) -> bool| findings.iter().any(test);
    if has(|f| f.severity == Severity::Critical) {
        ZipState::Damaged
    } else if has(|f| f.code != "missing-member") {
        ZipState::Partial
    } else {
        ZipState::Intact
    }
}

fn hash(src: &Source, progress: &(dyn Fn(u64) + Sync)) -> io::Result<String> {
    let mut reader = src.open()?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; READ_SIZE];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        progress(read as u64);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Where the end record says the directory is.
struct Directory {
    start: u64,
    size: u64,
    entries: u64,
}

/// Opens the archive and records how many entries it has. Gives `None`, with a
/// finding, when the directory is missing or damaged.
fn open_archive(src: &Source, report: &mut ZipReport) -> io::Result<Option<Archive>> {
    let mut damaged = |code, title: &str| {
        report.findings.push(Finding {
            severity: Severity::Critical,
            code,
            title: title.to_string(),
            count: 1,
            example: None,
        });
        Ok(None)
    };
    const BAD_DIRECTORY: &str = "The zip directory is damaged";

    let mut reader = BufReader::with_capacity(HEADER_BUFFER, src.open()?);
    let Some(directory) = find_directory(&mut reader, src.len)? else {
        return damaged("truncated", "The zip is cut short: its end is missing");
    };
    if !directory_is_whole(&mut reader, &directory)? {
        return damaged("bad-directory", BAD_DIRECTORY);
    }

    // The end record was found above, so the crate must not guess an offset.
    let config = Config {
        archive_offset: ArchiveOffset::Known(0),
    };
    let archive = match ZipArchive::with_config(config, reader) {
        // Anything else means the crate chose another end record.
        Ok(archive)
            if archive.central_directory_start() == directory.start
                && archive.len() as u64 <= directory.entries =>
        {
            archive
        }
        Ok(_) => return damaged("bad-directory", BAD_DIRECTORY),
        Err(e) => {
            reject_device_error(e)?;
            return damaged("bad-directory", BAD_DIRECTORY);
        }
    };
    report.entries = directory.entries;
    Ok(Some(archive))
}

/// Finds the directory through the end record. Only a record that ends exactly
/// at the end of the file, and whose directory ends exactly at the record,
/// counts: the end record of a zip stored inside a cut-off zip does not.
fn find_directory(reader: &mut (impl Read + Seek), len: u64) -> io::Result<Option<Directory>> {
    let tail_len = len.min((END_RECORD + MAX_COMMENT) as u64);
    let tail_start = len - tail_len;
    let mut tail = vec![0; tail_len as usize];
    reader.seek(SeekFrom::Start(tail_start))?;
    reader.read_exact(&mut tail)?;

    for (at, record) in tail.windows(END_RECORD).enumerate().rev() {
        let comment_len = usize::from(u16_at(record, 20));
        if !record.starts_with(b"PK\x05\x06") || at + END_RECORD + comment_len != tail.len() {
            continue;
        }
        let record_start = tail_start + at as u64;
        let (directory, directory_end) = match find_zip64_directory(reader, record_start)? {
            Some(found) => found,
            None => (
                Directory {
                    start: u32_at(record, 16).into(),
                    size: u32_at(record, 12).into(),
                    entries: u16_at(record, 10).into(),
                },
                record_start,
            ),
        };
        if directory.start.checked_add(directory.size) == Some(directory_end) {
            return Ok(Some(directory));
        }
    }
    Ok(None)
}

/// Reads the Zip64 end record that belongs to the end record at `end_record`,
/// if there is one. Also gives its position, where the directory must end.
fn find_zip64_directory(
    reader: &mut (impl Read + Seek),
    end_record: u64,
) -> io::Result<Option<(Directory, u64)>> {
    let Some(locator_start) = end_record.checked_sub(ZIP64_LOCATOR as u64) else {
        return Ok(None);
    };
    let mut locator = [0; ZIP64_LOCATOR];
    reader.seek(SeekFrom::Start(locator_start))?;
    reader.read_exact(&mut locator)?;
    let record_start = u64_at(&locator, 8);
    // The record may carry extra data, but none is known to, so a long one is
    // not worth loading.
    let fits = locator_start
        .checked_sub(record_start)
        .filter(|size| (ZIP64_RECORD as u64..=READ_SIZE as u64).contains(size));
    let (true, Some(record_size)) = (locator.starts_with(b"PK\x06\x07"), fits) else {
        return Ok(None);
    };

    let mut record = [0; ZIP64_RECORD];
    reader.seek(SeekFrom::Start(record_start))?;
    reader.read_exact(&mut record)?;
    // The size field does not count itself or the signature.
    if !record.starts_with(b"PK\x06\x06") || u64_at(&record, 4) != record_size - 12 {
        return Ok(None);
    }
    let directory = Directory {
        start: u64_at(&record, 48),
        size: u64_at(&record, 40),
        entries: u64_at(&record, 32),
    };
    Ok(Some((directory, record_start)))
}

/// Whether the directory holds exactly the entries it should, with nothing
/// left over. The crate stops at the declared count and ignores the rest.
fn directory_is_whole(
    reader: &mut BufReader<SourceReader>,
    directory: &Directory,
) -> io::Result<bool> {
    if directory.entries == 0 && directory.start > 0 {
        return Ok(false); // There is data, but no entry for it.
    }
    reader.seek(SeekFrom::Start(directory.start))?;
    let mut left = directory.size;
    let mut entries = 0;
    while left > 0 {
        if left < DIRECTORY_HEADER as u64 {
            return Ok(false);
        }
        let mut header = [0; DIRECTORY_HEADER];
        reader.read_exact(&mut header)?;
        left -= DIRECTORY_HEADER as u64;
        // Name, extra field and comment.
        let variable: i64 = [28, 30, 32]
            .map(|at| i64::from(u16_at(&header, at)))
            .iter()
            .sum();
        if !header.starts_with(b"PK\x01\x02") || variable as u64 > left {
            return Ok(false);
        }
        reader.seek_relative(variable)?;
        left -= variable as u64;
        entries += 1;
    }
    Ok(entries == directory.entries)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from(u16_at(bytes, at)) | u32::from(u16_at(bytes, at + 2)) << 16
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from(u32_at(bytes, at)) | u64::from(u32_at(bytes, at + 4)) << 32
}

/// Passes on an error from the operating system, which says nothing about the
/// zip. Any other error from the crate means the zip is at fault.
fn reject_device_error(error: ZipError) -> io::Result<()> {
    match error {
        ZipError::Io(e) if e.raw_os_error().is_some() => Err(e),
        _ => Ok(()),
    }
}

/// Entries that share a problem.
#[derive(Default)]
struct Tally {
    count: u64,
    first: Option<String>,
}

impl Tally {
    fn add(&mut self, name: &[u8]) {
        self.count += 1;
        self.first
            .get_or_insert_with(|| clean(&String::from_utf8_lossy(name)));
    }

    fn report(self, severity: Severity, code: &'static str, title: &str, to: &mut Vec<Finding>) {
        if self.count > 0 {
            to.push(Finding {
                severity,
                code,
                title: title.to_string(),
                count: self.count,
                example: self.first,
            });
        }
    }
}

enum EntryState {
    Good,
    Bad,
    Encrypted,
    UnsupportedMethod,
}

/// Checks every entry. With `quick`, looks only at the directory.
fn check_entries<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    quick: bool,
    findings: &mut Vec<Finding>,
) -> io::Result<()> {
    let mut bad = Tally::default();
    let mut encrypted = Tally::default();
    let mut unsupported = Tally::default();
    let mut buffer = vec![0; if quick { 0 } else { READ_SIZE }];
    for index in 0..archive.len() {
        let tally = match check_entry(archive, index, quick, &mut buffer)? {
            EntryState::Good => continue,
            EntryState::Bad => &mut bad,
            EntryState::Encrypted => &mut encrypted,
            EntryState::UnsupportedMethod => &mut unsupported,
        };
        let entry = archive.by_index_data(index).map_err(io::Error::from)?;
        tally.add(entry.name_raw());
    }
    bad.report(
        Severity::Critical,
        "bad-entry",
        "Damaged files in the zip",
        findings,
    );
    encrypted.report(
        Severity::Warning,
        "encrypted",
        "Encrypted files could not be verified",
        findings,
    );
    unsupported.report(
        Severity::Warning,
        "unsupported-method",
        "Files with an unsupported compression method could not be verified",
        findings,
    );
    Ok(())
}

fn check_entry<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    quick: bool,
    buffer: &mut [u8],
) -> io::Result<EntryState> {
    if !quick && !data_is_in_place(archive, index)? {
        return Ok(EntryState::Bad);
    }
    let entry = archive.by_index_data(index).map_err(io::Error::from)?;
    // Decided by the flag alone, so that it does not depend on whether the
    // crate was built with support for decryption.
    if entry.encrypted() {
        return Ok(EntryState::Encrypted);
    }
    if !matches!(
        entry.compression(),
        CompressionMethod::Stored | CompressionMethod::Deflated | CompressionMethod::Deflate64
    ) {
        return Ok(EntryState::UnsupportedMethod);
    }
    if quick {
        return Ok(EntryState::Good);
    }

    let mut file = match archive.by_index(index) {
        Ok(file) => file,
        Err(e) => {
            reject_device_error(e)?;
            return Ok(EntryState::Bad);
        }
    };
    let mut total = 0;
    loop {
        // The crate checks the CRC when it reaches the end.
        match file.read(buffer) {
            Ok(0) => break,
            Ok(read) => total += read as u64,
            Err(e) => {
                reject_device_error(e.into())?;
                return Ok(EntryState::Bad);
            }
        }
    }
    Ok(if total == file.size() {
        EntryState::Good
    } else {
        EntryState::Bad
    })
}

/// Whether the entry has a local header and its data ends before the directory.
fn data_is_in_place<R: Read + Seek>(archive: &mut ZipArchive<R>, index: usize) -> io::Result<bool> {
    let directory_start = archive.central_directory_start();
    match archive.by_index_raw(index) {
        Ok(file) => Ok(file
            .data_start()
            .and_then(|start| start.checked_add(file.compressed_size()))
            .is_some_and(|end| end <= directory_start)),
        Err(e) => reject_device_error(e).map(|()| false),
    }
}

/// Looks for repeated names, and for the members a capture should have.
fn check_names(archive: &Archive, report: &mut ZipReport) {
    // The crate keeps only the last entry of each name, so the others were
    // never read.
    let hidden = report.entries - archive.len() as u64;
    if hidden > 0 {
        report.findings.push(Finding {
            severity: Severity::Warning,
            code: "duplicate-names",
            title: "Files with a repeated name could not be verified".to_string(),
            count: hidden,
            example: None,
        });
    }

    let has = |name: &str| archive.index_for_name(name).is_some();
    if has("collection_context.json") {
        report.is_capture = true;
        let missing: Vec<&str> = EXPECTED_MEMBERS
            .into_iter()
            .filter(|name| !has(name))
            .collect();
        if !missing.is_empty() {
            report.findings.push(Finding {
                severity: Severity::Warning,
                code: "missing-member",
                title: "The capture lacks files it should have".to_string(),
                count: missing.len() as u64,
                example: Some(missing.join(", ")),
            });
        }
    } else if has("metadata.json") && has("data.zip") {
        report.is_capture = true; // An encrypted capture: its members are inside.
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;

    /// Fails every read once `broken` is set, as a failing disk does.
    struct FailingDisk {
        data: Cursor<Vec<u8>>,
        broken: Arc<AtomicBool>,
    }

    impl Read for FailingDisk {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.broken.load(Ordering::Relaxed) {
                return Err(io::Error::from_raw_os_error(5));
            }
            self.data.read(buf)
        }
    }

    impl Seek for FailingDisk {
        fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
            self.data.seek(target)
        }
    }

    #[test]
    fn device_error_while_reading_entries_is_not_damage() {
        for method in [CompressionMethod::Stored, CompressionMethod::Deflated] {
            let options = SimpleFileOptions::default().compression_method(method);
            let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
            writer.start_file("a.txt", options).unwrap();
            writer.write_all(b"hello").unwrap();
            let broken = Arc::new(AtomicBool::new(false));
            let mut archive = ZipArchive::new(FailingDisk {
                data: writer.finish().unwrap(),
                broken: broken.clone(),
            })
            .unwrap();
            let mut findings = Vec::new();

            // Break it once the local header is known, so the data read fails.
            assert!(data_is_in_place(&mut archive, 0).unwrap());
            broken.store(true, Ordering::Relaxed);
            let error = check_entries(&mut archive, false, &mut findings).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(5));
            assert!(findings.is_empty());
        }
    }
}
