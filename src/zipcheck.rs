//! Checks that a zip is whole: its directory, and every entry's data.
//!
//! The directory is read here rather than by a zip crate because crates index
//! entries by name. Real captures repeat names, and every copy must be checked.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::panic::resume_unwind;
use std::thread;

use deflate64::Deflate64Decoder;
use flate2::bufread::DeflateDecoder;
use sha2::{Digest, Sha256};

use crate::log::parse::clean;
use crate::model::{Finding, Severity, Tally, ZipReport, ZipState};
use crate::source::{Source, is_read_failure};

/// Bytes read at a time when hashing, and decoded at a time from entries.
const READ_SIZE: usize = 1 << 20;
/// Buffer for the directory and for compressed data.
const SMALL_BUFFER: usize = 64 << 10;

const END_RECORD: usize = 22;
const MAX_COMMENT: usize = u16::MAX as usize;
const ZIP64_LOCATOR: usize = 20;
const ZIP64_RECORD: usize = 56;
const DIRECTORY_HEADER: usize = 46;
const LOCAL_HEADER: usize = 30;

const STORED: u16 = 0;
const DEFLATE: u16 = 8;
const DEFLATE64: u16 = 9;
const ENCRYPTED_FLAG: u16 = 1;

/// The code of the finding for entries that overlap. Nothing in such a zip may
/// be read.
pub const OVERLAPPING_ENTRIES: &str = "overlapping-entries";

/// Members every collection has, whatever the Velociraptor version.
const EXPECTED_MEMBERS: [&str; 2] = ["log.json", "uploads.json"];

/// Checks the zip in `src`. A damaged zip is a normal result; `Err` means the
/// file could not be read.
///
/// With `quick`, only the directory is checked: there is no hash, and the
/// result is at best `Partial`. `progress` receives the number of bytes hashed
/// since its last call.
pub fn check(src: &Source, quick: bool, progress: &(dyn Fn(u64) + Sync)) -> io::Result<ZipReport> {
    let mut findings = Vec::new();
    let directory = open_directory(src, &mut findings)?;
    let mut sha256 = None;
    let mut damaged = HashSet::new();
    if quick {
        if let Some(directory) = &directory
            && !find_overlaps(directory, &nearest_data(directory), &mut findings)
        {
            find_unverifiable(directory, &mut findings);
        }
        findings.push(finding(
            Severity::Warning,
            "quick",
            "Quick check: file contents were not verified",
        ));
    } else {
        sha256 = Some(thread::scope(|scope| {
            let hash = scope.spawn(|| hash(src, progress));
            let checked = match &directory {
                Some(directory) => src
                    .open()
                    .and_then(|mut reader| check_entries(&mut reader, directory, &mut findings)),
                None => Ok(HashSet::new()),
            };
            let hash = hash.join().unwrap_or_else(|panic| resume_unwind(panic))?;
            damaged = checked?;
            io::Result::Ok(hash)
        })?);
    }
    let is_capture = directory
        .as_ref()
        .is_some_and(|directory| check_names(&directory.entries, &damaged, &mut findings));

    Ok(ZipReport {
        state: state(&findings),
        sha256,
        size: src.len,
        entries: directory.map_or(0, |directory| directory.entries.len() as u64),
        is_capture,
        findings,
    })
}

/// The worst state any finding calls for.
fn state(findings: &[Finding]) -> ZipState {
    let has = |test: fn(&Finding) -> bool| findings.iter().any(test);
    if has(|f| f.severity == Severity::Critical) {
        ZipState::Damaged
    } else if has(|f| {
        f.severity == Severity::Warning && !matches!(f.code, "missing-member" | "duplicate-names")
    }) {
        ZipState::Partial
    } else {
        ZipState::Intact
    }
}

fn finding(severity: Severity, code: &'static str, title: &str) -> Finding {
    Finding {
        severity,
        code,
        title: title.to_string(),
        count: 1,
        examples: Vec::new(),
        examples_dropped: false,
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

/// What the end record says about the directory.
struct EndRecord {
    directory_start: u64,
    directory_size: u64,
    entries: u64,
    /// Whether its fields agree with each other and describe a single file.
    consistent: bool,
}

struct Directory {
    /// Where the directory starts, and so where all entry data must have ended.
    start: u64,
    entries: Vec<Entry>,
}

/// An entry as the directory describes it.
pub struct Entry {
    name: Box<[u8]>,
    flags: u16,
    method: u16,
    crc: u32,
    compressed_size: u64,
    size: u64,
    /// Where its local header starts.
    offset: u64,
}

impl Entry {
    pub fn name(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }

    pub fn is_encrypted(&self) -> bool {
        self.flags & ENCRYPTED_FLAG != 0
    }

    pub fn is_stored(&self) -> bool {
        self.method == STORED
    }

    /// Whether this is the `data.zip` in which a protected collection keeps its
    /// members.
    pub fn is_protected_capture(&self) -> bool {
        self.is_encrypted() && *self.name == *b"data.zip"
    }
}

/// Access to the entries of a zip, without checking their contents: that is
/// what [`check`] does.
pub struct Contents {
    src: Source,
    directory: Directory,
}

impl Contents {
    /// Gives `None` when the directory is missing or damaged.
    pub fn open(src: &Source) -> io::Result<Option<Self>> {
        // `check` reports the findings.
        let directory = open_directory(src, &mut Vec::new())?;
        Ok(directory.map(|directory| Self {
            src: src.clone(),
            directory,
        }))
    }

    pub fn entries(&self) -> &[Entry] {
        &self.directory.entries
    }

    /// The entry's data as it lies in the file, still compressed or encrypted
    /// if it was. Gives `None` when its local header is damaged.
    pub fn raw(&self, entry: &Entry) -> io::Result<Option<Source>> {
        let data_start = find_data(&mut self.src.open()?, entry, self.directory.start)?;
        Ok(data_start.map(|start| self.src.slice(start, entry.compressed_size)))
    }

    /// Streams the entry's decompressed data. Neither its CRC nor its size is
    /// compared.
    pub fn read(&self, entry: &Entry) -> io::Result<Box<dyn Read>> {
        if entry.is_encrypted() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "it is encrypted",
            ));
        }
        let Some(raw) = self.raw(entry)? else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "it is damaged in the zip",
            ));
        };
        let data = BufReader::with_capacity(SMALL_BUFFER, raw.open()?);
        let contents: Box<dyn Read> = match entry.method {
            STORED => Box::new(data),
            DEFLATE => Box::new(DeflateDecoder::new(data)),
            DEFLATE64 => Box::new(Deflate64Decoder::with_buffer(data)),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "its compression method is not supported",
                ));
            }
        };
        Ok(Box::new(contents.take(entry.size)))
    }
}

/// Reads the directory. Gives `None`, with a finding, when it is missing or
/// damaged.
fn open_directory(src: &Source, findings: &mut Vec<Finding>) -> io::Result<Option<Directory>> {
    let mut reader = BufReader::with_capacity(SMALL_BUFFER, src.open()?);
    let Some(end) = find_end_record(&mut reader, src.len)? else {
        let mut start = Vec::new();
        reader.seek(SeekFrom::Start(0))?;
        reader.take(2).read_to_end(&mut start)?;
        let (code, title) = match &*start {
            b"PK" => ("truncated", "The end of the zip is missing or damaged"),
            b"" => ("not-a-zip", "The file is empty"),
            _ => ("not-a-zip", "The file does not start like a zip"),
        };
        findings.push(finding(Severity::Critical, code, title));
        return Ok(None);
    };
    let directory = read_directory(&mut reader, &end)?;
    if directory.is_none() {
        findings.push(finding(
            Severity::Critical,
            "bad-directory",
            "The zip directory is damaged",
        ));
    }
    Ok(directory)
}

/// Finds the end record. Only one that ends exactly at the end of the file, and
/// whose directory ends exactly at the record, counts: the end record of a zip
/// stored inside a cut-off zip does not.
fn find_end_record(reader: &mut (impl Read + Seek), len: u64) -> io::Result<Option<EndRecord>> {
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
        let (disk, directory_disk) = (u16_at(record, 4), u16_at(record, 6));
        let (disk_entries, entries) = (u16_at(record, 8), u16_at(record, 10));
        let (size, start) = (u32_at(record, 12), u32_at(record, 16));
        let (end, directory_end) = match find_zip64_record(reader, record_start)? {
            Some((mut end, zip64_start)) => {
                // The old fields hold their maximum, or the same value.
                end.consistent &= (entries == u16::MAX || u64::from(entries) == end.entries)
                    && (size == u32::MAX || u64::from(size) == end.directory_size)
                    && (start == u32::MAX || u64::from(start) == end.directory_start);
                (end, zip64_start)
            }
            None => (
                EndRecord {
                    directory_start: start.into(),
                    directory_size: size.into(),
                    entries: entries.into(),
                    consistent: disk == 0 && directory_disk == 0 && disk_entries == entries,
                },
                record_start,
            ),
        };
        if end.directory_start.checked_add(end.directory_size) == Some(directory_end) {
            return Ok(Some(end));
        }
    }
    Ok(None)
}

/// Reads the Zip64 end record that belongs to the end record at `end_record`,
/// if there is one. Also gives its position, where the directory must end.
fn find_zip64_record(
    reader: &mut (impl Read + Seek),
    end_record: u64,
) -> io::Result<Option<(EndRecord, u64)>> {
    let Some(locator_start) = end_record.checked_sub(ZIP64_LOCATOR as u64) else {
        return Ok(None);
    };
    let mut locator = [0; ZIP64_LOCATOR];
    reader.seek(SeekFrom::Start(locator_start))?;
    reader.read_exact(&mut locator)?;
    let record_start = u64_at(&locator, 8);
    let record_size = locator_start.checked_sub(record_start);
    if !locator.starts_with(b"PK\x06\x07")
        || record_size.is_none_or(|size| size < ZIP64_RECORD as u64)
    {
        return Ok(None);
    }

    let mut record = [0; ZIP64_RECORD];
    reader.seek(SeekFrom::Start(record_start))?;
    reader.read_exact(&mut record)?;
    // The size field does not count itself or the signature.
    if !record.starts_with(b"PK\x06\x06") || u64_at(&record, 4).checked_add(12) != record_size {
        return Ok(None);
    }
    let entries = u64_at(&record, 32);
    let end = EndRecord {
        directory_start: u64_at(&record, 48),
        directory_size: u64_at(&record, 40),
        entries,
        consistent: u32_at(&record, 16) == 0
            && u32_at(&record, 20) == 0
            && u64_at(&record, 24) == entries,
    };
    Ok(Some((end, record_start)))
}

/// Reads every entry of the directory. Gives `None` unless it holds exactly the
/// declared entries, with nothing left over.
fn read_directory<R: Read + Seek>(
    reader: &mut BufReader<R>,
    end: &EndRecord,
) -> io::Result<Option<Directory>> {
    // With no entries there must be no data either.
    if !end.consistent || (end.entries == 0 && end.directory_start > 0) {
        return Ok(None);
    }
    reader.seek(SeekFrom::Start(end.directory_start))?;
    let mut entries = Vec::new();
    let mut left = end.directory_size;
    while left > 0 {
        let Some(after_header) = left.checked_sub(DIRECTORY_HEADER as u64) else {
            return Ok(None);
        };
        let mut header = [0; DIRECTORY_HEADER];
        reader.read_exact(&mut header)?;
        let [name_len, extra_len, comment_len] = [28, 30, 32].map(|at| u16_at(&header, at));
        let variable = u64::from(name_len) + u64::from(extra_len) + u64::from(comment_len);
        let (true, Some(after_entry)) = (
            header.starts_with(b"PK\x01\x02"),
            after_header.checked_sub(variable),
        ) else {
            return Ok(None);
        };
        let mut name = vec![0; name_len.into()];
        reader.read_exact(&mut name)?;
        let mut extra = vec![0; extra_len.into()];
        reader.read_exact(&mut extra)?;
        reader.seek_relative(comment_len.into())?;

        let mut entry = Entry {
            name: name.into(),
            flags: u16_at(&header, 8),
            method: u16_at(&header, 10),
            crc: u32_at(&header, 16),
            compressed_size: u32_at(&header, 20).into(),
            size: u32_at(&header, 24).into(),
            offset: u32_at(&header, 42).into(),
        };
        apply_zip64_field(&mut entry, &extra);
        entries.push(entry);
        left = after_entry;
    }
    Ok((entries.len() as u64 == end.entries).then_some(Directory {
        start: end.directory_start,
        entries,
    }))
}

/// Replaces the sizes and offset that are at their maximum with those in the
/// Zip64 extra field, which holds only the replaced ones. A value that is
/// missing there stays at its maximum, and the entry check then judges it.
fn apply_zip64_field(entry: &mut Entry, mut extra: &[u8]) {
    while extra.len() >= 4 {
        let (id, len) = (u16_at(extra, 0), usize::from(u16_at(extra, 2)));
        let Some((field, rest)) = extra[4..].split_at_checked(len) else {
            return;
        };
        if id == 1 {
            let mut values = field
                .as_chunks::<8>()
                .0
                .iter()
                .map(|value| u64::from_le_bytes(*value));
            for target in [
                &mut entry.size,
                &mut entry.compressed_size,
                &mut entry.offset,
            ] {
                if *target == u64::from(u32::MAX) {
                    *target = values.next().unwrap_or(*target);
                }
            }
            return;
        }
        extra = rest;
    }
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

fn add_name(tally: &mut Tally, name: &[u8]) {
    tally.add(&clean(&String::from_utf8_lossy(name)));
}

/// Adds a finding, if anything was counted.
fn report(tally: Tally, to: &mut Vec<Finding>) {
    if tally.finding.count > 0 {
        to.push(tally.finding);
    }
}

/// Where the data of each entry starts at the earliest, going by the directory
/// alone: a local header can hold more. `None` when it cannot be in the file.
fn nearest_data(directory: &Directory) -> Vec<Option<u64>> {
    let start = |entry: &Entry| {
        let header = (LOCAL_HEADER + entry.name.len()) as u64;
        let start = entry.offset.checked_add(header)?;
        let end = start.checked_add(entry.compressed_size)?;
        (end <= directory.start).then_some(start)
    };
    directory.entries.iter().map(start).collect()
}

/// Reports entries that start before the end of an earlier one. Real zips have
/// none, and many entries that share data would make a small file take hours to
/// check. `data` says where each entry's data starts; those without any are not
/// read, so they are left out.
///
/// Returns whether there are any. The contents must not be read then.
fn find_overlaps(directory: &Directory, data: &[Option<u64>], findings: &mut Vec<Finding>) -> bool {
    let mut entries: Vec<(&Entry, u64)> = directory
        .entries
        .iter()
        .zip(data)
        .filter_map(|(entry, start)| Some((entry, (*start)?)))
        .collect();
    entries.sort_by_key(|(entry, _)| entry.offset);
    let mut overlapping = Tally::new(
        Severity::Critical,
        OVERLAPPING_ENTRIES,
        "Entries in the zip overlap",
    );
    let mut end = 0;
    for (entry, data_start) in entries {
        if entry.offset < end {
            add_name(&mut overlapping, &entry.name);
        }
        end = end.max(data_start + entry.compressed_size);
    }
    let any = overlapping.finding.count > 0;
    report(overlapping, findings);
    any
}

/// Checks every entry, and reads all data that can be read, unless entries
/// overlap. Returns the names of the damaged entries.
fn check_entries<'a>(
    reader: &mut (impl Read + Seek),
    directory: &'a Directory,
    findings: &mut Vec<Finding>,
) -> io::Result<HashSet<&'a [u8]>> {
    let mut damaged = HashSet::new();
    let data = directory
        .entries
        .iter()
        .map(|entry| find_data(reader, entry, directory.start))
        .collect::<io::Result<Vec<_>>>()?;
    if find_overlaps(directory, &data, findings) {
        return Ok(damaged);
    }
    let mut bad = Tally::new(Severity::Critical, "bad-entry", "Damaged files in the zip");
    let mut buffer = vec![0; READ_SIZE];
    for (entry, data_start) in directory.entries.iter().zip(data) {
        let is_good = match data_start {
            Some(start) => data_is_good(reader, entry, start, &mut buffer)?,
            None => false,
        };
        if !is_good {
            add_name(&mut bad, &entry.name);
            damaged.insert(&*entry.name);
        }
    }
    report(bad, findings);
    find_unverifiable(directory, findings);
    Ok(damaged)
}

/// Reports the entries whose data cannot be read.
fn find_unverifiable(directory: &Directory, findings: &mut Vec<Finding>) {
    let mut encrypted = Tally::new(
        Severity::Warning,
        "encrypted",
        "Encrypted files could not be verified",
    );
    let mut unsupported = Tally::new(
        Severity::Warning,
        "unsupported-method",
        "Files with an unsupported compression method could not be verified",
    );
    for entry in &directory.entries {
        if entry.is_encrypted() {
            add_name(&mut encrypted, &entry.name);
        } else if !matches!(entry.method, STORED | DEFLATE | DEFLATE64) {
            add_name(&mut unsupported, &entry.name);
        }
    }
    report(encrypted, findings);
    report(unsupported, findings);
}

/// Whether nothing is wrong with the entry's data. `find_unverifiable` reports
/// data that cannot be read.
fn data_is_good(
    reader: &mut (impl Read + Seek),
    entry: &Entry,
    data_start: u64,
    buffer: &mut [u8],
) -> io::Result<bool> {
    if entry.is_encrypted() {
        return Ok(true);
    }
    reader.seek(SeekFrom::Start(data_start))?;
    match entry.method {
        STORED => contents_match(&mut reader.take(entry.compressed_size), entry, buffer),
        DEFLATE => {
            let data = reader.take(entry.compressed_size);
            let mut decoder = DeflateDecoder::new(BufReader::with_capacity(SMALL_BUFFER, data));
            Ok(contents_match(&mut decoder, entry, buffer)?
                && decoder.into_inner().fill_buf()?.is_empty())
        }
        DEFLATE64 => {
            // This decoder reads ahead, so a stray last byte would look used.
            // Kept apart, it is only taken when the data really needs it.
            let Some(before_last) = entry.compressed_size.checked_sub(1) else {
                return Ok(false);
            };
            let mut last = [0];
            reader.seek(SeekFrom::Start(data_start + before_last))?;
            reader.read_exact(&mut last)?;
            reader.seek(SeekFrom::Start(data_start))?;
            let data = BufReader::with_capacity(SMALL_BUFFER, reader.take(before_last));
            let mut decoder = Deflate64Decoder::with_buffer(data.chain(&last[..]));
            Ok(contents_match(&mut decoder, entry, buffer)?
                && decoder.into_inner().fill_buf()?.is_empty())
        }
        _ => Ok(true),
    }
}

/// Where the entry's data starts. Gives `None` when the local header does not
/// belong to the entry, or when the data would run into the directory.
///
/// Sizes and CRC are not compared: Velociraptor leaves them zero in the local
/// header.
fn find_data(
    reader: &mut (impl Read + Seek),
    entry: &Entry,
    directory_start: u64,
) -> io::Result<Option<u64>> {
    let name_start = entry.offset.checked_add(LOCAL_HEADER as u64);
    let Some(name_start) = name_start.filter(|&at| at <= directory_start) else {
        return Ok(None);
    };
    let mut header = [0; LOCAL_HEADER];
    reader.seek(SeekFrom::Start(entry.offset))?;
    reader.read_exact(&mut header)?;
    let (name_len, extra_len) = (u16_at(&header, 26), u16_at(&header, 28));
    let data_start = name_start + u64::from(name_len) + u64::from(extra_len);
    let data_end = data_start.checked_add(entry.compressed_size);
    if !header.starts_with(b"PK\x03\x04")
        || u16_at(&header, 8) != entry.method
        || usize::from(name_len) != entry.name.len()
        || data_end.is_none_or(|end| end > directory_start)
    {
        return Ok(None);
    }
    let mut name = vec![0; name_len.into()];
    reader.read_exact(&mut name)?;
    Ok((*name == *entry.name).then_some(data_start))
}

/// Reads `contents` to the end, and compares its size and CRC to the entry's.
fn contents_match(contents: &mut impl Read, entry: &Entry, buffer: &mut [u8]) -> io::Result<bool> {
    let mut crc = crc32fast::Hasher::new();
    let mut size = 0;
    loop {
        match contents.read(buffer) {
            Ok(0) => break,
            Ok(read) => {
                crc.update(&buffer[..read]);
                size += read as u64;
            }
            Err(e) if is_read_failure(&e) => return Err(e),
            Err(_) => return Ok(false),
        }
        if size > entry.size {
            return Ok(false);
        }
    }
    Ok(size == entry.size && crc.finalize() == entry.crc)
}

/// Reports each repeated name once, and members a capture should have.
/// `damaged` holds the names of damaged entries. Returns whether this is a
/// capture.
fn check_names(entries: &[Entry], damaged: &HashSet<&[u8]>, findings: &mut Vec<Finding>) -> bool {
    let mut split = Tally::new(
        Severity::Critical,
        "split-file",
        "Damaged files that were written more than once",
    );
    let mut repeated = Tally::new(
        Severity::Warning,
        "duplicate-names",
        "Repeated file names: extracting can overwrite one copy with another",
    );
    let mut copies: HashMap<&[u8], u64> = HashMap::new();
    for entry in entries {
        let count = copies.entry(&*entry.name).or_default();
        *count += 1;
        if *count == 2 {
            let tally = if damaged.contains(&*entry.name) {
                &mut split
            } else {
                &mut repeated
            };
            add_name(tally, &entry.name);
        }
    }
    report(split, findings);
    report(repeated, findings);

    let has = |name: &str| copies.contains_key(name.as_bytes());
    if !has("collection_context.json") {
        // Only a certificate needs `metadata.json`, for the encrypted password.
        // With a plain password, `data.zip` is all there is.
        return (has("metadata.json") || entries.len() == 1)
            && entries.iter().any(Entry::is_protected_capture);
    }
    let missing: Vec<&str> = EXPECTED_MEMBERS
        .into_iter()
        .filter(|name| !has(name))
        .collect();
    if !missing.is_empty() {
        findings.push(Finding {
            count: missing.len() as u64,
            examples: vec![missing.join(", ")],
            ..finding(
                Severity::Warning,
                "missing-member",
                "The capture lacks files it should have",
            )
        });
    }
    true
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;

    /// Where the data of the only entry in `one_entry_zip` starts.
    const DATA_START: u64 = 30 + 5;

    fn one_entry_zip(method: CompressionMethod) -> Vec<u8> {
        let options = SimpleFileOptions::default().compression_method(method);
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer.start_file("a.txt", options).unwrap();
        writer.write_all(b"hello").unwrap();
        writer.finish().unwrap().into_inner()
    }

    fn directory_of(zip: &[u8]) -> Directory {
        let mut reader = BufReader::new(Cursor::new(zip));
        let end = find_end_record(&mut reader, zip.len() as u64)
            .unwrap()
            .unwrap();
        read_directory(&mut reader, &end).unwrap().unwrap()
    }

    /// Fails every read at or after `bad_from`, as a failing disk does.
    struct FailingDisk {
        data: Cursor<Vec<u8>>,
        bad_from: u64,
    }

    impl Read for FailingDisk {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.data.position() >= self.bad_from {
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
            let zip = one_entry_zip(method);
            let mut directory = directory_of(&zip);
            for bad_from in [0, DATA_START] {
                let mut disk = FailingDisk {
                    data: Cursor::new(zip.clone()),
                    bad_from,
                };
                let mut findings = Vec::new();
                let error = check_entries(&mut disk, &directory, &mut findings).unwrap_err();
                assert_eq!(error.raw_os_error(), Some(5));
                assert!(findings.is_empty());
            }

            directory.entries[0].method = DEFLATE64;
            let mut disk = FailingDisk {
                data: Cursor::new(zip),
                bad_from: DATA_START,
            };
            disk.data.get_mut()[8] = DEFLATE64 as u8;
            assert!(check_entries(&mut disk, &directory, &mut Vec::new()).is_err());
        }
    }

    #[test]
    fn file_that_became_shorter_is_not_damage() {
        for method in [CompressionMethod::Stored, CompressionMethod::Deflated] {
            let zip = one_entry_zip(method);
            let directory = directory_of(&zip);
            let file = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(file.path(), &zip).unwrap();
            let mut reader = Source::file(file.path()).unwrap().open().unwrap();

            // Leaves the local header, and one byte of data.
            file.as_file().set_len(DATA_START + 1).unwrap();
            let mut findings = Vec::new();
            let error = check_entries(&mut reader, &directory, &mut findings).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            assert!(findings.is_empty());
        }
    }
}
