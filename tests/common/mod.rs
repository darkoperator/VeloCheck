//! Builders for synthetic captures.

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// The members of a small, complete capture.
pub const CAPTURE: &[(&str, &[u8])] = &[
    ("client_info.json", b"{\"Hostname\":\"HOST01\"}\n"),
    ("collection_context.json", b"{\"state\":\"FINISHED\"}\n"),
    ("log.json", b"{\"message\":\"Starting collection\"}\n"),
    ("uploads.json", b"{\"vfs_path\":\"C:/a.txt\"}\n"),
    ("uploads/auto/C%3A/a.txt", b"the quick brown fox jumps"),
];

/// A zip laid out as Velociraptor writes it: stored entries, with sizes and
/// CRCs in data descriptors and zeros in the local headers.
pub fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    streamed_zip(entries, CompressionMethod::Stored)
}

pub fn deflated_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    streamed_zip(entries, CompressionMethod::Deflated)
}

fn streamed_zip(entries: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
    let options = SimpleFileOptions::default().compression_method(method);
    let mut writer = ZipWriter::new_stream(Vec::new());
    for (name, data) in entries {
        writer.start_file(*name, options).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// A zip written with real sizes in its local headers and the given options.
pub fn zip_with(entries: &[(&str, &[u8])], options: zip::write::FileOptions<()>) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        writer.start_file(*name, options).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// The first `percent` of `bytes`, as an interrupted copy leaves them.
pub fn truncate(bytes: &[u8], percent: usize) -> &[u8] {
    &bytes[..bytes.len() * percent / 100]
}

/// Writes `bytes` to `name` in `dir`.
pub fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path
}
