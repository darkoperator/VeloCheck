//! Read-only access to a file, or to a range of bytes inside one.

use std::error::Error;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// The file ended before the range that was being read.
#[derive(Debug)]
struct FileBecameShorter;

impl fmt::Display for FileBecameShorter {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("the file became shorter while it was being read")
    }
}

impl Error for FileBecameShorter {}

/// Whether reading the file failed, as opposed to a decoder rejecting what was
/// read.
pub(crate) fn is_read_failure(error: &io::Error) -> bool {
    error.raw_os_error().is_some()
        || error
            .get_ref()
            .is_some_and(|inner| inner.is::<FileBecameShorter>())
}

/// A range of bytes in a file. A zip stored uncompressed inside another zip is
/// a range of the outer file, so it can be checked without extracting it.
#[derive(Debug, Clone)]
pub struct Source {
    pub path: PathBuf,
    pub offset: u64,
    pub len: u64,
}

impl Source {
    /// The whole file at `path`.
    pub fn file(path: &Path) -> io::Result<Self> {
        Ok(Self {
            path: path.to_path_buf(),
            offset: 0,
            len: path.metadata()?.len(),
        })
    }

    /// `len` bytes starting at `offset` in this source, cut to fit inside it.
    pub fn slice(&self, offset: u64, len: u64) -> Self {
        let offset = offset.min(self.len);
        Self {
            path: self.path.clone(),
            offset: self.offset.saturating_add(offset),
            len: len.min(self.len - offset),
        }
    }

    /// Opens a reader with its own file handle.
    pub fn open(&self) -> io::Result<SourceReader> {
        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(self.offset))?;
        Ok(SourceReader {
            file,
            offset: self.offset,
            len: self.len,
            position: 0,
        })
    }
}

/// Reads a [`Source`]. Positions are relative to its start, and it never reads
/// or seeks outside its range.
#[derive(Debug)]
pub struct SourceReader {
    file: File,
    offset: u64,
    len: u64,
    position: u64,
}

impl Read for SourceReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.len - self.position;
        let want = usize::try_from(left).map_or(buf.len(), |left| left.min(buf.len()));
        if want == 0 {
            return Ok(0);
        }
        let read = loop {
            match self.file.read(&mut buf[..want]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                result => break result?,
            }
        };
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                FileBecameShorter,
            ));
        }
        self.position += read as u64;
        Ok(read)
    }
}

impl Seek for SourceReader {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        let position = match target {
            SeekFrom::Start(position) => Some(position),
            SeekFrom::End(delta) => self.len.checked_add_signed(delta),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
        };
        let (position, absolute) = position
            .filter(|&position| position <= self.len)
            .and_then(|position| Some((position, self.offset.checked_add(position)?)))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "seek outside the source")
            })?;
        self.file.seek(SeekFrom::Start(absolute))?;
        self.position = position;
        Ok(position)
    }
}
