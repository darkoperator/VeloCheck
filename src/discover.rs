//! Finds zips and logs, pairs them, looks inside bundles, and reports on each.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use serde::Serialize;
use walkdir::WalkDir;

use crate::diagnose::{Hashes, ZipOfLog, diagnose, diagnose_unmatched, without_zip};
use crate::log::{self, parse::clean};
use crate::model::{Completion, Diagnosis, LogReport, Severity, Verdict, ZipReport, ZipState};
use crate::source::{Source, is_read_failure};
use crate::zipcheck::{self, Contents, Entry, OVERLAPPING_ENTRIES};

/// How many zips deep to look inside a zip.
const MAX_NESTING: u32 = 4;
const LOG_BUFFER: usize = 1 << 20;
/// The file that marks a folder as the contents of a capture.
const CAPTURE_MARKER: &str = "collection_context.json";
const HOLDS_EXTRACTED: &str = "holds an extracted capture whose log was not checked.";
const GET_ORIGINAL: &str = "Ask for the original capture zip and its `.log`. Copies of an extracted capture cannot be checked against the collector's hash.";
/// The subfolders of a capture that hold what was collected.
const EVIDENCE_FOLDERS: [&str; 2] = ["results", "uploads"];
const EVIDENCE: &str = "evidence of an extracted capture; the files in it were not checked";
const EXTRACTED: &str = "an extracted capture that was not checked";
const UNFINISHED: &str = "an unfinished download; download it again";
const EMPTY_LOG: &str = "this log is empty";
const NOTHING_FOUND: &str = "no capture zip or log was found in this folder";
const SYMLINK: &str = "a symbolic link; name it to check its target";

pub struct Options {
    /// Check only the structure of each zip.
    pub quick: bool,
}

/// What was found about one zip, or about a log that has no zip.
#[derive(Serialize, Debug, Clone)]
pub struct CaptureReport {
    /// The path as given or found or, inside a zip, the entry's name. It is
    /// untrusted: clean it before printing.
    pub name: String,
    /// `None` when there is no zip, or it could not be checked.
    pub zip: Option<ZipReport>,
    pub log: Option<LogReport>,
    pub diagnosis: Diagnosis,
    /// For a bundle, the zips and lone logs in it.
    pub children: Vec<CaptureReport>,
}

#[derive(Serialize, Debug, Clone)]
pub struct RunReport {
    pub captures: Vec<CaptureReport>,
    /// Everything that could not be read, with the reason.
    pub errors: Vec<String>,
    /// Everything deliberately not searched, with the reason.
    pub skipped: Vec<String>,
}

/// Checks the given zips and logs, and those found in the given folders.
/// `progress` receives the number of bytes hashed since its last call. A zip in
/// a bundle is hashed both as part of the bundle and by itself, so the total can
/// exceed the size of the inputs.
pub fn run(inputs: &[PathBuf], opts: &Options, progress: &(dyn Fn(u64) + Sync)) -> RunReport {
    let mut run = Run {
        quick: opts.quick,
        progress,
        errors: Vec::new(),
        skipped: Vec::new(),
    };
    let (files, named) = Search::new(&mut run).find(inputs);
    let only_files = inputs.iter().all(|input| input.is_file());
    let (zips, logs): (Vec<_>, Vec<_>) = files.into_iter().partition(|file| file.kind == Kind::Zip);
    // Naming one of each and nothing else says that they belong together.
    let is_pair = only_files && zips.len() == 1 && logs.len() == 1;

    let mut disk_logs = DiskLogs {
        named,
        shown: logs
            .iter()
            .map(|log| (log.real.clone(), log.path.display().to_string()))
            .collect(),
        ..DiskLogs::default()
    };
    let mut found = Vec::new();
    for zip in zips {
        let log = disk_logs.beside(&zip, &mut run);
        let name = zip.path.display().to_string();
        let checked = match Source::file(&zip.path) {
            Ok(src) => run.check_zip(&src, name.clone(), &name, log, 0),
            Err(error) => run.unreadable(name.clone(), &name, log, &error),
        };
        found.push(checked);
    }
    for file in logs {
        let is_extra = disk_logs.extras.iter().any(|log| log.real == file.real);
        if is_extra || disk_logs.paired.contains(&file.real) {
            continue;
        }
        let name = file.path.display().to_string();
        let log = disk_logs.read(&file.path, &file.real, &mut run);
        let place = disk_logs.place(&file.path, &file.real);
        if is_pair
            && !matches!(log, LogFile::Log(_))
            && has_extension(&name, "log")
            && let Some(Checked::Zip(zip)) = found.first_mut()
            && zip.log.is_missing()
        {
            zip.log = log.clone().for_zip(place.clone());
        }
        match log {
            LogFile::Log(log) => {
                let fate = match disk_logs.zip_beside(&file, &mut run) {
                    Some(zip) => Fate::Beside(zip),
                    None => Fate::Unmatched,
                };
                found.push(Checked::log(place, *log, fate));
            }
            LogFile::Other if file.is_named() => {
                let reason = if has_extension(&name, "log") {
                    "this is not a Velociraptor log"
                } else {
                    "this is neither a zip nor a Velociraptor log"
                };
                run.error(&name, reason);
            }
            LogFile::Empty if file.is_named() => run.error(&name, EMPTY_LOG),
            LogFile::Empty if !disk_logs.tried.contains(&file.real) => run.skip(&name, EMPTY_LOG),
            LogFile::Other | LogFile::Empty | LogFile::Unreadable => {}
        }
    }
    for extra in std::mem::take(&mut disk_logs.extras) {
        if !disk_logs.paired.insert(extra.real.clone()) {
            continue;
        }
        let place = disk_logs.place(&extra.path, &extra.real);
        match disk_logs.read(&extra.path, &extra.real, &mut run) {
            LogFile::Log(log) => found.push(Checked::log(place, *log, Fate::NotUsed(extra.zip))),
            _ => run.skip(&place.place, &not_used(&extra.zip)),
        }
    }
    sort(&mut found);
    run.pair_by_hash(&mut found);
    if is_pair {
        pair_the_only_two(&mut found);
    }
    let left = Left::over_in(&found, run.quick);
    RunReport {
        captures: found.into_iter().map(|item| item.report(left)).collect(),
        errors: run.errors,
        skipped: run.skipped,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Zip,
    Log,
}

/// One of the names that a file was reached by.
struct Place {
    path: PathBuf,
    /// As `entry_path` gives it, to recognize another spelling of this name.
    entry: PathBuf,
    /// Whether the user gave this name, rather than a folder it is in.
    named: bool,
}

struct FoundFile {
    /// As given or found: the first of its places, but for a zip the first with
    /// the name of a zip.
    path: PathBuf,
    /// Without symlinks, to recognize a file that is reached twice.
    real: PathBuf,
    kind: Kind,
    /// Where to look for files beside this one. Includes `real`.
    places: Vec<Place>,
}

impl FoundFile {
    fn is_named(&self) -> bool {
        self.places.iter().any(|place| place.named)
    }

    fn add_place(&mut self, path: &Path, entry: PathBuf, named: bool) {
        match self.places.iter_mut().find(|place| place.entry == entry) {
            Some(place) => {
                // `real` can be there already, under a name the user never saw.
                if named && !place.named {
                    place.path = path.to_path_buf();
                }
                place.named |= named;
            }
            None => self.places.push(Place {
                path: path.to_path_buf(),
                entry,
                named,
            }),
        }
    }
}

/// Collects the files to check.
struct Search<'r, 'p> {
    run: &'r mut Run<'p>,
    files: HashMap<PathBuf, FoundFile>,
    /// Folders already searched or skipped, without symlinks.
    folders: HashSet<PathBuf>,
    /// The files that the user named, as `entry_path` gives them.
    named: HashSet<PathBuf>,
    /// The folders of extracted captures.
    extracted: Vec<PathBuf>,
}

impl<'r, 'p> Search<'r, 'p> {
    fn new(run: &'r mut Run<'p>) -> Self {
        Self {
            run,
            files: HashMap::new(),
            folders: HashSet::new(),
            named: HashSet::new(),
            extracted: Vec::new(),
        }
    }

    /// Gives every file once, sorted by path, and `named`.
    fn find(mut self, inputs: &[PathBuf]) -> (Vec<FoundFile>, HashSet<PathBuf>) {
        for input in inputs {
            let added = match fs::metadata(input) {
                Ok(metadata) if metadata.is_dir() => {
                    if self.search(input) {
                        Ok(())
                    } else {
                        Err(io::Error::other(NOTHING_FOUND))
                    }
                }
                Ok(metadata) if metadata.is_file() => {
                    kind_of(input).and_then(|kind| self.add(input, kind, true))
                }
                Ok(_) => Err(io::Error::other("this is not a file or a folder")),
                Err(error) => Err(error),
            };
            if let Err(error) = added {
                self.run.error(&input.display().to_string(), error);
            }
        }
        self.list_extracted();
        let mut files: Vec<_> = self.files.into_values().collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        (files, self.named)
    }

    fn add(&mut self, path: &Path, kind: Kind, named: bool) -> io::Result<()> {
        let real = path.canonicalize()?;
        let entry = entry_path(path)?;
        if named {
            self.named.insert(entry.clone());
        }
        let file = self.files.entry(real.clone()).or_insert_with(|| FoundFile {
            path: path.to_path_buf(),
            real: real.clone(),
            kind,
            places: Vec::new(),
        });
        file.add_place(path, entry, named);
        file.add_place(&real, real.clone(), false);
        // A symlink can give a zip the name of a log.
        if kind == Kind::Zip && file.kind == Kind::Log {
            file.kind = kind;
            file.path = path.to_path_buf();
        }
        Ok(())
    }

    /// Lists what was not searched of each extracted capture. Only after the
    /// search is it known whether the user named an evidence folder too.
    fn list_extracted(&mut self) {
        for folder in &self.extracted {
            let mut any = false;
            for name in EVIDENCE_FOLDERS {
                let evidence = folder.join(name);
                if evidence.is_dir()
                    && !evidence
                        .canonicalize()
                        .is_ok_and(|real| self.folders.contains(&real))
                {
                    self.run.skip(&evidence.display().to_string(), EVIDENCE);
                    any = true;
                }
            }
            if !any {
                self.run.skip(&folder.display().to_string(), EXTRACTED);
            }
        }
    }

    /// Returns whether there is anything to report about the folder: a zip or a
    /// log, something skipped or unreadable, or a folder searched before.
    fn search(&mut self, folder: &Path) -> bool {
        let mut any = false;
        let mut walk = WalkDir::new(folder).sort_by_file_name().into_iter();
        while let Some(entry) = walk.next() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    let path = error.path().unwrap_or(folder).display().to_string();
                    match error.io_error() {
                        Some(reason) => self.run.error(&path, reason),
                        None => self.run.error(&path, &error),
                    }
                    any = true;
                    continue;
                }
            };
            let path = entry.path();
            let is_root = entry.depth() == 0;
            let name = entry.file_name().to_string_lossy();
            let is_stub = !is_root && is_macos_stub(&name);
            // The root can be a symlink to a folder.
            if is_root || entry.file_type().is_dir() {
                let is_evidence = !is_root && is_evidence_folder(path);
                // If this fails, so does listing the folder, which is reported.
                let real = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
                if is_stub || is_evidence {
                    walk.skip_current_dir();
                } else if !self.folders.insert(real) {
                    walk.skip_current_dir();
                    any = true;
                } else if path.join(CAPTURE_MARKER).exists() {
                    self.extracted.push(path.to_path_buf());
                    any = true;
                }
                continue;
            }
            let kind = if has_extension(&name, "zip") {
                Some(Kind::Zip)
            } else if has_extension(&name, "log") {
                Some(Kind::Log)
            } else {
                None
            };
            if is_stub {
                continue;
            }
            if entry.path_is_symlink() {
                if kind.is_some() || path.is_dir() {
                    self.run.skip(&path.display().to_string(), SYMLINK);
                    any = true;
                }
            } else if !entry.file_type().is_file() {
                continue;
            } else if is_unfinished_download(&name) {
                self.run.skip(&path.display().to_string(), UNFINISHED);
                any = true;
            } else if let Some(kind) = kind {
                any = true;
                if let Err(error) = self.add(path, kind, false) {
                    self.run.error(&path.display().to_string(), error);
                }
            }
        }
        any
    }
}

/// Whether this folder holds the evidence of an extracted capture.
fn is_evidence_folder(folder: &Path) -> bool {
    EVIDENCE_FOLDERS.contains(&file_name(folder).as_str())
        && folder.with_file_name(CAPTURE_MARKER).exists()
}

/// The folder that holds `path`.
fn folder_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    }
}

/// The path without symlinks in its folders. The file itself can still be one.
fn entry_path(path: &Path) -> io::Result<PathBuf> {
    let folder = folder_of(path).canonicalize()?;
    Ok(folder.join(path.file_name().unwrap_or_default()))
}

/// What a file that the user named should be checked as.
fn kind_of(path: &Path) -> io::Result<Kind> {
    let name = file_name(path);
    if has_extension(&name, "zip") {
        return Ok(Kind::Zip);
    }
    if has_extension(&name, "log") {
        return Ok(Kind::Log);
    }
    let mut start = Vec::new();
    File::open(path)?.take(2).read_to_end(&mut start)?;
    Ok(if start == b"PK" { Kind::Zip } else { Kind::Log })
}

#[derive(Clone)]
enum LogFile {
    Log(Box<LogReport>),
    Empty,
    /// Not a Velociraptor log.
    Other,
    /// Already reported as an error.
    Unreadable,
}

impl LogFile {
    fn for_zip(self, place: LogPlace) -> ZipLog {
        let name = file_name(Path::new(&place.place));
        match self {
            Self::Log(report) => ZipLog {
                log: Some(SeparateLog {
                    place,
                    report: *report,
                }),
                problem: None,
            },
            Self::Empty => LogProblem::Empty(name).into(),
            Self::Other => LogProblem::NotVelociraptor(name).into(),
            Self::Unreadable => LogProblem::Unreadable(name).into(),
        }
    }
}

/// The names of the zips and logs in a folder.
#[derive(Default)]
struct Names {
    zips: Vec<String>,
    logs: Vec<String>,
    /// Those of `logs` that must not be read: symlinks that the user did not
    /// name.
    unfollowed: HashSet<String>,
}

#[derive(Clone)]
struct LogPlace {
    /// Tells logs apart, however they were reached.
    id: String,
    /// See [`CaptureReport::name`].
    name: String,
    /// Where it is, for messages.
    place: String,
}

impl LogPlace {
    fn in_zip(name: String, place: String) -> Self {
        Self {
            id: place.clone(),
            name,
            place,
        }
    }
}

#[derive(Clone)]
struct SeparateLog {
    place: LogPlace,
    report: LogReport,
}

impl SeparateLog {
    fn hash(&self) -> Option<String> {
        let hash = self.report.container_hash.as_ref();
        hash.map(|hash| hash.to_ascii_lowercase())
    }

    /// Whether the log shows a finished collection and nothing else.
    fn adds_nothing(&self) -> bool {
        self.report.completion == Completion::Complete
            && self
                .report
                .findings
                .iter()
                .all(|f| f.severity <= Severity::Info)
    }
}

/// The log that belongs to a zip.
#[derive(Default)]
struct ZipLog {
    log: Option<SeparateLog>,
    /// Why the best match gave no log. `log` is then another one.
    problem: Option<LogProblem>,
}

impl ZipLog {
    /// Whether nothing at all is known about a log.
    fn is_missing(&self) -> bool {
        self.log.is_none() && self.problem.is_none()
    }
}

impl From<LogProblem> for ZipLog {
    fn from(problem: LogProblem) -> Self {
        Self {
            log: None,
            problem: Some(problem),
        }
    }
}

/// Holds the log's name.
enum LogProblem {
    Unreadable(String),
    NotFollowed(String),
    Empty(String),
    NotVelociraptor(String),
}

impl LogProblem {
    /// Whether the file may simply have nothing to do with the zip.
    fn may_be_unrelated(&self) -> bool {
        matches!(self, Self::Empty(_) | Self::NotVelociraptor(_))
    }

    /// Makes the diagnosis at least a warning that says what is wrong.
    fn add_to(&self, diagnosis: &mut Diagnosis) {
        let (Self::Unreadable(name)
        | Self::NotFollowed(name)
        | Self::Empty(name)
        | Self::NotVelociraptor(name)) = self;
        let name = clean(name);
        let problem = match self {
            Self::Unreadable(_) => "could not be read.",
            Self::NotFollowed(_) => "is a symbolic link, which was found but not followed.",
            Self::Empty(_) => "is empty. A full disk is a likely cause.",
            Self::NotVelociraptor(_) => "is not a Velociraptor log.",
        };
        let sentence = format!(" Its log `{name}` {problem}");
        let action = match self {
            Self::Unreadable(_) => {
                format!("Get a readable copy of `{name}` and run this check again.")
            }
            Self::NotFollowed(_) => {
                format!("Run this check again and name both the zip and `{name}`.")
            }
            Self::Empty(_) | Self::NotVelociraptor(_) => {
                format!("Get the original `{name}` from the endpoint and run this check again.")
            }
        };
        diagnosis.verdict = diagnosis.verdict.max(Verdict::Warn);
        diagnosis.conclusion += &sentence;
        diagnosis.actions.push(action);
    }
}

/// A log that matches one of the names of a zip.
struct Candidate {
    path: PathBuf,
    /// Without symlinks.
    real: PathBuf,
    /// Whether it may be read.
    followed: bool,
    /// Lower is better: named logs, then logs beside a name the user gave.
    rank: (bool, bool),
}

/// A log that matches a zip by one of its names, but not the best one.
struct Extra {
    path: PathBuf,
    /// Without symlinks.
    real: PathBuf,
    /// The zip, for messages.
    zip: String,
}

fn not_used(zip: &str) -> String {
    format!("not used for `{zip}`, which was checked with another log")
}

/// Reads logs from disk, each only once.
#[derive(Default)]
struct DiskLogs {
    /// What each log says, by path without symlinks.
    reports: HashMap<PathBuf, LogFile>,
    folders: HashMap<PathBuf, Names>,
    /// The files that the user named, as `entry_path` gives them.
    named: HashSet<PathBuf>,
    /// Logs that belong to a zip, as paths without symlinks.
    paired: HashSet<PathBuf>,
    /// Logs that match a zip by name, even if they are no use as a log.
    tried: HashSet<PathBuf>,
    extras: Vec<Extra>,
    /// How the logs that were given or found are shown, by path without
    /// symlinks.
    shown: HashMap<PathBuf, String>,
}

impl DiskLogs {
    /// The log that belongs to the zip, going by name. If different names of the
    /// zip have different logs, the others become `extras`.
    fn beside(&mut self, zip: &FoundFile, run: &mut Run) -> ZipLog {
        let mut candidates = self.candidates(zip, run).into_iter();
        let Some(best) = candidates.next() else {
            return ZipLog::default();
        };
        let mut log = self.try_candidate(&best, run);
        for other in candidates {
            // Another log still gives findings when the best one gives none.
            if other.followed && log.log.is_none() {
                log.log = self.try_candidate(&other, run).log;
                if log.log.is_some() {
                    continue;
                }
            }
            if other.followed {
                self.extras.push(Extra {
                    path: other.path,
                    real: other.real,
                    zip: zip.path.display().to_string(),
                });
            } else {
                run.skip(&other.path.display().to_string(), SYMLINK);
            }
        }
        log
    }

    /// The best match beside each name of the zip, each log once, best first.
    fn candidates(&mut self, zip: &FoundFile, run: &mut Run) -> Vec<Candidate> {
        let mut candidates = Vec::new();
        for place in &zip.places {
            let names = self.names_beside(&place.path, run);
            let Some(name) = pick_log(&file_name(&place.path), &names.logs) else {
                continue;
            };
            let followed = !names.unfollowed.contains(name);
            let path = place.path.with_file_name(name);
            let real = path.canonicalize().unwrap_or_else(|_| path.clone());
            // A symlink can give the zip itself the name of a log.
            if real == zip.real {
                continue;
            }
            let is_named = entry_path(&path).is_ok_and(|entry| self.named.contains(&entry));
            candidates.push(Candidate {
                path,
                real,
                followed,
                rank: (!is_named, !place.named),
            });
        }
        // A symlink does not matter if its target is a match as well.
        candidates.sort_by(|a, b| {
            (&a.real, !a.followed, a.rank, &a.path).cmp(&(&b.real, !b.followed, b.rank, &b.path))
        });
        candidates.dedup_by(|a, b| a.real == b.real);
        candidates.sort_by(|a, b| (a.rank, &a.path).cmp(&(b.rank, &b.path)));
        candidates
    }

    fn try_candidate(&mut self, log: &Candidate, run: &mut Run) -> ZipLog {
        let name = file_name(&log.path);
        if !log.followed {
            run.skip(&log.path.display().to_string(), SYMLINK);
            return LogProblem::NotFollowed(name).into();
        }
        self.tried.insert(log.real.clone());
        let file = self.read(&log.path, &log.real, run);
        // The user must hear about a named file that is no use as a log.
        if !matches!(file, LogFile::Other | LogFile::Empty) {
            self.paired.insert(log.real.clone());
        }
        file.for_zip(self.place(&log.path, &log.real))
    }

    fn place(&self, path: &Path, real: &Path) -> LogPlace {
        let shown = self.shown.get(real).cloned();
        let shown = shown.unwrap_or_else(|| path.display().to_string());
        LogPlace {
            id: real.display().to_string(),
            name: shown.clone(),
            place: shown,
        }
    }

    /// The name of a zip that the log belongs to.
    fn zip_beside(&mut self, log: &FoundFile, run: &mut Run) -> Option<String> {
        log.places.iter().find_map(|place| {
            let log = [file_name(&place.path)];
            let names = self.names_beside(&place.path, run);
            names
                .zips
                .iter()
                .filter(|zip| pick_log(zip, &log).is_some())
                // Another log can be a closer match.
                .filter(|zip| pick_log(zip, &names.logs) == Some(&log[0]))
                .min_by_key(|zip| (zip.len(), *zip))
                .cloned()
        })
    }

    /// The zips and logs in the folder that holds `path`.
    fn names_beside(&mut self, path: &Path, run: &mut Run) -> &Names {
        let folder = folder_of(path);
        self.folders
            .entry(folder.to_path_buf())
            .or_insert_with(|| list_names(folder, &self.named, run))
    }

    fn read(&mut self, path: &Path, real: &Path, run: &mut Run) -> LogFile {
        self.reports
            .entry(real.to_path_buf())
            .or_insert_with(|| run.read_log(File::open(path), &path.display().to_string()))
            .clone()
    }
}

fn list_names(folder: &Path, named: &HashSet<PathBuf>, run: &mut Run) -> Names {
    let mut names = Names::default();
    let listed = fs::read_dir(folder).and_then(|entries| {
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_zip = has_extension(&name, "zip");
            if is_macos_stub(&name) || !(is_zip || has_extension(&name, "log")) {
                continue;
            }
            let file_type = entry.file_type()?;
            let is_link = file_type.is_symlink();
            if !is_link && !file_type.is_file() {
                continue;
            }
            if is_zip {
                names.zips.push(name);
                continue;
            }
            if is_link && !entry_path(&entry.path()).is_ok_and(|path| named.contains(&path)) {
                names.unfollowed.insert(name.clone());
            }
            names.logs.push(name);
        }
        Ok(())
    });
    if let Err(error) = listed {
        let reason = format!("could not list the folder: {error}");
        run.error(&folder.display().to_string(), reason);
    }
    names
}

/// Which of the logs in a zip's folder belongs to it, going by name.
fn pick_log<'a>(zip: &str, logs: &'a [String]) -> Option<&'a str> {
    let same_stem = |log: &str| stem(log) == stem(zip);
    let same_download =
        |log: &str| without_browser_suffix(stem(log)) == without_browser_suffix(stem(zip));
    let appended = |log: &str| stem(log) == zip;
    let rules: [&dyn Fn(&str) -> bool; 3] = [&same_stem, &same_download, &appended];
    rules.into_iter().find_map(|matches| {
        logs.iter()
            .map(String::as_str)
            .filter(|log| matches(log))
            .min_by_key(|log| (log.len(), *log))
    })
}

fn stem(name: &str) -> &str {
    name.rsplit_once('.').map_or(name, |(stem, _)| stem)
}

/// Removes the ` (1)` that browsers add to a repeated download.
fn without_browser_suffix(stem: &str) -> &str {
    stem.strip_suffix(')')
        .and_then(|rest| rest.rsplit_once(" ("))
        .filter(|(_, number)| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
        .map_or(stem, |(name, _)| name)
}

fn has_extension(name: &str, extension: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, found)| found.eq_ignore_ascii_case(extension))
}

/// Whether a browser gave this name to a zip that it had not finished.
fn is_unfinished_download(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(zip, extension)| {
        let suffixes = ["part", "crdownload", "partial"];
        has_extension(zip, "zip") && suffixes.iter().any(|s| extension.eq_ignore_ascii_case(s))
    })
}

/// macOS keeps file attributes in `._` files, which copy their file's extension.
fn is_macos_stub(name: &str) -> bool {
    name.starts_with("._")
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// An entry of a bundle that is worth checking.
struct Member<'a> {
    entry: &'a Entry,
    /// With `/` between folders, whatever wrote the zip.
    path: &'a str,
}

impl Member<'_> {
    /// The folder, and the name in it.
    fn split(&self) -> (&str, &str) {
        self.path.rsplit_once('/').unwrap_or(("", self.path))
    }
}

/// What a zip holds besides evidence.
#[derive(Default)]
struct Inside {
    children: Vec<Checked>,
    /// Whether it also holds the folder of an extracted capture.
    holds_extracted: bool,
}

/// A zip or a lone log that was read. What it means is only decided once every
/// log has been offered to every zip.
enum Checked {
    Zip(Box<CheckedZip>),
    Log(Box<LoneLog>),
}

struct CheckedZip {
    /// See [`CaptureReport::name`].
    name: String,
    /// Where it is, for messages.
    place: String,
    /// `Err` holds the diagnosis of a zip that exists but was not checked.
    zip: Result<ZipReport, Diagnosis>,
    /// The separate log.
    log: ZipLog,
    /// The `log.json` in the zip. It counts only without a separate log.
    embedded: ZipLog,
    inside: Inside,
}

struct LoneLog {
    log: SeparateLog,
    fate: Fate,
}

/// Why a log is without a zip. The names of zips are for messages.
enum Fate {
    Unmatched,
    /// This zip lies beside the log but was not checked.
    Beside(String),
    /// The log lies beside another name of this zip, which has another log.
    NotUsed(String),
    /// The log has the hash of this zip, which has another log.
    HashMatches(String),
    /// The log has the name of this zip, but another log has the zip's hash.
    OtherRun(String),
}

/// What the zips and logs without a partner need to know about the run.
#[derive(Clone, Copy, Default)]
struct Left {
    /// The zips that can have a log.
    zips: usize,
    zip_without_log: bool,
    lone_log: bool,
    hashes: Hashes,
}

impl Left {
    fn over_in(items: &[Checked], quick: bool) -> Self {
        let mut left = Self::default();
        left.add(items);
        if quick {
            left.hashes = Hashes::Quick;
        }
        left
    }

    fn add(&mut self, items: &[Checked]) {
        for checked in items {
            let zip = match checked {
                Checked::Zip(zip) => zip,
                Checked::Log(_) => {
                    self.lone_log = true;
                    continue;
                }
            };
            let has_log = zip.log.log.is_some();
            if has_log || zip.may_be_capture() {
                self.zips += 1;
                self.zip_without_log |= !has_log;
            }
            if zip.zip.as_ref().map_or(true, has_overlaps) {
                self.hashes = Hashes::SomeUnread;
            }
            self.add(&zip.inside.children);
        }
    }
}

/// Whether nothing in the zip was read because its entries overlap.
fn has_overlaps(zip: &ZipReport) -> bool {
    zip.findings.iter().any(|f| f.code == OVERLAPPING_ENTRIES)
}

fn sort(items: &mut [Checked]) {
    items.sort_by(|a, b| Path::new(a.place()).cmp(Path::new(b.place())));
}

/// Pairs a zip and a log that are alone in the run. A bundle has no log of its
/// own, so the log must then belong to something in it.
fn pair_the_only_two(items: &mut Vec<Checked>) {
    let is_free = |zip: &CheckedZip| {
        let is_capture = zip.zip.as_ref().is_ok_and(|zip| zip.is_capture);
        let holds_captures = Left::over_in(&zip.inside.children, false).zips > 0;
        zip.log.log.is_none() && (is_capture || !holds_captures)
    };
    let at = items
        .iter()
        .position(|c| matches!(c, Checked::Log(lone) if matches!(lone.fate, Fate::Unmatched | Fate::Beside(_))));
    if let Some(at) = at
        && items
            .iter()
            .any(|c| matches!(c, Checked::Zip(zip) if is_free(zip)))
        && let Checked::Log(lone) = items.remove(at)
        && let Some(Checked::Zip(zip)) = items.first_mut()
    {
        zip.log.log = Some(lone.log);
    }
}

/// Notes the place of each zip by its hash.
fn note_zips(items: &[Checked], zips: &mut HashMap<String, String>) {
    for checked in items {
        if let Checked::Zip(zip) = checked {
            if let Some(hash) = zip.hash() {
                let place = || zip.place.clone();
                zips.entry(hash.to_string()).or_insert_with(place);
            }
            note_zips(&zip.inside.children, zips);
        }
    }
}

/// Notes a log for the hash of each zip: lone ones, or those that match a zip by
/// name.
fn note_logs(
    items: &[Checked],
    lone: bool,
    zips: &HashMap<String, String>,
    logs: &mut HashMap<String, SeparateLog>,
) {
    for checked in items {
        let log = match checked {
            Checked::Log(log) => lone.then_some(&log.log),
            Checked::Zip(zip) => {
                note_logs(&zip.inside.children, lone, zips, logs);
                zip.log.log.as_ref().filter(|_| !lone)
            }
        };
        if let Some(log) = log
            && let Some(hash) = log.hash()
            && zips.contains_key(&hash)
        {
            logs.entry(hash).or_insert_with(|| log.clone());
        }
    }
}

/// Gives each zip the log with its hash, unless it has one that is as good: one
/// that states no other hash. The logs that this replaces become lone ones.
fn hand_out(items: &mut Vec<Checked>, logs: &HashMap<String, SeparateLog>) {
    let mut replaced = Vec::new();
    for checked in items.iter_mut() {
        let Checked::Zip(zip) = checked else {
            continue;
        };
        hand_out(&mut zip.inside.children, logs);
        let has_other_hash = |log: &SeparateLog| log.hash().is_some_and(|h| zip.hash() != Some(&h));
        if let Some(log) = zip.hash().and_then(|hash| logs.get(hash))
            && zip.log.log.as_ref().is_none_or(has_other_hash)
            && let Some(old) = zip.log.log.replace(log.clone())
        {
            replaced.push(Checked::Log(Box::new(LoneLog {
                log: old,
                fate: Fate::OtherRun(zip.place.clone()),
            })));
        }
    }
    if !replaced.is_empty() {
        items.append(&mut replaced);
        sort(items);
    }
}

/// Notes the logs that zips have, by `id`.
fn note_used(items: &[Checked], used: &mut HashSet<String>) {
    for checked in items {
        if let Checked::Zip(zip) = checked {
            used.extend(zip.log.log.iter().map(|log| log.place.id.clone()));
            note_used(&zip.inside.children, used);
        }
    }
}

struct Run<'p> {
    quick: bool,
    progress: &'p (dyn Fn(u64) + Sync),
    errors: Vec<String>,
    skipped: Vec<String>,
}

impl Run<'_> {
    fn error(&mut self, place: &str, reason: impl std::fmt::Display) {
        self.errors.push(format!("{place}: {reason}"));
    }

    fn skip(&mut self, place: &str, reason: &str) {
        let line = format!("{place}: {reason}");
        if !self.skipped.contains(&line) {
            self.skipped.push(line);
        }
    }

    /// Pairs zips and logs with the same hash, and settles what becomes of the
    /// other logs.
    fn pair_by_hash(&mut self, items: &mut Vec<Checked>) {
        let mut zips = HashMap::new();
        note_zips(items, &mut zips);
        let mut logs = HashMap::new();
        note_logs(items, true, &zips, &mut logs);
        note_logs(items, false, &zips, &mut logs);
        hand_out(items, &logs);
        let mut used = HashSet::new();
        note_used(items, &mut used);
        self.settle(items, &zips, &mut used);
    }

    /// Removes the lone logs that a zip has after all, and lists as skipped those
    /// that only repeat that a checked zip is finished.
    fn settle(
        &mut self,
        items: &mut Vec<Checked>,
        zips: &HashMap<String, String>,
        used: &mut HashSet<String>,
    ) {
        items.retain_mut(|checked| {
            let LoneLog { log, fate } = match checked {
                Checked::Log(lone) => &mut **lone,
                Checked::Zip(zip) => {
                    self.settle(&mut zip.inside.children, zips, used);
                    return true;
                }
            };
            // Two zips can have given up the same log.
            if !used.insert(log.place.id.clone()) {
                return false;
            }
            let reason = if let Some(zip) = log.hash().and_then(|hash| zips.get(&hash)) {
                *fate = Fate::HashMatches(zip.clone());
                format!("its hash matches `{zip}`, which was checked with another log")
            } else if let Fate::NotUsed(zip) = fate {
                not_used(zip)
            } else {
                return true;
            };
            if log.adds_nothing() {
                self.skip(&log.place.place, &reason);
                return false;
            }
            true
        });
    }

    fn read_log(&mut self, log: io::Result<impl Read>, place: &str) -> LogFile {
        let file = log.and_then(|log| {
            let mut log = BufReader::with_capacity(LOG_BUFFER, log);
            if log.fill_buf()?.is_empty() {
                return Ok(LogFile::Empty);
            }
            Ok(match log::analyze(log, false)? {
                Some(report) => LogFile::Log(Box::new(report)),
                None => LogFile::Other,
            })
        });
        match file {
            Ok(file) => file,
            Err(error) => {
                self.error(place, error);
                LogFile::Unreadable
            }
        }
    }

    /// Checks a zip and, if it is a bundle, what is in it. `place` says where
    /// the zip is, for errors; `depth` is the number of zips around it.
    fn check_zip(
        &mut self,
        src: &Source,
        name: String,
        place: &str,
        log: ZipLog,
        depth: u32,
    ) -> Checked {
        let checked = zipcheck::check(src, self.quick, self.progress).and_then(|zip| {
            let contents = if has_overlaps(&zip) {
                None
            } else {
                Contents::open(src)?
            };
            Ok((zip, contents))
        });
        let (zip, contents) = match checked {
            Ok(checked) => checked,
            Err(error) => return self.unreadable(name, place, log, &error),
        };
        self.look_inside(zip, contents.as_ref(), name, place, log, depth)
    }

    /// Reads the logs and zips in a zip whose integrity was checked. `contents`
    /// is `None` when its directory cannot be read, or when its entries overlap.
    fn look_inside(
        &mut self,
        zip: ZipReport,
        contents: Option<&Contents>,
        name: String,
        place: &str,
        log: ZipLog,
        depth: u32,
    ) -> Checked {
        let embedded = match contents {
            Some(contents) if zip.is_capture && log.log.is_none() => {
                self.embedded_log(contents, place)
            }
            _ => ZipLog::default(),
        };
        let inside = contents
            .map(|contents| self.check_inside(contents, zip.is_capture, place, depth))
            .unwrap_or_default();
        Checked::Zip(Box::new(CheckedZip {
            name,
            place: place.to_string(),
            zip: Ok(zip),
            log,
            embedded,
            inside,
        }))
    }

    /// Reads the `log.json` of a capture.
    fn embedded_log(&mut self, contents: &Contents, place: &str) -> ZipLog {
        let name = "log.json";
        let Some(entry) = contents.entries().iter().find(|e| e.name() == name) else {
            return ZipLog::default();
        };
        let log_place = LogPlace::in_zip(name.to_string(), format!("{place}/{name}"));
        let report = contents.read(entry).and_then(|log| {
            log::analyze(BufReader::with_capacity(LOG_BUFFER, UntilDamage(log)), true)
        });
        match report {
            Ok(None) => ZipLog::default(),
            Ok(Some(report)) => LogFile::Log(Box::new(report)).for_zip(log_place),
            Err(error) if is_read_failure(&error) => {
                self.error(&log_place.place, error);
                LogFile::Unreadable.for_zip(log_place)
            }
            // The zip check reports an entry that is damaged or encrypted.
            Err(_) => ZipLog::default(),
        }
    }

    /// Checks the zips and lone logs in a zip, except those that are evidence.
    /// A zip that has any is a bundle.
    fn check_inside(
        &mut self,
        contents: &Contents,
        is_capture: bool,
        place: &str,
        depth: u32,
    ) -> Inside {
        let paths: Vec<String> = contents
            .entries()
            .iter()
            .map(|entry| entry.name().replace('\\', "/"))
            .collect();
        // The folders that hold a capture's members: empty, or ending in `/`.
        let extracted: BTreeSet<&str> = paths
            .iter()
            .filter_map(|path| path.strip_suffix(CAPTURE_MARKER))
            .filter(|folder| folder.is_empty() || folder.ends_with('/'))
            .collect();
        // Its `data.zip` is then the capture itself, which was already reported
        // as encrypted.
        let is_protected = is_capture && !extracted.contains("");
        // The outermost evidence folder that holds the path.
        let evidence_folder = |path: &str| {
            path.match_indices('/')
                .map(|(end, _)| end)
                .find(|&end| {
                    let start = path[..end].rfind('/').map_or(0, |slash| slash + 1);
                    EVIDENCE_FOLDERS.contains(&&path[start..end])
                        && extracted.contains(&path[..start])
                })
                .map(|end| path[..end].to_string())
        };
        let evidence: BTreeSet<String> = paths
            .iter()
            .filter_map(|path| evidence_folder(path))
            .collect();
        let captures: Vec<&str> = extracted
            .iter()
            .copied()
            .filter(|folder| !folder.is_empty() && evidence_folder(folder).is_none())
            .collect();

        let mut members: Vec<Member> = contents
            .entries()
            .iter()
            .zip(&paths)
            .map(|(entry, path)| Member { entry, path })
            .filter(|member| !member.path.split('/').any(is_macos_stub))
            .filter(|member| evidence_folder(member.path).is_none())
            .filter(|member| !(is_protected && member.entry.is_protected_capture()))
            .collect();
        members.sort_by_key(|member| member.path);
        let zips: Vec<&Member> = members
            .iter()
            .filter(|member| has_extension(member.path, "zip"))
            .collect();

        // The names of the logs, by folder, and what each says.
        let mut names: HashMap<&str, Vec<String>> = HashMap::new();
        let mut logs: HashMap<&str, LogFile> = HashMap::new();
        for member in &members {
            if !has_extension(member.path, "log") {
                continue;
            }
            let (folder, name) = member.split();
            names.entry(folder).or_default().push(name.to_string());
            let log_place = format!("{place}/{}", member.path);
            let log = contents.read(member.entry);
            let file = self.read_log(log, &log_place);
            let is_useless = |file: &LogFile| matches!(file, LogFile::Other | LogFile::Empty);
            if is_useless(&file) && logs.contains_key(member.path) {
                continue;
            }
            let earlier = logs.insert(member.path, file);
            if earlier.is_some_and(|file| !is_useless(&file)) {
                self.error(
                    &log_place,
                    "the zip holds several logs with this same name; an earlier one was not used",
                );
            }
        }

        let mut paired = HashSet::new();
        let mut children = Vec::new();
        for zip in zips {
            let (folder, name) = zip.split();
            let log = names
                .get(folder)
                .and_then(|names| pick_log(name, names))
                .map(|log| format!("{}{log}", &zip.path[..zip.path.len() - name.len()]))
                .and_then(|log| logs.get_key_value(log.as_str()))
                .map(|(path, log)| {
                    paired.insert(*path);
                    let place = format!("{place}/{path}");
                    log.clone()
                        .for_zip(LogPlace::in_zip(path.to_string(), place))
                })
                .unwrap_or_default();
            let child = self.check_member(contents, zip, place, log, depth + 1);
            children.push((zip.path, child));
        }
        for member in &members {
            if !paired.contains(member.path)
                && let Some(LogFile::Log(log)) = logs.remove(member.path)
            {
                let place = format!("{place}/{}", member.path);
                let place = LogPlace::in_zip(member.entry.name(), place);
                children.push((member.path, Checked::log(place, *log, Fate::Unmatched)));
            }
        }
        children.sort_by_key(|(path, _)| *path);
        for folder in &captures {
            if !EVIDENCE_FOLDERS
                .iter()
                .any(|name| evidence.contains(&format!("{folder}{name}")))
            {
                let folder = folder.trim_end_matches('/');
                self.skip(&format!("{place}/{folder}"), EXTRACTED);
            }
        }
        for folder in evidence {
            // Every capture has its own evidence. That is only worth a line when
            // the zip turns out to hold other things to check.
            if folder.contains('/') || !children.is_empty() {
                self.skip(&format!("{place}/{folder}"), EVIDENCE);
            }
        }
        Inside {
            children: children.into_iter().map(|(_, child)| child).collect(),
            holds_extracted: !captures.is_empty(),
        }
    }

    /// Checks a zip inside a zip where it lies, if that is possible.
    fn check_member(
        &mut self,
        contents: &Contents,
        member: &Member,
        place: &str,
        log: ZipLog,
        depth: u32,
    ) -> Checked {
        let name = member.entry.name();
        let place = format!("{place}/{}", member.path);
        let obstacle = if member.entry.is_encrypted() {
            "encrypted inside another zip"
        } else if !member.entry.is_stored() {
            "compressed inside another zip"
        } else if depth > MAX_NESTING {
            "inside too many other zips"
        } else {
            return match contents.raw(member.entry) {
                Ok(Some(src)) => self.check_zip(&src, name, &place, log, depth),
                Ok(None) => Checked::unread_zip(
                    name,
                    &place,
                    log,
                    Verdict::Fail,
                    "The zip was not checked because the zip around it is damaged at this file.",
                    "Get a new copy of the outer zip and run this check again.",
                ),
                Err(error) => self.unreadable(name, &place, log, &error),
            };
        };
        Checked::unread_zip(
            name,
            &place,
            log,
            Verdict::Warn,
            &format!(
                "The zip was not checked because it is {obstacle}. To check it, extract it first."
            ),
            "Extract this zip from the outer zip and run this check on it.",
        )
    }

    /// Notes the error, and reports the zip as not checked.
    fn unreadable(&mut self, name: String, place: &str, log: ZipLog, error: &io::Error) -> Checked {
        self.error(place, error);
        Checked::unread_zip(
            name,
            place,
            log,
            Verdict::Warn,
            "The zip was not checked because it could not be read.",
            "Make sure that the file can be read and run this check again.",
        )
    }
}

impl Checked {
    /// A zip that exists but was not checked.
    fn unread_zip(
        name: String,
        place: &str,
        log: ZipLog,
        verdict: Verdict,
        conclusion: &str,
        action: &str,
    ) -> Self {
        let diagnosis = Diagnosis {
            verdict,
            conclusion: conclusion.to_string(),
            actions: vec![action.to_string()],
        };
        Self::Zip(Box::new(CheckedZip {
            name,
            place: place.to_string(),
            zip: Err(diagnosis),
            log,
            embedded: ZipLog::default(),
            inside: Inside::default(),
        }))
    }

    fn log(place: LogPlace, report: LogReport, fate: Fate) -> Self {
        let log = SeparateLog { place, report };
        Self::Log(Box::new(LoneLog { log, fate }))
    }

    fn place(&self) -> &str {
        match self {
            Self::Zip(zip) => &zip.place,
            Self::Log(lone) => &lone.log.place.place,
        }
    }

    fn report(self, left: Left) -> CaptureReport {
        match self {
            Self::Zip(zip) => zip.report(left),
            Self::Log(lone) => lone.report(left),
        }
    }
}

impl LoneLog {
    fn report(self, left: Left) -> CaptureReport {
        let name;
        let zip = match &self.fate {
            Fate::Unmatched if left.zip_without_log => ZipOfLog::Unmatched(left.hashes),
            Fate::Unmatched if left.zips > 0 => ZipOfLog::NotChecked {
                one: left.zips == 1,
                hashes: left.hashes,
            },
            Fate::Unmatched => ZipOfLog::Missing,
            Fate::Beside(zip)
            | Fate::NotUsed(zip)
            | Fate::HashMatches(zip)
            | Fate::OtherRun(zip) => {
                name = clean(zip);
                match &self.fate {
                    Fate::NotUsed(_) => ZipOfLog::NotUsed(&name),
                    Fate::HashMatches(_) => ZipOfLog::HashMatches(&name),
                    Fate::OtherRun(_) => ZipOfLog::OtherRun(&name),
                    _ => ZipOfLog::Beside(&name),
                }
            }
        };
        let SeparateLog { place, report } = self.log;
        CaptureReport {
            name: place.name,
            zip: None,
            diagnosis: without_zip(Some(&report), zip),
            log: Some(report),
            children: Vec::new(),
        }
    }
}

impl CheckedZip {
    /// Whether a separate log for this zip can be expected.
    fn may_be_capture(&self) -> bool {
        match &self.zip {
            Ok(zip) => {
                let has_no_directory = zip.state == ZipState::Damaged && zip.entries == 0;
                zip.is_capture || has_no_directory || has_overlaps(zip)
            }
            Err(_) => true,
        }
    }

    fn hash(&self) -> Option<&String> {
        self.zip.as_ref().ok()?.sha256.as_ref()
    }

    fn report(self, left: Left) -> CaptureReport {
        let is_unmatched = self.log.is_missing() && left.lone_log && self.may_be_capture();
        let name = self.name;
        let ZipLog { log, mut problem } = self.log;
        let mut log = log.map(|log| log.report);
        let zip = match self.zip {
            Ok(zip) => zip,
            Err(mut diagnosis) => {
                if let Some(problem) = &problem {
                    problem.add_to(&mut diagnosis);
                }
                return CaptureReport {
                    name,
                    zip: None,
                    log,
                    diagnosis,
                    children: Vec::new(),
                };
            }
        };
        if log.is_none() {
            log = self.embedded.log.map(|log| log.report);
            problem = problem.or(self.embedded.problem);
        }
        // Without a directory, nobody can tell whether it is a capture.
        let may_be_capture = zip.is_capture || zip.state == ZipState::Damaged;
        problem = problem.filter(|problem| may_be_capture || !problem.may_be_unrelated());
        let Inside {
            children,
            holds_extracted,
        } = self.inside;
        let children: Vec<_> = children
            .into_iter()
            .map(|child| child.report(left))
            .collect();

        let mut diagnosis = if is_unmatched && problem.is_none() {
            diagnose_unmatched(&zip, log.as_ref())
        } else {
            diagnose(Some(&zip), log.as_ref())
        };
        // A warning's own conclusion is kept: it gives the reason.
        let plain = diagnosis.verdict == Verdict::Pass && !zip.is_capture && log.is_none();
        if plain {
            diagnosis.conclusion = if children.is_empty() {
                "The zip is intact. It is not a Velociraptor capture.".to_string()
            } else {
                "The zip is intact.".to_string()
            };
        }
        if let Some(problem) = &problem {
            if diagnosis.verdict == Verdict::Pass && zip.is_capture {
                // The usual text would say that there is no log.
                diagnosis.conclusion = "The zip is intact.".to_string();
            }
            problem.add_to(&mut diagnosis);
        }
        if let Some(worst) = worst(&children) {
            diagnosis.verdict = diagnosis.verdict.max(worst);
            let mut counts = Counts::default();
            counts.add(&children);
            diagnosis.conclusion += &counts.sentence();
        }
        if holds_extracted {
            diagnosis.verdict = diagnosis.verdict.max(Verdict::Warn);
            diagnosis.actions.push(GET_ORIGINAL.to_string());
            if plain && children.is_empty() && problem.is_none() {
                diagnosis.conclusion = format!("The zip is intact, but it {HOLDS_EXTRACTED}");
            } else {
                diagnosis.conclusion += &format!(" It {HOLDS_EXTRACTED}");
            }
        }
        CaptureReport {
            name,
            zip: Some(zip),
            log,
            diagnosis,
            children,
        }
    }
}

fn worst(children: &[CaptureReport]) -> Option<Verdict> {
    children.iter().map(|child| child.diagnosis.verdict).max()
}

/// How the captures in a bundle did.
#[derive(Default)]
pub(crate) struct Counts {
    pub(crate) passed: u64,
    pub(crate) warned: u64,
    pub(crate) failed: u64,
    pub(crate) not_captures: u64,
}

impl Counts {
    /// Counts what is in nested bundles, not the bundles. The exceptions are a
    /// bundle that did worse than its contents, as it may have lost captures,
    /// and one that is also a capture.
    pub(crate) fn add(&mut self, children: &[CaptureReport]) {
        for child in children {
            self.add(&child.children);
            let verdict = child.diagnosis.verdict;
            let is_capture = child.zip.as_ref().is_none_or(|zip| zip.is_capture);
            if !is_capture && worst(&child.children).is_some_and(|worst| verdict <= worst) {
                continue;
            }
            match verdict {
                Verdict::Pass if !is_capture => self.not_captures += 1,
                Verdict::Pass => self.passed += 1,
                Verdict::Warn => self.warned += 1,
                Verdict::Fail => self.failed += 1,
            }
        }
    }

    fn sentence(&self) -> String {
        let mut sentence = format!(
            " Captures inside: {} passed, {} with warnings, {} failed.",
            self.passed, self.warned, self.failed
        );
        if self.not_captures > 0 {
            sentence += &format!(" Intact zips that are not captures: {}.", self.not_captures);
        }
        sentence
    }
}

/// Ends the data where decoding it fails, so that what came before is used.
struct UntilDamage<R>(R);

impl<R: Read> Read for UntilDamage<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buf) {
            Err(error) if !is_read_failure(&error) => Ok(0),
            result => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;

    #[test]
    fn embedded_log_that_becomes_unreadable_is_never_a_pass() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let mut writer = ZipWriter::new(file.as_file_mut());
        for name in ["collection_context.json", "log.json", "uploads.json"] {
            let options = SimpleFileOptions::default();
            writer.start_file(name, options).unwrap();
            writer.write_all(b"{}").unwrap();
        }
        writer.finish().unwrap();
        let src = Source::file(file.path()).unwrap();
        let zip = zipcheck::check(&src, false, &|_| {}).unwrap();
        let contents = Contents::open(&src).unwrap();
        file.close().unwrap();

        let mut run = Run {
            quick: false,
            progress: &|_| {},
            errors: Vec::new(),
            skipped: Vec::new(),
        };
        let name = "C.zip".to_string();
        let log = ZipLog::default();
        let report = run
            .look_inside(zip, contents.as_ref(), name, "C.zip", log, 0)
            .report(Left::default());
        assert_eq!(report.diagnosis.verdict, Verdict::Warn);
        assert_eq!(
            report.diagnosis.conclusion,
            "The zip is intact. Its log `log.json` could not be read."
        );
        assert_eq!(
            report.diagnosis.actions,
            ["Get a readable copy of `log.json` and run this check again."]
        );
        assert_eq!(run.errors.len(), 1);
        assert!(run.errors[0].starts_with("C.zip/log.json: "));
    }
}
