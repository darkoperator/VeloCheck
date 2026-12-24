//! Finds zips and logs, pairs them, looks inside bundles, and reports on each.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use serde::Serialize;
use walkdir::WalkDir;

use crate::diagnose::{Hashes, NotUsed, ZipOfLog, diagnose, diagnose_unmatched, without_zip};
use crate::filter::Wildcard;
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
const NOT_A_LOG: &str = "this is not a Velociraptor log";
const NOTHING_FOUND: &str = "no capture zip or log was found in this folder";
const NOTHING_MATCHES: &str = "no capture zip or log in this folder matches the filter";
const SYMLINK: &str = "a symbolic link; name it to check its target";

pub struct Options {
    /// Check only the structure of each zip.
    pub quick: bool,
    /// Of the files in folders, check only those whose name matches one of
    /// these. Empty to check all.
    pub filters: Vec<Wildcard>,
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
    /// How many files in folders were left out because of `Options::filters`.
    pub filtered_out: usize,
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
        logs: Vec::new(),
    };
    let (files, named, mut filtered_out) = Search::new(&mut run, &opts.filters).find(inputs);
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
    let mut logs_by_name: HashMap<_, Vec<&FoundFile>> = HashMap::new();
    for log in &logs {
        for place in &log.places {
            for name in LooseName::of_log(&file_name(&place.entry)) {
                let logs = logs_by_name.entry((place.entry.parent(), name));
                logs.or_default().push(log);
            }
        }
    }
    // Zips with the same loose name share a list: comparing each zip with each
    // log would be slow in a folder of thousands.
    let mut loose_logs: HashMap<_, Rc<[LogId]>> = HashMap::new();
    let mut found = Vec::new();
    for zip in &zips {
        let mut by_name = disk_logs.beside(zip, &mut run);
        for place in &zip.places {
            for name in LooseName::of_zip(&file_name(&place.entry)) {
                let key = (place.entry.parent(), name);
                let Some(logs) = logs_by_name.get(&key) else {
                    continue;
                };
                let ids = loose_logs.entry(key).or_insert_with(|| {
                    let files = logs.iter();
                    let files = files.map(|log| disk_logs.read(&log.path, &log.real, &mut run));
                    files.filter_map(LogFile::id).collect()
                });
                by_name.loose.push(Rc::clone(ids));
            }
        }
        let name = zip.path.display().to_string();
        let checked = match Source::file(&zip.path) {
            Ok(src) => run.check_zip(&src, name.clone(), &name, by_name, 0),
            Err(error) => run.unreadable(name.clone(), &name, by_name, &error),
        };
        found.push(checked);
    }
    let mut beside = HashMap::new();
    for file in &logs {
        let log = disk_logs.read(&file.path, &file.real, &mut run);
        let name = file.path.display().to_string();
        if is_pair
            && has_extension(&name, "log")
            && let Some(Checked::Zip(zip)) = found.first_mut()
            && zip.by_name.is_missing()
        {
            zip.by_name.problem = log.problem(file_name(&file.path));
        }
        match log {
            LogFile::Log(id) => {
                if let Some(zip) = disk_logs.zip_beside(file, &mut run) {
                    beside.insert(id, zip);
                }
            }
            LogFile::Unreadable => {}
            LogFile::Other if file.is_named() => {
                disk_logs.useless.remove(&file.real);
                let reason = if has_extension(&name, "log") {
                    NOT_A_LOG
                } else {
                    "this is neither a zip nor a Velociraptor log"
                };
                run.error(&name, reason);
            }
            LogFile::Empty if file.is_named() => {
                disk_logs.useless.remove(&file.real);
                run.error(&name, EMPTY_LOG);
            }
            LogFile::Empty if !disk_logs.tried.contains(&file.real) => run.skip(&name, EMPTY_LOG),
            LogFile::Other | LogFile::Empty => {}
        }
    }
    for (place, reason) in disk_logs.useless.values() {
        run.skip(place, reason);
    }
    found.extend(disk_logs.files.values().filter_map(|file| match *file {
        LogFile::Log(id) => {
            let fate = beside.remove(&id).map_or(Fate::Unmatched, Fate::Beside);
            Some(Checked::Log(id, fate))
        }
        _ => None,
    }));
    // A zip can have a log that does not match itself.
    filtered_out.retain(|path| !disk_logs.files.contains_key(path));
    let place = |item: &Checked| match item {
        Checked::Zip(zip) => PathBuf::from(&zip.place),
        Checked::Log(id, _) => PathBuf::from(&run.logs[*id].place),
    };
    found.sort_by_cached_key(place);
    let only_log = logs.first().filter(|_| is_pair);
    let only_log = only_log.and_then(|log| match disk_logs.files.get(&log.real) {
        Some(LogFile::Log(id)) => Some(*id),
        _ => None,
    });
    run.pair(&mut found, only_log);
    let left = Left::over_in(&found, run.quick);
    RunReport {
        captures: found
            .into_iter()
            .map(|item| item.report(left, &run.logs))
            .collect(),
        errors: run.errors,
        skipped: run.skipped,
        filtered_out: filtered_out.len(),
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
    filters: &'r [Wildcard],
    /// The files that no filter matches, as `entry_path` gives them.
    filtered_out: HashSet<PathBuf>,
    files: HashMap<PathBuf, FoundFile>,
    /// Folders already searched or skipped, without symlinks.
    folders: HashSet<PathBuf>,
    /// The files that the user named, as `entry_path` gives them.
    named: HashSet<PathBuf>,
    /// The folders of extracted captures.
    extracted: Vec<PathBuf>,
}

impl<'r, 'p> Search<'r, 'p> {
    fn new(run: &'r mut Run<'p>, filters: &'r [Wildcard]) -> Self {
        Self {
            run,
            filters,
            filtered_out: HashSet::new(),
            files: HashMap::new(),
            folders: HashSet::new(),
            named: HashSet::new(),
            extracted: Vec::new(),
        }
    }

    /// Gives every file once, sorted by path, then `named` and `filtered_out`.
    fn find(mut self, inputs: &[PathBuf]) -> (Vec<FoundFile>, HashSet<PathBuf>, HashSet<PathBuf>) {
        for input in inputs {
            let filtered_before = self.filtered_out.len();
            let added = match fs::metadata(input) {
                Ok(metadata) if metadata.is_dir() => {
                    if self.search(input) {
                        Ok(())
                    } else if self.filtered_out.len() > filtered_before {
                        Err(io::Error::other(NOTHING_MATCHES))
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
        // The user can also have named a file that does not match.
        let (named, files) = (&self.named, &self.files);
        self.filtered_out
            .retain(|path| !named.contains(path) && !files.contains_key(path));
        let mut files: Vec<_> = self.files.into_values().collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        (files, self.named, self.filtered_out)
    }

    fn is_wanted(&self, name: &str) -> bool {
        // An unfinished download is also known by the name it would have had.
        let finished = is_unfinished_download(name).then(|| stem(name));
        let matches = |filter: &Wildcard| {
            filter.matches(name) || finished.is_some_and(|name| filter.matches(name))
        };
        self.filters.is_empty() || self.filters.iter().any(matches)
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
            let is_candidate = kind.is_some() || is_unfinished_download(&name);
            let is_folder = entry.path_is_symlink() && path.is_dir();
            if is_candidate && !is_folder && !self.is_wanted(&name) {
                if entry.path_is_symlink() || entry.file_type().is_file() {
                    let entry = entry_path(path).unwrap_or_else(|_| path.to_path_buf());
                    self.filtered_out.insert(entry);
                }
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

/// A log that was read: its index in `Run::logs`. Each log has its own, whatever
/// it is called: names and places can repeat, also in one zip.
type LogId = usize;

#[derive(Clone, Copy)]
enum LogFile {
    Log(LogId),
    Empty,
    /// Not a Velociraptor log.
    Other,
    /// Already reported as an error.
    Unreadable,
}

impl LogFile {
    fn id(self) -> Option<LogId> {
        match self {
            Self::Log(id) => Some(id),
            _ => None,
        }
    }

    /// Why this is not a log at all, if it could be read.
    fn useless(self) -> Option<&'static str> {
        match self {
            Self::Empty => Some(EMPTY_LOG),
            Self::Other => Some(NOT_A_LOG),
            Self::Log(_) | Self::Unreadable => None,
        }
    }

    /// Why this is no use as the log of a zip.
    fn problem(self, name: String) -> Option<LogProblem> {
        match self {
            Self::Log(_) => None,
            Self::Empty => Some(LogProblem::Empty(name)),
            Self::Other => Some(LogProblem::NotVelociraptor(name)),
            Self::Unreadable => Some(LogProblem::Unreadable(name)),
        }
    }
}

/// The names of the zips and logs in a folder.
#[derive(Default)]
struct Names {
    logs: Vec<String>,
    /// The zip that each log is the closest match for.
    zips: HashMap<String, String>,
    /// Those of `logs` that must not be read: symlinks that the user did not
    /// name.
    unfollowed: HashSet<String>,
}

/// A log that was read, except the `log.json` of a capture.
struct SeparateLog {
    /// See [`CaptureReport::name`].
    name: String,
    /// Where it is, for messages.
    place: String,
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

/// How well the name of a log matches that of a zip, best first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NameMatch {
    /// The log that the zip has unless a hash says otherwise.
    Best,
    /// The best one beside another name of the zip, or one with the same name in
    /// the same bundle.
    Other,
}

/// The logs that match a zip by name.
#[derive(Default)]
struct ByName {
    logs: Vec<(LogId, NameMatch)>,
    /// All logs that would match if none had a closer name, in lists that zips
    /// can share. They can repeat `logs`.
    loose: Vec<Rc<[LogId]>>,
    /// Why the closest match is no use. The best log is then another one.
    problem: Option<LogProblem>,
}

impl ByName {
    /// Notes a log, unless it is known as a better match.
    fn add(&mut self, id: LogId, name_match: NameMatch) {
        if !self.logs.iter().any(|(known, _)| *known == id) {
            self.logs.push((id, name_match));
        }
    }

    fn best(&self) -> Option<LogId> {
        let best = self.logs.iter().find(|(_, m)| *m == NameMatch::Best);
        best.map(|(id, _)| *id)
    }

    /// Whether nothing at all is known about the zip's log.
    fn is_missing(&self) -> bool {
        self.best().is_none() && self.problem.is_none()
    }
}

/// What the names of a zip and a log have in common if `pick_log` can pair them.
#[derive(PartialEq, Eq, Hash)]
enum LooseName {
    /// The name without its extension and browser suffix: `C (1).log`.
    Download(String),
    /// The whole name of the zip: `C.zip.log`.
    Appended(String),
}

impl LooseName {
    fn of_zip(name: &str) -> [Self; 2] {
        Self::both(stem(name), name)
    }

    fn of_log(name: &str) -> [Self; 2] {
        Self::both(stem(name), stem(name))
    }

    fn both(stem: &str, zip: &str) -> [Self; 2] {
        let download = without_browser_suffix(stem).to_string();
        [Self::Download(download), Self::Appended(zip.to_string())]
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

/// Reads logs from disk, each only once.
#[derive(Default)]
struct DiskLogs {
    /// What was read, by path without symlinks.
    files: BTreeMap<PathBuf, LogFile>,
    folders: HashMap<PathBuf, Names>,
    /// The files that the user named, as `entry_path` gives them.
    named: HashSet<PathBuf>,
    /// Logs that match a zip by name, even if they are no use as a log.
    tried: HashSet<PathBuf>,
    /// Files beside another name of a zip that are no use as a log: how they are
    /// shown, and why. The key is the path without symlinks.
    useless: BTreeMap<PathBuf, (String, &'static str)>,
    /// How the logs that were given or found are shown, by path without
    /// symlinks.
    shown: HashMap<PathBuf, String>,
}

impl DiskLogs {
    /// The logs with the names of the zip. Different names of it can have
    /// different logs.
    fn beside(&mut self, zip: &FoundFile, run: &mut Run) -> ByName {
        let mut found = ByName::default();
        for (at, log) in self.candidates(zip, run).into_iter().enumerate() {
            let name = file_name(&log.path);
            let place = log.path.display().to_string();
            if !log.followed {
                run.skip(&place, SYMLINK);
                if at == 0 {
                    found.problem = Some(LogProblem::NotFollowed(name));
                }
                continue;
            }
            self.tried.insert(log.real.clone());
            let file = self.read(&log.path, &log.real, run);
            if at == 0 {
                found.problem = file.problem(name);
            }
            if let LogFile::Log(id) = file {
                // Another log still gives findings when the closest gives none.
                let is_first = found.best().is_none();
                let rank = if is_first {
                    NameMatch::Best
                } else {
                    NameMatch::Other
                };
                found.add(id, rank);
            } else if at > 0
                // What is wrong with the closest match is said with the zip.
                && let Some(reason) = file.useless()
            {
                self.useless.insert(log.real, (place, reason));
            }
        }
        found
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

    /// The name of a zip that the log belongs to.
    fn zip_beside(&mut self, log: &FoundFile, run: &mut Run) -> Option<String> {
        log.places.iter().find_map(|place| {
            let names = self.names_beside(&place.path, run);
            names.zips.get(&file_name(&place.path)).cloned()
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
        if let Some(file) = self.files.get(real) {
            return *file;
        }
        let shown = self.shown.get(real).cloned();
        let shown = shown.unwrap_or_else(|| path.display().to_string());
        let file = run.read_log(File::open(path), shown.clone(), shown);
        self.files.insert(real.to_path_buf(), file);
        file
    }
}

fn list_names(folder: &Path, named: &HashSet<PathBuf>, run: &mut Run) -> Names {
    let mut names = Names::default();
    let mut zips = Vec::new();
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
                zips.push(name);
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
    zips.sort_by_cached_key(|zip| (zip.len(), zip.clone()));
    for zip in zips {
        if let Some(log) = pick_log(&zip, &names.logs) {
            names.zips.entry(log.to_string()).or_insert(zip);
        }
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

/// The logs in one folder of a bundle.
#[derive(Default)]
struct BundleLogs {
    names: Vec<String>,
    /// For each name.
    files: Vec<LogFile>,
    by_name: HashMap<LooseName, Rc<[LogId]>>,
    /// Which of `files` are no use as a log, with the line that says why.
    useless: Vec<(usize, String)>,
    /// Which of those a zip reports as its own log.
    told: HashSet<usize>,
}

impl BundleLogs {
    /// Fills `by_name`.
    fn index(&mut self) {
        let mut by_name: HashMap<_, Vec<LogId>> = HashMap::new();
        for (name, file) in self.names.iter().zip(&self.files) {
            if let LogFile::Log(id) = file {
                for name in LooseName::of_log(name) {
                    by_name.entry(name).or_default().push(*id);
                }
            }
        }
        let by_name = by_name.into_iter();
        self.by_name = by_name.map(|(name, ids)| (name, ids.into())).collect();
    }

    /// Which of the logs match a zip in the folder by name.
    fn matches(&mut self, zip: &str) -> ByName {
        let mut found = ByName::default();
        let Some(closest) = pick_log(zip, &self.names) else {
            return found;
        };
        // Of several with this name, the last that is of use.
        let is_closest = |at: &usize| self.names[*at] == closest;
        let same_name: Vec<_> = (0..self.names.len()).filter(is_closest).collect();
        let is_of_use = |at: &&usize| self.files[**at].useless().is_none();
        let best = same_name.iter().rfind(is_of_use).or(same_name.last());
        if let Some(&best) = best {
            found.problem = self.files[best].problem(closest.to_string());
            if let LogFile::Log(id) = self.files[best] {
                found.add(id, NameMatch::Best);
            }
            self.told.insert(best);
        }
        for at in same_name {
            if let LogFile::Log(id) = self.files[at] {
                found.add(id, NameMatch::Other);
            }
        }
        let names = LooseName::of_zip(zip);
        let loose = names.iter().filter_map(|name| self.by_name.get(name));
        found.loose = loose.cloned().collect();
        found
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
    /// At first every log that was read is here. Those that a zip has are then
    /// removed.
    Log(LogId, Fate),
}

struct CheckedZip {
    /// See [`CaptureReport::name`].
    name: String,
    /// Where it is, for messages.
    place: String,
    /// `Err` holds the diagnosis of a zip that exists but was not checked.
    zip: Result<ZipReport, Diagnosis>,
    by_name: ByName,
    /// The separate log, once it is chosen.
    log: Option<LogId>,
    /// The `log.json` in the zip. It counts only without a separate log.
    embedded: Embedded,
    inside: Inside,
}

/// The `log.json` in a capture.
#[derive(Default)]
struct Embedded {
    log: Option<LogReport>,
    problem: Option<LogProblem>,
}

/// Why a log is without a zip. The names of zips are for messages.
#[derive(Clone)]
enum Fate {
    Unmatched,
    /// This zip lies beside the log but was not checked.
    Beside(String),
    /// The log matches this zip by name, but another one was chosen.
    NotUsed {
        zip: String,
        why: NotUsed,
    },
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
                Checked::Log(..) => {
                    self.lone_log = true;
                    continue;
                }
            };
            let has_log = zip.log.is_some();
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

/// Runs `visit` on every zip, with those in other zips.
fn each_zip<'a>(items: &'a [Checked], visit: &mut impl FnMut(&'a CheckedZip)) {
    for item in items {
        if let Checked::Zip(zip) = item {
            visit(zip);
            each_zip(&zip.inside.children, visit);
        }
    }
}

/// The logs that state each hash.
#[derive(Default)]
struct LogHashes {
    /// The first log with each hash.
    first: HashMap<String, LogId>,
    /// For each log, the first one with the same hash.
    same: Vec<Option<LogId>>,
}

impl LogHashes {
    fn of(logs: &[SeparateLog]) -> Self {
        let mut hashes = Self::default();
        for (id, log) in logs.iter().enumerate() {
            let first = log
                .hash()
                .map(|hash| *hashes.first.entry(hash).or_insert(id));
            hashes.same.push(first);
        }
        hashes
    }
}

/// Chooses the log of each zip: one with its hash, or else the one with its name.
/// Of several with its hash, one with its name comes first.
fn choose_logs(items: &mut [Checked], hashes: &LogHashes) {
    for item in items {
        let Checked::Zip(zip) = item else {
            continue;
        };
        let first = zip.hash().and_then(|hash| hashes.first.get(hash).copied());
        let with_hash = first.map(|first| {
            let has_hash = |id: &LogId| hashes.same[*id] == Some(first);
            let mut named = zip.by_name.logs.iter().map(|(id, _)| *id);
            // The first of each list, and of those the one that was read first.
            let loose = zip.by_name.loose.iter();
            let loose = loose.filter_map(|ids| ids.iter().copied().find(has_hash));
            named.find(has_hash).or(loose.min()).unwrap_or(first)
        });
        zip.log = with_hash.or(zip.by_name.best());
        choose_logs(&mut zip.inside.children, hashes);
    }
}

struct Run<'p> {
    quick: bool,
    progress: &'p (dyn Fn(u64) + Sync),
    errors: Vec<String>,
    skipped: Vec<String>,
    /// Every separate log that was read. See [`LogId`].
    logs: Vec<SeparateLog>,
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

    /// Decides which log each zip has: one with its hash, or else one with its
    /// name, or else `only_log`, the only log if the user named just one zip and
    /// one log. Then settles what becomes of the logs that no zip has.
    fn pair(&mut self, items: &mut Vec<Checked>, only_log: Option<LogId>) {
        choose_logs(items, &LogHashes::of(&self.logs));

        let mut used = HashSet::new();
        each_zip(items, &mut |zip| used.extend(zip.log));
        if let Some(id) = only_log
            && !used.contains(&id)
            && let Some(Checked::Zip(zip)) = items.iter_mut().find(|i| matches!(i, Checked::Zip(_)))
            && zip.log.is_none()
            && !zip.is_bundle_of_captures()
        {
            zip.log = Some(id);
            used.insert(id);
        }

        let fates = self.fates(items, &used);
        self.settle(items, &used, &fates);
    }

    /// Why the logs that match a zip by hash or name are not used. The flag tells
    /// whether a log that adds nothing is worth no more than a skipped line.
    fn fates(&self, items: &[Checked], used: &HashSet<LogId>) -> HashMap<LogId, (Fate, bool)> {
        let mut zips = HashMap::new();
        let mut named = Vec::new();
        let mut loose = Vec::new();
        each_zip(items, &mut |zip| {
            if let Some(hash) = zip.hash() {
                zips.entry(hash.clone()).or_insert(&zip.place);
            }
            let logs = zip.by_name.logs.iter();
            named.extend(logs.map(|(id, name_match)| (*name_match, *id, zip)));
            loose.extend(zip.by_name.loose.iter().map(|ids| (ids, zip)));
        });
        // The closest match of each log gives the reason.
        named.sort_by_key(|(name_match, id, _)| (*name_match, *id));

        let mut fates = HashMap::new();
        for (id, log) in self.logs.iter().enumerate() {
            if let Some(zip) = log.hash().and_then(|hash| zips.get(&hash)) {
                fates.insert(id, (Fate::HashMatches(zip.to_string()), true));
            }
        }
        for (name_match, id, zip) in named {
            // Only a log with the right hash takes the place of the best match.
            let fate = if name_match == NameMatch::Best && self.logs[id].hash().is_some() {
                (Fate::OtherRun(zip.place.clone()), false)
            } else {
                (zip.not_used(), zip.log.is_some())
            };
            fates.entry(id).or_insert(fate);
        }
        // Zips can share a list. The first one gives the reason for all in it.
        let mut seen = HashSet::new();
        for (ids, zip) in loose {
            if seen.insert(Rc::as_ptr(ids)) {
                for id in ids.iter() {
                    let fate = || (zip.not_used(), false);
                    fates.entry(*id).or_insert_with(fate);
                }
            }
        }
        fates.retain(|id, _| !used.contains(id));
        fates
    }

    /// Removes the logs that a zip has, and lists as skipped those that add
    /// nothing to what is known about a zip. All others stay, with their fate.
    fn settle(
        &mut self,
        items: &mut Vec<Checked>,
        used: &HashSet<LogId>,
        fates: &HashMap<LogId, (Fate, bool)>,
    ) {
        items.retain_mut(|item| {
            let (id, fate) = match item {
                Checked::Log(id, fate) => (*id, fate),
                Checked::Zip(zip) => {
                    self.settle(&mut zip.inside.children, used, fates);
                    return true;
                }
            };
            if used.contains(&id) {
                return false;
            }
            if let Some((reason, can_skip)) = fates.get(&id) {
                *fate = reason.clone();
                let log = &self.logs[id];
                if *can_skip && log.adds_nothing() {
                    let reason = match reason {
                        Fate::HashMatches(zip) => {
                            format!("its hash matches `{zip}`, which was checked with another log")
                        }
                        Fate::NotUsed { zip, why } => {
                            format!("not used for `{zip}`{}", why.text())
                        }
                        _ => return true,
                    };
                    // Even if another log has the same line: every log has one.
                    self.skipped.push(format!("{}: {reason}", log.place));
                    return false;
                }
            }
            true
        });
    }

    fn read_log(&mut self, log: io::Result<impl Read>, name: String, place: String) -> LogFile {
        let report = log.and_then(|log| {
            let mut log = BufReader::with_capacity(LOG_BUFFER, log);
            if log.fill_buf()?.is_empty() {
                return Ok(Err(LogFile::Empty));
            }
            Ok(log::analyze(log, false)?.ok_or(LogFile::Other))
        });
        match report {
            Ok(Ok(report)) => {
                self.logs.push(SeparateLog {
                    name,
                    place,
                    report,
                });
                LogFile::Log(self.logs.len() - 1)
            }
            Ok(Err(useless)) => useless,
            Err(error) => {
                self.error(&place, error);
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
        by_name: ByName,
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
            Err(error) => return self.unreadable(name, place, by_name, &error),
        };
        self.look_inside(zip, contents.as_ref(), name, place, by_name, depth)
    }

    /// Reads the logs and zips in a zip whose integrity was checked. `contents`
    /// is `None` when its directory cannot be read, or when its entries overlap.
    fn look_inside(
        &mut self,
        zip: ZipReport,
        contents: Option<&Contents>,
        name: String,
        place: &str,
        by_name: ByName,
        depth: u32,
    ) -> Checked {
        let embedded = match contents {
            Some(contents) if zip.is_capture && by_name.best().is_none() => {
                self.embedded_log(contents, place)
            }
            _ => Embedded::default(),
        };
        let inside = contents
            .map(|contents| self.check_inside(contents, zip.is_capture, place, depth))
            .unwrap_or_default();
        Checked::Zip(Box::new(CheckedZip {
            name,
            place: place.to_string(),
            zip: Ok(zip),
            by_name,
            log: None,
            embedded,
            inside,
        }))
    }

    /// Reads the `log.json` of a capture.
    fn embedded_log(&mut self, contents: &Contents, place: &str) -> Embedded {
        let name = "log.json";
        let Some(entry) = contents.entries().iter().find(|e| e.name() == name) else {
            return Embedded::default();
        };
        let log = contents.read(entry).and_then(|log| {
            log::analyze(BufReader::with_capacity(LOG_BUFFER, UntilDamage(log)), true)
        });
        match log {
            Ok(log) => Embedded { log, problem: None },
            Err(error) if is_read_failure(&error) => {
                self.error(&format!("{place}/{name}"), error);
                Embedded {
                    log: None,
                    problem: LogFile::Unreadable.problem(name.to_string()),
                }
            }
            // The zip check reports an entry that is damaged or encrypted.
            Err(_) => Embedded::default(),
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

        // The logs by folder, each with its name.
        let mut logs: BTreeMap<&str, BundleLogs> = BTreeMap::new();
        let mut children = Vec::new();
        for member in &members {
            if !has_extension(member.path, "log") {
                continue;
            }
            let (folder, name) = member.split();
            let place = format!("{place}/{}", member.path);
            let log = contents.read(member.entry);
            let file = self.read_log(log, member.entry.name(), place.clone());
            if let LogFile::Log(id) = file {
                children.push((member.path, Checked::Log(id, Fate::Unmatched)));
            }
            let logs = logs.entry(folder).or_default();
            let mut same_name = logs
                .names
                .iter()
                .zip(&logs.files)
                .filter(|(n, _)| *n == name);
            if file.useless().is_none() && same_name.any(|(_, file)| file.useless().is_none()) {
                self.error(
                    &place,
                    "the zip holds several logs with this same name; make sure that you have the right one",
                );
            }
            if let Some(reason) = file.useless() {
                let line = format!("{place}: {reason}");
                logs.useless.push((logs.files.len(), line));
            }
            logs.names.push(name.to_string());
            logs.files.push(file);
        }
        logs.values_mut().for_each(BundleLogs::index);

        for zip in zips {
            let (folder, name) = zip.split();
            let log = logs.get_mut(folder).map(|logs| logs.matches(name));
            let log = log.unwrap_or_default();
            let child = self.check_member(contents, zip, place, log, depth + 1);
            children.push((zip.path, child));
        }
        // A zip without anything to check has logs of other programs.
        if !children.is_empty() {
            for logs in logs.values() {
                let untold = logs
                    .useless
                    .iter()
                    .filter(|(at, _)| !logs.told.contains(at));
                // Even if another log has the same line: every log has one.
                self.skipped.extend(untold.map(|(_, line)| line.clone()));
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
        by_name: ByName,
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
                Ok(Some(src)) => self.check_zip(&src, name, &place, by_name, depth),
                Ok(None) => Checked::unread_zip(
                    name,
                    &place,
                    by_name,
                    Verdict::Fail,
                    "The zip was not checked because the zip around it is damaged at this file.",
                    "Get a new copy of the outer zip and run this check again.",
                ),
                Err(error) => self.unreadable(name, &place, by_name, &error),
            };
        };
        Checked::unread_zip(
            name,
            &place,
            by_name,
            Verdict::Warn,
            &format!(
                "The zip was not checked because it is {obstacle}. To check it, extract it first."
            ),
            "Extract this zip from the outer zip and run this check on it.",
        )
    }

    /// Notes the error, and reports the zip as not checked.
    fn unreadable(
        &mut self,
        name: String,
        place: &str,
        by_name: ByName,
        error: &io::Error,
    ) -> Checked {
        self.error(place, error);
        Checked::unread_zip(
            name,
            place,
            by_name,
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
        by_name: ByName,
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
            by_name,
            log: None,
            embedded: Embedded::default(),
            inside: Inside::default(),
        }))
    }

    fn report(self, left: Left, logs: &[SeparateLog]) -> CaptureReport {
        match self {
            Self::Zip(zip) => zip.report(left, logs),
            Self::Log(id, fate) => lone_log(&logs[id], &fate, left),
        }
    }
}

/// Reports a log that no zip has.
fn lone_log(log: &SeparateLog, fate: &Fate, left: Left) -> CaptureReport {
    let name = match fate {
        Fate::Unmatched => String::new(),
        Fate::Beside(zip)
        | Fate::NotUsed { zip, .. }
        | Fate::HashMatches(zip)
        | Fate::OtherRun(zip) => clean(zip),
    };
    let zip = match fate {
        Fate::Unmatched if left.zip_without_log => ZipOfLog::Unmatched(left.hashes),
        Fate::Unmatched if left.zips > 0 => ZipOfLog::NotChecked {
            one: left.zips == 1,
            hashes: left.hashes,
        },
        Fate::Unmatched => ZipOfLog::Missing,
        Fate::Beside(_) => ZipOfLog::Beside(&name),
        Fate::NotUsed { why, .. } => ZipOfLog::NotUsed(&name, *why),
        Fate::HashMatches(_) => ZipOfLog::HashMatches(&name),
        Fate::OtherRun(_) => ZipOfLog::OtherRun(&name),
    };
    CaptureReport {
        name: log.name.clone(),
        zip: None,
        diagnosis: without_zip(Some(&log.report), zip),
        log: Some(log.report.clone()),
        children: Vec::new(),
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

    /// The fate of a log that matches this zip by name, but was not chosen.
    fn not_used(&self) -> Fate {
        let why = match (&self.zip, self.log) {
            (_, None) => NotUsed::CloserName,
            (Ok(_), Some(_)) => NotUsed::ZipChecked,
            (Err(_), Some(_)) => NotUsed::ZipNotChecked,
        };
        let zip = self.place.clone();
        Fate::NotUsed { zip, why }
    }

    /// Whether this only holds captures. It has no log of its own then.
    fn is_bundle_of_captures(&self) -> bool {
        let is_capture = self.zip.as_ref().is_ok_and(|zip| zip.is_capture);
        !is_capture && Left::over_in(&self.inside.children, false).zips > 0
    }

    fn report(self, left: Left, logs: &[SeparateLog]) -> CaptureReport {
        let is_unmatched = self.log.is_none() && left.lone_log && self.may_be_capture();
        let name = self.name;
        let mut problem = self.by_name.problem;
        let mut log = self.log.map(|id| logs[id].report.clone());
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
            log = self.embedded.log;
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
            .map(|child| child.report(left, logs))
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
            logs: Vec::new(),
        };
        let name = "C.zip".to_string();
        let log = ByName::default();
        let report = run
            .look_inside(zip, contents.as_ref(), name, "C.zip", log, 0)
            .report(Left::default(), &[]);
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
