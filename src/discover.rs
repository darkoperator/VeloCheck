//! Finds zips and logs, pairs them, looks inside bundles, and reports on each.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

use serde::Serialize;
use walkdir::WalkDir;

use crate::diagnose::{diagnose, without_zip};
use crate::log::{self, parse::clean};
use crate::model::{Diagnosis, LogReport, Verdict, ZipReport, ZipState};
use crate::source::{Source, is_read_failure};
use crate::zipcheck::{self, Contents, Entry};

/// How many zips deep to look inside a zip.
const MAX_NESTING: u32 = 4;
const LOG_BUFFER: usize = 1 << 20;
/// The file that marks a folder as the contents of a capture.
const CAPTURE_MARKER: &str = "collection_context.json";
const HOLDS_EXTRACTED: &str = "holds an extracted capture whose log was not checked.";
const GET_ORIGINAL: &str = "Ask for the original capture zip and its `.log`. Copies of an extracted capture cannot be checked against the collector's hash.";
/// The subfolders of a capture that hold what was collected.
const EVIDENCE_FOLDERS: [&str; 2] = ["uploads", "results"];
const EVIDENCE: &str = "evidence of an extracted capture; the files in it were not checked";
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
    let (zips, logs): (Vec<_>, Vec<_>) = files.into_iter().partition(|file| file.kind == Kind::Zip);

    let mut disk_logs = DiskLogs {
        named,
        ..DiskLogs::default()
    };
    let mut captures = Vec::new();
    for zip in zips {
        let log = disk_logs.beside(&zip, &mut run);
        let name = zip.path.display().to_string();
        let capture = match Source::file(&zip.path) {
            Ok(src) => run.check_zip(&src, name.clone(), &name, log, 0),
            Err(error) => run.unreadable(name.clone(), &name, log, &error),
        };
        captures.push((zip.path, capture));
    }
    for file in logs {
        if disk_logs.paired.contains(&file.real) {
            continue;
        }
        let name = file.path.display().to_string();
        match disk_logs.read(&file.path, &file.real, &mut run) {
            LogFile::Log(log) => {
                let zip = disk_logs.zip_beside(&file, &mut run);
                captures.push((file.path, lone_log(name, *log, zip.as_deref())));
            }
            LogFile::Other if file.named => {
                let reason = if has_extension(&name, "log") {
                    "this is not a Velociraptor log"
                } else {
                    "this is neither a zip nor a Velociraptor log"
                };
                run.error(&name, reason);
            }
            LogFile::Other | LogFile::Unreadable => {}
        }
    }
    captures.sort_by(|(a, _), (b, _)| a.cmp(b));
    RunReport {
        captures: captures.into_iter().map(|(_, capture)| capture).collect(),
        errors: run.errors,
        skipped: run.skipped,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Zip,
    Log,
}

struct FoundFile {
    /// As given or found.
    path: PathBuf,
    /// Without symlinks, to recognize a file that is reached twice.
    real: PathBuf,
    kind: Kind,
    /// Whether the user named this file, rather than a folder it is in.
    named: bool,
}

impl FoundFile {
    /// Where to look for files beside this one: for a symlink, its target's
    /// folder counts too.
    fn locations(&self) -> impl Iterator<Item = &Path> {
        let target = self.path.is_symlink().then_some(&*self.real);
        [&*self.path].into_iter().chain(target)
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
}

impl<'r, 'p> Search<'r, 'p> {
    fn new(run: &'r mut Run<'p>) -> Self {
        Self {
            run,
            files: HashMap::new(),
            folders: HashSet::new(),
            named: HashSet::new(),
        }
    }

    /// Gives every file once, sorted by path, and `named`.
    fn find(mut self, inputs: &[PathBuf]) -> (Vec<FoundFile>, HashSet<PathBuf>) {
        for input in inputs {
            let added = match fs::metadata(input) {
                Ok(metadata) if metadata.is_dir() => {
                    self.search(input);
                    Ok(())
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
        let mut files: Vec<_> = self.files.into_values().collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        (files, self.named)
    }

    fn add(&mut self, path: &Path, kind: Kind, named: bool) -> io::Result<()> {
        let real = path.canonicalize()?;
        if named {
            self.named.insert(entry_path(path)?);
        }
        let file = self.files.entry(real.clone()).or_insert_with(|| FoundFile {
            path: path.to_path_buf(),
            real,
            kind,
            named,
        });
        file.named |= named;
        // A symlink can give a zip the name of a log.
        if kind == Kind::Zip && file.kind == Kind::Log {
            file.kind = kind;
            file.path = path.to_path_buf();
        }
        Ok(())
    }

    fn search(&mut self, folder: &Path) {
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
                let is_known = self.folders.contains(&real);
                if is_evidence && !is_known {
                    self.run.skip(&path.display().to_string(), EVIDENCE);
                }
                if is_stub || is_evidence || is_known {
                    walk.skip_current_dir();
                } else {
                    self.folders.insert(real);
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
                }
            } else if let Some(kind) = kind
                && entry.file_type().is_file()
                && let Err(error) = self.add(path, kind, false)
            {
                self.run.error(&path.display().to_string(), error);
            }
        }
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
    /// Not a Velociraptor log.
    Other,
    /// Already reported as an error.
    Unreadable,
}

impl LogFile {
    fn for_zip(self, name: String) -> ZipLog {
        match self {
            Self::Log(report) => ZipLog {
                report: Some(*report),
                problem: None,
            },
            Self::Other => ZipLog::default(),
            Self::Unreadable => ZipLog {
                report: None,
                problem: Some(LogProblem::Unreadable(name)),
            },
        }
    }
}

/// The names of the zips and logs in a folder.
#[derive(Default)]
struct Names {
    zips: Vec<String>,
    /// Logs that may be read: not symlinks, unless the user named them.
    logs: Vec<String>,
    /// The other logs.
    unfollowed: Vec<String>,
}

/// The log that belongs to a zip.
#[derive(Default)]
struct ZipLog {
    report: Option<LogReport>,
    /// Why a log that was found gave no report.
    problem: Option<LogProblem>,
}

/// Holds the log's name.
enum LogProblem {
    Unreadable(String),
    NotFollowed(String),
}

impl LogProblem {
    /// Makes the diagnosis at least a warning that says what is wrong.
    fn add_to(&self, diagnosis: &mut Diagnosis) {
        let (sentence, action) = match self {
            Self::Unreadable(name) => {
                let name = clean(name);
                (
                    format!(" Its log `{name}` could not be read."),
                    format!("Get a readable copy of `{name}` and run this check again."),
                )
            }
            Self::NotFollowed(name) => {
                let name = clean(name);
                (
                    format!(" Its log `{name}` is a symbolic link, which was not followed."),
                    format!("Run this check again and name both the zip and `{name}`."),
                )
            }
        };
        diagnosis.verdict = diagnosis.verdict.max(Verdict::Warn);
        diagnosis.conclusion += &sentence;
        diagnosis.actions.push(action);
    }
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
}

impl DiskLogs {
    /// The log that belongs to the zip.
    fn beside(&mut self, zip: &FoundFile, run: &mut Run) -> ZipLog {
        let mut problem = None;
        for path in zip.locations() {
            let names = self.names_beside(path, run);
            let zip_name = file_name(path);
            let log = pick_log(&zip_name, &names.logs).map(|name| path.with_file_name(name));
            if let Some(name) = pick_log(&zip_name, &names.unfollowed) {
                let link = path.with_file_name(name);
                run.skip(&link.display().to_string(), SYMLINK);
                problem = Some(LogProblem::NotFollowed(name.to_string()));
            }
            let Some(log) = log else {
                continue;
            };
            let real = log.canonicalize().unwrap_or_else(|_| log.clone());
            let file = self.read(&log, &real, run);
            if !matches!(file, LogFile::Other) {
                self.paired.insert(real);
                return file.for_zip(file_name(&log));
            }
        }
        ZipLog {
            report: None,
            problem,
        }
    }

    /// The name of a zip that the log belongs to.
    fn zip_beside(&mut self, log: &FoundFile, run: &mut Run) -> Option<String> {
        log.locations().find_map(|path| {
            let log = [file_name(path)];
            let names = self.names_beside(path, run);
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
            } else if is_link && !entry_path(&entry.path()).is_ok_and(|path| named.contains(&path))
            {
                names.unfollowed.push(name);
            } else {
                names.logs.push(name);
            }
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
    children: Vec<CaptureReport>,
    /// Whether it also holds the folder of an extracted capture.
    holds_extracted: bool,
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

    fn read_log(&mut self, log: io::Result<impl Read>, place: &str) -> LogFile {
        let report =
            log.and_then(|log| log::analyze(BufReader::with_capacity(LOG_BUFFER, log), false));
        match report {
            Ok(Some(report)) => LogFile::Log(Box::new(report)),
            Ok(None) => LogFile::Other,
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
    ) -> CaptureReport {
        let checked = zipcheck::check(src, self.quick, self.progress)
            .and_then(|zip| Ok((zip, Contents::open(src)?)));
        let (zip, contents) = match checked {
            Ok(checked) => checked,
            Err(error) => return self.unreadable(name, place, log, &error),
        };
        self.report_zip(zip, contents.as_ref(), name, place, log, depth)
    }

    /// Reports on a zip whose integrity was checked. `contents` is `None` when
    /// its directory cannot be read.
    fn report_zip(
        &mut self,
        zip: ZipReport,
        contents: Option<&Contents>,
        name: String,
        place: &str,
        log: ZipLog,
        depth: u32,
    ) -> CaptureReport {
        let ZipLog {
            report: mut log,
            mut problem,
        } = log;
        if let Some(contents) = contents
            && zip.is_capture
            && log.is_none()
        {
            let embedded = self.embedded_log(contents, place);
            log = embedded.report;
            problem = problem.or(embedded.problem);
        }
        let Inside {
            children,
            holds_extracted,
        } = contents
            .map(|contents| self.check_inside(contents, zip.is_capture, place, depth))
            .unwrap_or_default();

        let mut diagnosis = diagnose(Some(&zip), log.as_ref());
        // Without a directory, nobody can tell whether it is a capture.
        let plain = zip.state == ZipState::Intact && !zip.is_capture && log.is_none();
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

    /// Reads the `log.json` of a capture.
    fn embedded_log(&mut self, contents: &Contents, place: &str) -> ZipLog {
        let name = "log.json";
        let Some(entry) = contents.entries().iter().find(|e| e.name() == name) else {
            return ZipLog::default();
        };
        let report = contents.read(entry).and_then(|log| {
            log::analyze(BufReader::with_capacity(LOG_BUFFER, UntilDamage(log)), true)
        });
        match report {
            Ok(report) => ZipLog {
                report,
                problem: None,
            },
            Err(error) if is_read_failure(&error) => {
                self.error(&format!("{place}/{name}"), error);
                LogFile::Unreadable.for_zip(name.to_string())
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
        if is_capture && !extracted.contains("") {
            // An encrypted capture, whose `data.zip` is the capture itself.
            return Inside::default();
        }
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
        let holds_extracted = extracted
            .iter()
            .any(|folder| !folder.is_empty() && evidence_folder(folder).is_none());

        let mut members: Vec<Member> = contents
            .entries()
            .iter()
            .zip(&paths)
            .map(|(entry, path)| Member { entry, path })
            .filter(|member| !member.path.split('/').any(is_macos_stub))
            .filter(|member| evidence_folder(member.path).is_none())
            .collect();
        members.sort_by_key(|member| member.path);
        let zips: Vec<&Member> = members
            .iter()
            .filter(|member| has_extension(member.path, "zip"))
            .collect();

        // The Velociraptor logs, by folder.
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
            if !matches!(file, LogFile::Other) && logs.insert(member.path, file).is_some() {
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
                    log.clone().for_zip(file_name(Path::new(path)))
                })
                .unwrap_or_default();
            let child = self.check_member(contents, zip, place, log, depth + 1);
            children.push((zip.path, child));
        }
        for member in &members {
            if !paired.contains(member.path)
                && let Some(LogFile::Log(log)) = logs.remove(member.path)
            {
                children.push((member.path, lone_log(member.entry.name(), *log, None)));
            }
        }
        children.sort_by_key(|(path, _)| *path);
        for folder in evidence {
            // Every capture has its own evidence. That is only worth a line when
            // the zip turns out to hold other things to check.
            if folder.contains('/') || !children.is_empty() {
                self.skip(&format!("{place}/{folder}"), EVIDENCE);
            }
        }
        Inside {
            children: children.into_iter().map(|(_, child)| child).collect(),
            holds_extracted,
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
    ) -> CaptureReport {
        let name = member.entry.name();
        let obstacle = if member.entry.is_encrypted() {
            "encrypted inside another zip"
        } else if !member.entry.is_stored() {
            "compressed inside another zip"
        } else if depth > MAX_NESTING {
            "inside too many other zips"
        } else {
            let place = format!("{place}/{}", member.path);
            return match contents.raw(member.entry) {
                Ok(Some(src)) => self.check_zip(&src, name, &place, log, depth),
                Ok(None) => unchecked(
                    name,
                    log,
                    Verdict::Fail,
                    "The zip was not checked because the zip around it is damaged at this file.",
                    "Get a new copy of the outer zip and run this check again.",
                ),
                Err(error) => self.unreadable(name, &place, log, &error),
            };
        };
        unchecked(
            name,
            log,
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
        log: ZipLog,
        error: &io::Error,
    ) -> CaptureReport {
        self.error(place, error);
        unchecked(
            name,
            log,
            Verdict::Warn,
            "The zip was not checked because it could not be read.",
            "Make sure that the file can be read and run this check again.",
        )
    }
}

/// Reports a log without its zip. `beside` names a zip that lies beside the log
/// but was not checked.
fn lone_log(name: String, log: LogReport, beside: Option<&str>) -> CaptureReport {
    CaptureReport {
        name,
        zip: None,
        diagnosis: without_zip(Some(&log), beside.map(clean).as_deref()),
        log: Some(log),
        children: Vec::new(),
    }
}

/// The report of a zip that exists but was not checked.
fn unchecked(
    name: String,
    log: ZipLog,
    verdict: Verdict,
    conclusion: &str,
    action: &str,
) -> CaptureReport {
    let mut diagnosis = Diagnosis {
        verdict,
        conclusion: conclusion.to_string(),
        actions: vec![action.to_string()],
    };
    if let Some(problem) = &log.problem {
        problem.add_to(&mut diagnosis);
    }
    CaptureReport {
        name,
        zip: None,
        log: log.report,
        diagnosis,
        children: Vec::new(),
    }
}

fn worst(children: &[CaptureReport]) -> Option<Verdict> {
    children.iter().map(|child| child.diagnosis.verdict).max()
}

/// How the captures in a bundle did.
#[derive(Default)]
struct Counts {
    passed: u64,
    warned: u64,
    failed: u64,
    not_captures: u64,
}

impl Counts {
    /// Counts what is in nested bundles, not the bundles. The exceptions are a
    /// bundle that did worse than its contents, as it may have lost captures,
    /// and one that is also a capture.
    fn add(&mut self, children: &[CaptureReport]) {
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
        let report = run.report_zip(zip, contents.as_ref(), name, "C.zip", log, 0);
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
