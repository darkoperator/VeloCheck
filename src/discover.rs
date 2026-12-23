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
const EXTRACTED: &str = "an already extracted capture; the files in it were not checked";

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
/// `progress` receives the number of bytes hashed since its last call.
pub fn run(inputs: &[PathBuf], opts: &Options, progress: &(dyn Fn(u64) + Sync)) -> RunReport {
    let mut run = Run {
        quick: opts.quick,
        progress,
        errors: Vec::new(),
        skipped: Vec::new(),
    };
    let (zips, logs): (Vec<_>, Vec<_>) = Search::new(&mut run)
        .find(inputs)
        .into_iter()
        .partition(|file| file.kind == Kind::Zip);

    let mut disk_logs = DiskLogs::default();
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
                // In a folder search, a zip beside the log was found as well.
                let zip = file
                    .named
                    .then(|| disk_logs.zip_beside(&file, &mut run))
                    .flatten();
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
}

impl<'r, 'p> Search<'r, 'p> {
    fn new(run: &'r mut Run<'p>) -> Self {
        Self {
            run,
            files: HashMap::new(),
            folders: HashSet::new(),
        }
    }

    /// Gives every file once, sorted by path.
    fn find(mut self, inputs: &[PathBuf]) -> Vec<FoundFile> {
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
        files
    }

    fn add(&mut self, path: &Path, kind: Kind, named: bool) -> io::Result<()> {
        let real = path.canonicalize()?;
        self.files
            .entry(real.clone())
            .or_insert_with(|| FoundFile {
                path: path.to_path_buf(),
                real,
                kind,
                named,
            })
            .named |= named;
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
                if is_stub || !self.enter(path) {
                    walk.skip_current_dir();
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
                    self.run.skip(
                        &path.display().to_string(),
                        "a symbolic link; name it to check its target",
                    );
                }
            } else if let Some(kind) = kind
                && entry.file_type().is_file()
                && let Err(error) = self.add(path, kind, false)
            {
                self.run.error(&path.display().to_string(), error);
            }
        }
    }

    /// Whether to search this folder.
    fn enter(&mut self, folder: &Path) -> bool {
        // If this fails, so does listing the folder, which is then reported.
        if let Ok(real) = folder.canonicalize()
            && !self.folders.insert(real)
        {
            return false;
        }
        let is_extracted = folder.join(CAPTURE_MARKER).exists();
        if is_extracted {
            self.run.skip(&folder.display().to_string(), EXTRACTED);
        }
        !is_extracted
    }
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

/// The names of the zips and logs in a folder.
#[derive(Default)]
struct Names {
    zips: Vec<String>,
    logs: Vec<String>,
}

/// Reads logs from disk, each only once.
#[derive(Default)]
struct DiskLogs {
    /// What each log says, by path without symlinks.
    reports: HashMap<PathBuf, LogFile>,
    folders: HashMap<PathBuf, Names>,
    /// Logs that belong to a zip, as paths without symlinks.
    paired: HashSet<PathBuf>,
}

impl DiskLogs {
    /// The log that belongs to the zip.
    fn beside(&mut self, zip: &FoundFile, run: &mut Run) -> Option<LogReport> {
        for path in zip.locations() {
            let names = self.names_beside(path, run);
            let Some(name) = pick_log(&file_name(path), &names.logs) else {
                continue;
            };
            let log = path.with_file_name(name);
            let real = log.canonicalize().unwrap_or_else(|_| log.clone());
            if let LogFile::Log(report) = self.read(&log, &real, run) {
                self.paired.insert(real);
                return Some(*report);
            }
        }
        None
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
        let folder = match path.parent() {
            Some(parent) if parent != Path::new("") => parent,
            _ => Path::new("."),
        };
        self.folders
            .entry(folder.to_path_buf())
            .or_insert_with(|| list_names(folder, run))
    }

    fn read(&mut self, path: &Path, real: &Path, run: &mut Run) -> LogFile {
        self.reports
            .entry(real.to_path_buf())
            .or_insert_with(|| run.read_log(File::open(path), &path.display().to_string()))
            .clone()
    }
}

fn list_names(folder: &Path, run: &mut Run) -> Names {
    let mut names = Names::default();
    let listed = fs::read_dir(folder).and_then(|entries| {
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let list = if has_extension(&name, "zip") {
                &mut names.zips
            } else if has_extension(&name, "log") {
                &mut names.logs
            } else {
                continue;
            };
            if !is_macos_stub(&name) && entry.file_type()?.is_file() {
                list.push(name);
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

/// What a zip that is not a capture holds.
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
        self.skipped.push(format!("{place}: {reason}"));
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
        log: Option<LogReport>,
        depth: u32,
    ) -> CaptureReport {
        let checked = zipcheck::check(src, self.quick, self.progress)
            .and_then(|zip| Ok((zip, Contents::open(src)?)));
        let (zip, contents) = match checked {
            Ok(checked) => checked,
            Err(error) => return self.unreadable(name, place, log, &error),
        };
        let log = log.or_else(|| self.embedded_log(contents.as_ref()?, place));
        let Inside {
            children,
            holds_extracted,
        } = match &contents {
            Some(contents) if !zip.is_capture => self.check_inside(contents, place, depth),
            _ => Inside::default(),
        };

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
        if let Some(worst) = worst(&children) {
            diagnosis.verdict = diagnosis.verdict.max(worst);
            let mut counts = Counts::default();
            counts.add(&children);
            diagnosis.conclusion += &counts.sentence();
        }
        if holds_extracted {
            diagnosis.verdict = diagnosis.verdict.max(Verdict::Warn);
            diagnosis.actions.push(GET_ORIGINAL.to_string());
            if plain && children.is_empty() {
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
    fn embedded_log(&mut self, contents: &Contents, place: &str) -> Option<LogReport> {
        let entry = contents.entries().iter().find(|e| e.name() == "log.json")?;
        let report = contents.read(entry).and_then(|log| {
            log::analyze(BufReader::with_capacity(LOG_BUFFER, UntilDamage(log)), true)
        });
        match report {
            Ok(report) => report,
            Err(error) => {
                // The zip check reports an entry that is damaged or encrypted.
                if is_read_failure(&error) {
                    self.error(&format!("{place}/log.json"), error);
                }
                None
            }
        }
    }

    /// Checks the zips and lone logs in a zip that is not a capture. If it has
    /// any, it is a bundle.
    fn check_inside(&mut self, contents: &Contents, place: &str, depth: u32) -> Inside {
        let paths: Vec<String> = contents
            .entries()
            .iter()
            .map(|entry| entry.name().replace('\\', "/"))
            .collect();
        let extracted: BTreeSet<&str> = paths
            .iter()
            .filter_map(|path| path.strip_suffix(CAPTURE_MARKER)?.strip_suffix('/'))
            .collect();
        let is_evidence = |path: &str| {
            path.match_indices('/')
                .any(|(end, _)| extracted.contains(&path[..end]))
        };
        for folder in extracted.iter().filter(|folder| !is_evidence(folder)) {
            self.skip(&format!("{place}/{folder}"), EXTRACTED);
        }

        let mut members: Vec<Member> = contents
            .entries()
            .iter()
            .zip(&paths)
            .map(|(entry, path)| Member { entry, path })
            .filter(|member| !member.path.split('/').any(is_macos_stub))
            .filter(|member| !is_evidence(member.path))
            .collect();
        members.sort_by_key(|member| member.path);
        let zips: Vec<&Member> = members
            .iter()
            .filter(|member| has_extension(member.path, "zip"))
            .collect();

        // The Velociraptor logs, by folder.
        let mut names: HashMap<&str, Vec<String>> = HashMap::new();
        let mut logs: HashMap<&str, LogReport> = HashMap::new();
        for member in &members {
            if !has_extension(member.path, "log") {
                continue;
            }
            let (folder, name) = member.split();
            names.entry(folder).or_default().push(name.to_string());
            let log_place = format!("{place}/{}", member.path);
            let log = contents.read(member.entry);
            if let LogFile::Log(report) = self.read_log(log, &log_place) {
                logs.insert(member.path, *report);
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
                    log.clone()
                });
            let child = self.check_member(contents, zip, place, log, depth + 1);
            children.push((zip.path, child));
        }
        for member in &members {
            if !paired.contains(member.path)
                && let Some(log) = logs.remove(member.path)
            {
                children.push((member.path, lone_log(member.entry.name(), log, None)));
            }
        }
        children.sort_by_key(|(path, _)| *path);
        Inside {
            children: children.into_iter().map(|(_, child)| child).collect(),
            holds_extracted: !extracted.is_empty(),
        }
    }

    /// Checks a zip inside a zip where it lies, if that is possible.
    fn check_member(
        &mut self,
        contents: &Contents,
        member: &Member,
        place: &str,
        log: Option<LogReport>,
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
        log: Option<LogReport>,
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
    log: Option<LogReport>,
    verdict: Verdict,
    conclusion: &str,
    action: &str,
) -> CaptureReport {
    CaptureReport {
        name,
        zip: None,
        log,
        diagnosis: Diagnosis {
            verdict,
            conclusion: conclusion.to_string(),
            actions: vec![action.to_string()],
        },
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
    /// Counts what is in nested bundles, not the bundles. The exception is a
    /// bundle that did worse than its contents: it may have lost captures.
    fn add(&mut self, children: &[CaptureReport]) {
        for child in children {
            self.add(&child.children);
            let verdict = child.diagnosis.verdict;
            if worst(&child.children).is_some_and(|worst| verdict <= worst) {
                continue;
            }
            let is_capture = child.zip.as_ref().is_none_or(|zip| zip.is_capture);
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
