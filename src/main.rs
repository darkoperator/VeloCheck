//! Command line for VeloCheck.

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anstream::{AutoStream, ColorChoice};
use clap::Parser;
use indicatif::{ProgressBar, ProgressStyle};
use velocheck::discover::{self, Options, RunReport};
use velocheck::filter::Wildcard;
use velocheck::log::parse::clean;
use velocheck::model::Verdict;
use velocheck::render;

/// The columns to use when the output is not a terminal.
const DEFAULT_WIDTH: usize = 100;
/// The exit code when something could not be run or read.
const COULD_NOT_CHECK: u8 = 3;

/// Checks Velociraptor capture zips and their logs. Nothing is changed.
#[derive(Parser)]
#[command(
    version,
    after_help = "Exit code: 0 all passed, 1 warnings or partly verified, 2 any failed, \
                  3 could not run or read an input."
)]
struct Args {
    /// Capture zips, logs, or folders to search for them
    #[arg(required = true, value_name = "file-or-folder")]
    paths: Vec<PathBuf>,
    /// In folders, check only files whose name matches, such as "*HOST01*".
    /// `*` is any text and `?` any one character. Use quotes. Can be repeated
    #[arg(long = "filter", value_name = "pattern")]
    filters: Vec<Wildcard>,
    /// Check only the structure of each zip; the result is not fully verified
    #[arg(long)]
    quick: bool,
    /// Also show harmless messages, and up to 100 examples of each finding
    #[arg(long)]
    verbose: bool,
    /// Print machine-readable JSON
    #[arg(long)]
    json: bool,
    /// Do not color the output (NO_COLOR and redirected output do the same)
    #[arg(long)]
    no_color: bool,
}

fn main() -> ExitCode {
    let args = match Args::try_parse() {
        Ok(args) => args,
        // Nothing can be done if these cannot be printed.
        Err(error) if error.use_stderr() => {
            // The message repeats the arguments, which may be hostile file names.
            for line in error.to_string().lines() {
                let _ = writeln!(io::stderr(), "{}", clean(line));
            }
            return ExitCode::from(COULD_NOT_CHECK);
        }
        Err(help_or_version) => {
            let _ = help_or_version.print();
            return ExitCode::SUCCESS;
        }
    };

    let bar = progress_bar(args.json);
    let options = Options {
        quick: args.quick,
        filters: args.filters.clone(),
    };
    let report = discover::run(&args.paths, &options, &|bytes| bar.inc(bytes));
    bar.finish_and_clear();

    match write_report(&report, &args) {
        // A closed pipe means that the reader has seen enough.
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => {
            let _ = writeln!(io::stderr(), "ERROR: could not write the report: {error}");
            ExitCode::from(COULD_NOT_CHECK)
        }
        _ => ExitCode::from(exit_code(&report)),
    }
}

/// Shows how much has been read, on a terminal. There is no percentage because
/// nested zips are read more than once.
fn progress_bar(json: bool) -> ProgressBar {
    if json || !io::stderr().is_terminal() {
        return ProgressBar::hidden();
    }
    let style = ProgressStyle::with_template(
        "{spinner} Checking: {decimal_bytes} read ({decimal_bytes_per_sec})",
    );
    let bar = ProgressBar::new_spinner().with_style(style.expect("the template is valid"));
    bar.enable_steady_tick(Duration::from_millis(100));
    bar
}

fn write_report(report: &RunReport, args: &Args) -> io::Result<()> {
    if args.json {
        let mut out = io::stdout().lock();
        writeln!(out, "{}", json(report)?)?;
        if report.captures.is_empty() {
            writeln!(io::stderr(), "Nothing to check was found.")?;
        }
        return out.flush();
    }
    let choice = if args.no_color {
        ColorChoice::Never
    } else {
        ColorChoice::Auto
    };
    let mut out = AutoStream::new(io::stdout(), choice);
    let width = console::Term::stdout()
        .size_checked()
        .map_or(DEFAULT_WIDTH, |(_, columns)| columns.into());
    render::text(report, args.verbose, width, &mut out)?;
    out.flush()
}

/// JSON escapes ESC and the other ASCII controls, but not DEL or the C1
/// controls, which some terminals obey. They can only be inside strings.
fn json(report: &RunReport) -> serde_json::Result<String> {
    let json = serde_json::to_string_pretty(report)?;
    Ok(json
        .chars()
        .map(|c| match c {
            '\u{7f}'..='\u{9f}' => format!("\\u{:04x}", u32::from(c)),
            c => c.to_string(),
        })
        .collect())
}

fn exit_code(report: &RunReport) -> u8 {
    if !report.errors.is_empty() || report.captures.is_empty() {
        return COULD_NOT_CHECK;
    }
    match report.captures.iter().map(|c| c.diagnosis.verdict).max() {
        Some(Verdict::Fail) => 2,
        Some(Verdict::Warn) => 1,
        _ => 0,
    }
}
