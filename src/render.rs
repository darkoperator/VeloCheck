//! The color-coded text that analysts read.
//!
//! ANSI codes are always written. The caller strips them when color is off.
//! Everything that comes from a file or its name is cleaned first.

use std::cmp::Reverse;
use std::io::{self, Write};
use std::iter;

use anstyle::{AnsiColor, Style};

use crate::diagnose::RE_COLLECT_COMMAND;
use crate::discover::{CaptureReport, Counts, RunReport};
use crate::log::parse::clean;
use crate::model::{Completion, Finding, LogReport, MAX_EXAMPLES, Severity, Verdict, ZipState};

/// The width of the column of words such as `CRITICAL` and `RESULT`.
const LABEL: usize = 10;

/// Findings about files that the analyst is asked to review.
const LISTED_CODES: [&str; 7] = [
    "overlapping-entries",
    "bad-entry",
    "split-file",
    "duplicate-names",
    "file-not-collected",
    "file-not-parsed",
    "file-not-scanned",
];
/// Most examples shown for one of those, unless `verbose`.
const LISTED_EXAMPLES: usize = 10;

const PLAIN: Style = Style::new();
const BOLD: Style = Style::new().bold();
const DIM: Style = Style::new().dimmed();
const RED: Style = AnsiColor::Red.on_default();
const YELLOW: Style = AnsiColor::Yellow.on_default();
const GREEN: Style = AnsiColor::Green.on_default();
const CYAN: Style = AnsiColor::Cyan.on_default();

/// Writes the report, wrapped to `width` columns. `verbose` also lists harmless
/// messages, and every stored example.
pub fn text(
    report: &RunReport,
    verbose: bool,
    width: usize,
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut printer = Printer {
        out,
        width,
        verbose,
    };
    printer.report(report)
}

struct Printer<'a> {
    out: &'a mut dyn Write,
    width: usize,
    verbose: bool,
}

impl Printer<'_> {
    fn report(&mut self, report: &RunReport) -> io::Result<()> {
        for capture in &report.captures {
            self.capture(capture, 0)?;
            writeln!(self.out)?;
        }
        for error in &report.errors {
            self.line(0, "ERROR", RED, PLAIN, &clean(error))?;
        }
        for skipped in &report.skipped {
            self.line(0, "SKIPPED", YELLOW, PLAIN, &clean(skipped))?;
        }
        if report.captures.is_empty() {
            let nothing = "Nothing to check was found.";
            return self.line(0, "WARNING", YELLOW, PLAIN, nothing);
        }
        if !report.errors.is_empty() || !report.skipped.is_empty() {
            writeln!(self.out)?;
        }
        writeln!(self.out, "{}", summary(report))
    }

    fn capture(&mut self, capture: &CaptureReport, indent: usize) -> io::Result<()> {
        let (word, style) = match capture.diagnosis.verdict {
            Verdict::Pass => ("PASS", GREEN),
            Verdict::Warn => ("WARN", YELLOW),
            Verdict::Fail => ("FAIL", RED),
        };
        let name = clean(&capture.name);
        let details = details(capture);
        writeln!(
            self.out,
            "{:indent$}{style}{word}{style:#}  {name}   {details}",
            ""
        )?;

        let inner = indent + 2;
        let zip = capture.zip.as_ref();
        if let Some(sha256) = zip.and_then(|zip| zip.sha256.as_ref()) {
            // Never wrapped: it is copied into notes.
            writeln!(
                self.out,
                "{:inner$}{:LABEL$}{}",
                "",
                "SHA-256",
                clean(sha256)
            )?;
        }
        self.findings(capture, inner)?;
        self.line(
            inner,
            "RESULT",
            PLAIN,
            PLAIN,
            &clean(&capture.diagnosis.conclusion),
        )?;
        for action in &capture.diagnosis.actions {
            self.line(inner, "ACTION", BOLD, PLAIN, &clean(action))?;
        }
        for child in &capture.children {
            self.capture(child, inner)?;
        }
        Ok(())
    }

    fn findings(&mut self, capture: &CaptureReport, indent: usize) -> io::Result<()> {
        // With each, what it counts, if that is not what its title says.
        let zip = capture.zip.iter().flat_map(|zip| &zip.findings);
        let log = capture.log.iter().flat_map(|log| &log.findings);
        let mut findings: Vec<(&Finding, Option<&str>)> = zip
            .map(|finding| (finding, None))
            .chain(log.map(|finding| (finding, Some("message"))))
            .collect();
        findings.sort_by_key(|(finding, _)| Reverse(finding.severity));
        let (harmless, others): (Vec<_>, Vec<_>) = findings
            .into_iter()
            .partition(|(finding, _)| finding.severity == Severity::Harmless);

        for (finding, counted) in others {
            self.finding(indent, finding, counted)?;
        }
        for fact in capture.log.iter().flat_map(facts) {
            self.line(indent, "INFO", CYAN, PLAIN, &fact)?;
        }
        if self.verbose {
            for (finding, counted) in harmless {
                self.finding(indent, finding, counted)?;
            }
        } else if !harmless.is_empty() {
            let hidden = harmless.iter().map(|(finding, _)| finding.count).sum();
            let messages = plural(hidden, "message");
            writeln!(
                self.out,
                "{:indent$}{DIM}harmless: {messages} hidden (--verbose to show){DIM:#}",
                ""
            )?;
        }
        Ok(())
    }

    /// The title, then its examples. A single example of a message goes on the
    /// title's line if both fit. `counted` names what the count is of.
    fn finding(
        &mut self,
        indent: usize,
        finding: &Finding,
        counted: Option<&str>,
    ) -> io::Result<()> {
        let (label, style, body) = match finding.severity {
            Severity::Critical => ("CRITICAL", RED, PLAIN),
            Severity::Warning => ("WARNING", YELLOW, PLAIN),
            Severity::Info => ("INFO", CYAN, PLAIN),
            Severity::Harmless => ("HARMLESS", DIM, DIM),
        };
        let mut title = clean(&finding.title);
        if finding.count > 1 {
            title += &format!(" (x{})", finding.count);
        }

        let listed = LISTED_CODES.contains(&finding.code);
        let limit = match (self.verbose, listed) {
            (true, _) => MAX_EXAMPLES,
            (false, true) => LISTED_EXAMPLES,
            (false, false) => 1,
        };
        let examples = distinct_examples(finding);
        let shown = &examples[..examples.len().min(limit)];
        match shown {
            [example] if !listed => {
                let example = format!("e.g. {example}");
                let both = format!("{title}   {example}");
                if both.chars().count() <= self.room(indent) {
                    self.line(indent, label, style, body, &both)?;
                } else {
                    self.line(indent, label, style, body, &title)?;
                    self.line(indent, "", PLAIN, body, &example)?;
                }
            }
            _ => {
                self.line(indent, label, style, body, &title)?;
                for example in shown {
                    self.item(indent, body, example)?;
                }
            }
        }

        let more_stored = examples.len() > shown.len();
        if more_stored || finding.examples_dropped {
            let left = finding.count.saturating_sub(shown.len() as u64);
            let mut more = match counted {
                Some(noun) => format!("... and {}", plural(left, &format!("more {noun}"))),
                None => format!("... and {left} more"),
            };
            if more_stored {
                more += &format!(" (--verbose shows up to {MAX_EXAMPLES})");
            }
            self.line(indent, "", PLAIN, body, &more)?;
        }
        Ok(())
    }

    /// Writes one item of a list under a title. Its wrapped lines are indented
    /// further, so that they do not look like more items.
    fn item(&mut self, indent: usize, body: Style, text: &str) -> io::Result<()> {
        const CONTINUED: usize = 2;
        let mut hanging = indent + LABEL;
        for line in wrap(text, self.room(indent + CONTINUED)) {
            writeln!(self.out, "{:hanging$}{body}{line}{body:#}", "")?;
            hanging = indent + LABEL + CONTINUED;
        }
        Ok(())
    }

    /// The columns left for text after the label.
    fn room(&self, indent: usize) -> usize {
        self.width.saturating_sub(indent + LABEL).max(20)
    }

    /// Writes a label and its text, wrapped with a hanging indent.
    fn line(
        &mut self,
        indent: usize,
        label: &str,
        style: Style,
        body: Style,
        text: &str,
    ) -> io::Result<()> {
        let hanging = indent + LABEL;
        let padding = LABEL - label.len();
        let mut lines = wrap(text, self.room(indent)).into_iter();
        let first = lines.next().unwrap_or_default();
        writeln!(
            self.out,
            "{:indent$}{style}{label}{style:#}{:padding$}{body}{first}{body:#}",
            "", ""
        )?;
        for line in lines {
            writeln!(self.out, "{:hanging$}{body}{line}{body:#}", "")?;
        }
        Ok(())
    }
}

/// Breaks text at spaces into lines of at most `width` characters. A longer
/// word gets its own line, and so does the command that users copy, which is
/// never broken.
fn wrap(text: &str, width: usize) -> Vec<String> {
    // Cleaned text holds no NUL, so it can stand for the command's spaces.
    let command = RE_COLLECT_COMMAND.replace(' ', "\0");
    let text = text.replace(RE_COLLECT_COMMAND, &command);
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split(' ') {
        if !line.is_empty() {
            if line.chars().count() + 1 + word.chars().count() > width {
                lines.push(std::mem::take(&mut line));
            } else {
                line.push(' ');
            }
        }
        line.push_str(word);
    }
    lines.push(line);
    lines
        .iter()
        .map(|line| line.trim_end().replace('\0', " "))
        .collect()
}

/// The examples as they are shown: for a file the log names, its path alone if
/// that is certain. Two messages about one file then give one example.
fn distinct_examples(finding: &Finding) -> Vec<String> {
    let mut examples = Vec::new();
    for example in &finding.examples {
        let path = path_in_message(finding.code, example).map(clean);
        // Other examples are distinct already, even if they were cut alike.
        if path.as_ref().is_none_or(|path| !examples.contains(path)) {
            examples.push(path.unwrap_or_else(|| clean(example)));
        }
    }
    examples
}

/// The Windows path in a message such as `Unable to open file C:\a.txt: reason`.
///
/// Gives `None` unless the path's end is certain. No Windows path contains `: `,
/// but others can, so for those the whole message is better.
fn path_in_message<'a>(code: &str, message: &'a str) -> Option<&'a str> {
    let before = match code {
        "file-not-collected" => "Unable to open ",
        "file-not-parsed" => "Unable to open file ",
        "file-not-scanned" => "Failed to open ",
        _ => return None,
    };
    let (_, rest) = message.split_once(before)?;
    let (path, _reason) = rest.split_once(": ")?;
    let is_windows = path.starts_with(r"\\") || path.get(1..3) == Some(r":\");
    // YARA's messages also name how the file was read.
    let path = match path.rsplit_once(" with accessor ") {
        Some((path, accessor)) if !accessor.contains(['\\', ' ']) => path,
        _ => path,
    };
    is_windows.then_some(path)
}

/// What follows the name of a capture.
fn details(capture: &CaptureReport) -> String {
    const UNVERIFIED: &str = "not fully verified";
    let Some(zip) = &capture.zip else {
        return UNVERIFIED.to_string();
    };
    let entries = match zip.entries {
        0 if zip.state == ZipState::Damaged => "no readable entries".to_string(),
        1 => "1 entry".to_string(),
        entries => format!("{entries} entries"),
    };
    let mut details = format!("{}, {entries}", size(zip.size));
    if zip.state == ZipState::Partial {
        details += &format!(", {UNVERIFIED}");
    }
    details
}

/// The settings and times the log states.
fn facts(log: &LogReport) -> impl Iterator<Item = String> {
    let output = log.output_prefix.as_deref().map(clean);
    let temp = log.temp_dir.as_deref().map(clean);
    let folders = match (output, temp) {
        (Some(output), Some(temp)) => Some(format!("Output folder {output}, temp folder {temp}")),
        (Some(output), None) => Some(format!("Output folder {output}")),
        (None, Some(temp)) => Some(format!("Temp folder {temp}")),
        (None, None) => None,
    };
    // Only a finished collection's last entry is its end.
    let end = if log.completion == Completion::Complete {
        "ended"
    } else {
        "last log entry"
    };
    let times = log
        .started
        .as_deref()
        .zip(log.ended.as_deref())
        .map(|(started, ended)| {
            let (started, ended) = (clean(started), clean(ended));
            format!("Collection started {started}, {end} {ended}")
        });
    iter::chain(folders, times)
}

/// Decimal units, as drives are sold.
fn size(bytes: u64) -> String {
    if bytes < 1000 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1000.0;
    for unit in ["KB", "MB", "GB"] {
        // Anything more would round to "1000.0".
        if value < 999.95 {
            return format!("{value:.1} {unit}");
        }
        value /= 1000.0;
    }
    format!("{value:.1} TB")
}

fn plural(count: u64, noun: &str) -> String {
    let s = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{s}")
}

/// The last line: how the captures did, and what was left out.
fn summary(report: &RunReport) -> String {
    let mut counts = Counts::default();
    counts.add(&report.captures);
    let mut summary = format!(
        "{} passed, {} warned, {} failed",
        counts.passed, counts.warned, counts.failed
    );
    if counts.not_captures > 0 {
        summary += &format!(
            ", intact zips that are not captures: {}",
            counts.not_captures
        );
    }
    if !report.errors.is_empty() {
        summary += &format!(", {}", plural(report.errors.len() as u64, "error"));
    }
    if !report.skipped.is_empty() {
        summary += &format!(", {} skipped", report.skipped.len());
    }
    if report.filtered_out > 0 {
        summary += &format!(", {} filtered out", report.filtered_out);
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_breaks_at_spaces_and_keeps_the_command_whole() {
        assert_eq!(wrap("one two  three", 7), ["one two", "three"]);
        assert_eq!(
            wrap("a veryveryverylongword b", 5),
            ["a", "veryveryverylongword", "b"]
        );
        let text = format!("Re-collect: {RE_COLLECT_COMMAND} E: is an example.");
        assert_eq!(
            wrap(&text, 20),
            ["Re-collect:", RE_COLLECT_COMMAND, "E: is an example."]
        );
    }

    #[test]
    fn wrapped_lines_hang_under_the_text() {
        let mut out = Vec::new();
        let mut printer = Printer {
            out: &mut out,
            width: 36,
            verbose: false,
        };
        let text = "alpha bravo charlie delta echo foxtrot golf";
        printer.line(2, "RESULT", PLAIN, PLAIN, text).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "  RESULT    alpha bravo charlie\n            delta echo foxtrot golf\n"
        );
    }

    #[test]
    fn sizes_are_decimal() {
        assert_eq!(size(999), "999 B");
        assert_eq!(size(1_000), "1.0 KB");
        assert_eq!(size(999_999), "1.0 MB");
        assert_eq!(size(1_800_000_000), "1.8 GB");
        assert_eq!(size(2_500_000_000_000), "2.5 TB");
    }
}
