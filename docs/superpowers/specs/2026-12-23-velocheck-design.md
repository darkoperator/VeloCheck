# VeloCheck design

Status: approved 2026-12-23

## Why

Analysts receive Velociraptor offline collections as a zip plus a `.log`. Some
arrive broken. VeloCheck tells an analyst quickly whether a capture is usable,
what went wrong, and what to do next, so nobody analyzes a partial capture
unknowingly or re-collects when a fresh copy would do.

## Goals

- Prove whether a zip is intact.
- Surface log problems that matter, color-coded, with harmless noise collapsed.
- Give a specific recommendation for each problem.

## Non-goals

- Repairing or extracting damaged zips.
- Analyzing the collected evidence.
- Decrypting protected collections.

## Must never happen

- Modifying evidence or writing beside it.
- Reporting a clean pass for something not fully checked.
- Presenting a guess ("disk full") as a fact.
- Client names, hostnames or log excerpts in the repo. Test data is synthetic.

## Approaches

1. **Self-contained program, built-in rules (chosen by Carlos).** One file to
   hand out, same answers for everyone. New rules need a rebuild.
2. Rules in an editable file. Flexible, but copies drift and bad rules mislead.
3. Wrapper around 7z or Velociraptor. Less code, but needs those tools on every
   machine and gives a weaker diagnosis.

## Use

    velocheck <file-or-folder>...   zips, logs, or folders (searched recursively)
      --quick      structure only; result is "not fully verified"
      --verbose    also show harmless messages, and up to 100 examples per finding
      --json       machine-readable output
      --no-color   also honors NO_COLOR and non-terminal output

Exit codes: 0 all passed, 1 warnings or partly verified, 2 any failed,
3 VeloCheck itself could not run or read an input, or a folder that the user
named holds nothing to check.

Folder searches list what they leave out as skipped, with the reason: symbolic
links, unfinished downloads (`*.zip.part`, `*.zip.crdownload`, `*.zip.partial`),
empty logs without a zip, and extracted evidence.

## Zip checks

1. Structure: is the end-of-archive directory present and readable? If not, a
   file that does not start with `PK` is reported as `not-a-zip`. Zip64 must
   work. Captures over 20 GB are normal.
2. SHA-256 of the file against `Container hash` in the external log.
3. Read every entry and verify its CRC and size. Entries that overlap are damage
   (`overlapping-entries`), and then nothing in the zip is read: a tiny file could
   otherwise run for hours. `--quick` makes the same check from the directory
   alone.
4. Expected members: `log.json`, `collection_context.json`, `uploads.json`.
   Older versions lack `client_info.json`, so its absence is not a fault.
5. Encrypted content: check what is possible, report "partly verified".

Everything is streamed. One real `log.json` was 11 GB, so no log or entry is
loaded whole. The hash and entry checks may run in parallel.

Zips inside zips are checked in place when stored uncompressed, as in every
bundle seen so far. A compressed inner zip is reported as "not checked: extract
it and run again", never silently skipped. Zips that are not Velociraptor
captures get integrity checks only.

A name that appears more than once is a warning, because extracting can overwrite
one copy with another. If a copy is damaged, it is reported as a split file.

A protected capture holds an encrypted `data.zip`: with `metadata.json` if a
certificate protects it, or alone if a password does. Only that
`data.zip` is left unchecked, and the zip is "partly verified"; other zips and
logs beside it are checked. If `data.zip` is not encrypted, the zip is an
ordinary bundle.

Extracted captures are not checked, since nothing can be compared with the
collector's hash. Their evidence is listed as skipped, which does not change the
exit code.

## Logs

Three formats:

- text: `[LEVEL] time message`
- JSON lines with `level`, `msg`, `time` (older collectors)
- `log.json` inside the zip

Each zip gets the first of these logs:

1. One whose `Container hash` equals the zip's SHA-256, whatever its name or
   folder. If several do, one with the zip's name.
2. The one with the closest file name in the same folder, ignoring browser
   suffixes like ` (1)`.
3. The only log, if the user named exactly one zip and one log and nothing else.
   A bundle that only holds captures has no log of its own, so it gets none.

The same rules hold inside bundles. Copies of a zip can share a log. No file is
read twice for this.

Every log that was read is a zip's log, a result of its own (at least a warning),
or a skipped line with the reason. Skipping needs a log that adds nothing: it
finished, has no finding above Info, and either has a checked zip's hash, or has
a zip's name and lost to another log. A log that lost to one with the right hash
is only called "from another run" if it states another hash.
A log with the zip's name that lost only says that the zip was "checked with
another log" if the zip was checked.

A `.log` file that is empty or not a Velociraptor log is an error if the user
named it. In a bundle with something to check, it is listed as skipped, unless a
zip already reports it as its own log.

If there is no external log, use the one inside the zip. A log on its own is
still analyzed, and the missing zip is noted. If zips and logs are both left
over, neither says that the other is missing: both say that none in this run
matches by name in the same folder, or by hash, and ask for the same name in one
folder. If some zips could not be read, or in a quick check, they say that hashes
were not compared. If every zip has another log, the log says that it does not
match the zip checked in this run.

Log levels are not trusted, since real failures appear as INFO. Rules match
message text:

| Severity | Color | Examples |
|---|---|---|
| Critical | red | out of space, log stops before completion, panic, memory limit reached |
| Warning | yellow | files that could not be opened, timeouts, corrupt source data |
| Info | cyan | output and temp folders, collection start and end |
| Harmless | dim, counted only | access denied on protected processes, switch to temp-file backing |

Repeated messages are grouped with a count. Findings about files list up to 10 of
them, and other findings show one example. Up to 100 distinct examples are kept
for `--verbose` and `--json`. Severity is always
printed as a word too, so color is never the only signal. Control characters in
log text are stripped before printing, because logs are untrusted input.

An unknown message that looks like an error appears as "unrecognized", so gaps
in the rules stay visible.

A text log counts as complete when it has a `Container hash` line. Formats that
never write one use their own completion message.

## Diagnosis

| Zip | Log | Conclusion | Recommendation |
|---|---|---|---|
| Intact | Complete, hash matches | Pass; if the log has warnings that do not matter here, says how many | None |
| Intact | Hash differs | Warning: log may be from another run, or the zip changed | Confirm the pair; get the original |
| Damaged | Complete, hash differs | Likely damaged after collection; then "Also, the log says ..." for any cause it states | Re-copy from the endpoint and compare hashes before re-collecting. For a stated cause, re-collect if the endpoint's copy has the same hash as this file |
| Damaged files, directory readable; split files or hash matches | Any | Likely a failed write to the output drive during collection | Do not rely on the listed files; re-collect them to a different drive |
| Damaged files, directory readable; not split, no hash to compare | Any | Not known whether during collection or copying | Ask for the `.log` or a fresh copy |
| Damaged | Stops early | Collection interrupted: likely full disk, removed drive or killed process | Re-collect to a drive with more space |
| Damaged | States out of space; no hash to compare, equal hash, or stops early | Disk full (confirmed) | Re-collect with new output and temp folders |
| Not a zip: empty, or does not start with `PK` | Any | The file is empty, or does not look like a zip; not a claim about the disk | Download or copy it again |
| Entries overlap | Any | Damaged, or made to mislead tools; contents not checked | Do not extract it; copy it again, or re-collect if the hash matches |
| Damaged | Missing | Cause unknown | Ask for the `.log`; check the endpoint's free space |
| Intact | Has file errors | Warning: gaps in what was collected | List what is missing |
| Intact | Only the one inside the zip | Pass; says there is no separate `.log`, so the hash could not be compared | None |
| Any | None matches, but the run has leftover logs | As for a missing log, but says that no log in this run matches | Give the zip and its log the same name in one folder, and check again |

For any other damaged zip the first cause that applies leads:

1. Damaged files with a readable directory (their two rows). A log that stops
   early or states a cause is named as well. If the hash differs, the "after
   collection" row applies.
2. The hash differs and the log is complete: damaged after collection. A stated
   cause comes second. A full disk can itself make the hash differ, so the copy
   is only "likely" at fault.
3. A cause the log states: full disk, then memory limit or crash.
4. The hash matches: damaged when it was written.
5. The log stops early: collection interrupted.
6. The log is complete without a hash to compare: likely damaged after
   collection, not confirmed.
7. Otherwise the cause is unknown.

The disk-space recommendation prints:

    Collector.exe -- --tempdir E:\Temp --args OutputPrefix=E:\

and explains that the zip goes to the output folder, so changing only the temp
folder may not help. Drive letters are labeled as examples. If the log shows the
output and temp locations used, those are quoted.

Basis: Velociraptor's `bin/main.go` (everything after `--` is appended to the
built-in arguments), `artifacts collect --help`, and a 2025 collector config.
**Not yet run on Windows; test once before the first release.**

## Testing

- Synthetic zips generated by tests: intact, truncated, bad CRC, encrypted,
  Zip64, nested, hash mismatch.
- Synthetic logs in all three formats, complete and cut off.
- One test per diagnosis row.
- A manual, read-only run against the real captures, comparing with the results
  already established by hand. Nothing from them enters the repo.

## Builder's calls

Crate choices, module layout, progress display, and exact wording. macOS is the
development platform; Windows and Linux builds should also work.
