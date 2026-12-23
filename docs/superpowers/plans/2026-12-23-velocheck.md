# VeloCheck Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A read-only Rust CLI that says whether a Velociraptor capture is intact, what went wrong, and what to do next.

**Architecture:** A library with four independent parts (log analysis, zip checks, diagnosis, discovery) and a thin CLI that renders the result. Zips are read through a `Source`, a byte range of a file, so a stored zip inside another zip is checked in place by the same code. Diagnosis is a pure function of the zip and log reports.

**Tech Stack:** Rust 2024 edition; `zip` 9 (no default features; `deflate-flate2-zlib-rs`, `deflate64`), `sha2`, `clap` (derive), `serde`, `serde_json`, `regex`, `anstyle`, `anstream`, `indicatif`, `walkdir`, `anyhow`. Dev: `tempfile`, `assert_cmd`, `zip` with `aes-crypto`.

**Spec:** `docs/superpowers/specs/2026-12-23-velocheck-design.md`

## Global Constraints

- Never modify evidence or write beside it. Open inputs read-only; no temp extraction.
- Never report a clean pass for something not fully checked.
- "Disk full" is stated as fact only when the log says so; otherwise "likely".
- No client names, hostnames or real log excerpts in the repo. Synthetic data only.
- Stream everything: no log or entry loaded whole. Cap a log line at 1 MiB and message groups at 1,000.
- Exit codes: 0 all passed, 1 warnings or partly verified, 2 any failed, 3 could not run or read an input. Highest wins.
- Severity is always printed as a word as well as a color.
- Commits end with `Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>`.

## Review Focus

1. A truncated capture that contains a collected `.zip`: the inner zip's end record must not be mistaken for the capture's own, giving a false pass. (Task 3)
2. Two entries with the same name: the zip crate keeps one, so the other goes unchecked. Must be "partly verified". (Task 3)
3. Zips collected as evidence, and macOS `._name.zip` stubs in bundles: must not be reported as broken captures. (Task 5)
4. Ordinary paths containing "error" or "fail" (`ERRORLOG`): must not be flagged. (Task 2)
5. Pointing it at a Downloads folder full of unrelated `.log` files, or one unreadable file: ignore the first, report the second, finish the rest. (Task 5)

## Files

| File | Responsibility |
|---|---|
| `src/model.rs` | Shared types |
| `src/log/mod.rs`, `parse.rs`, `rules.rs` | Log analysis; three formats; message rules and grouping |
| `src/source.rs` | Byte-range reader |
| `src/zipcheck.rs` | Structure, hash, entry checks |
| `src/diagnose.rs` | Zip + log to verdict and advice |
| `src/discover.rs` | Find inputs, pair logs, descend into bundles |
| `src/render.rs`, `src/main.rs` | Output, flags, exit code |
| `tests/common/mod.rs` | Synthetic zip and log builders |

---

### Task 1: Log parsing

**Files:** Create `Cargo.toml`, `src/lib.rs`, `src/model.rs`, `src/log/mod.rs`, `src/log/parse.rs`; Test `tests/log_parse.rs`

**Interfaces (produces, in `model.rs`; all derive `Serialize`, `Debug`, `Clone`):**

```rust
#[derive(PartialEq, Eq, PartialOrd, Ord, Copy)]
pub enum Severity { Harmless, Info, Warning, Critical }
pub struct Finding { pub severity: Severity, pub code: &'static str, pub title: String,
                     pub count: u64, pub example: Option<String> }
pub enum LogFormat { Text, JsonLines, Embedded }
pub enum Completion { Complete, StoppedEarly, Unknown }
pub struct LogReport { pub format: LogFormat, pub completion: Completion,
    pub container_hash: Option<String>, pub output_prefix: Option<String>,
    pub temp_dir: Option<String>, pub started: Option<String>, pub ended: Option<String>,
    pub last_message: Option<String>, pub lines: u64, pub out_of_space: bool,
    pub findings: Vec<Finding> }
```

`log::analyze(reader: impl BufRead, embedded: bool) -> io::Result<Option<LogReport>>`; `None` means not a Velociraptor log, judged on the first 50 non-empty lines.
`log::parse::clean(&str) -> String` strips `<green>`/`</>` markup and control and bidi characters.

- [ ] **Step 1: Write failing tests** with synthetic lines (host `HOST01`):
  - `text_complete`: lines ending in `[INFO] 2026-01-01T00:05:00Z Container hash <64 hex>` give `Text`, `Complete`, that hash, `started` and `ended`.
  - `text_cut_off`: last line `Collecting file C:\Windows\a into /uploads/a (10 bytes)` gives `StoppedEarly`.
  - `text_facts`: `Output Prefix : D:` gives `output_prefix == Some("D:")`; `VQL will switch to tempfile backing on C:\T\VQL_x_.jsonl123` gives `temp_dir == Some("C:\\T")`.
  - `json_complete`: `{"level":"info","msg":"Collection completed in 229 Seconds","time":"..."}` gives `JsonLines`, `Complete`; without that message, `StoppedEarly`.
  - `embedded_is_unknown`: `{"level":"DEFAULT","message":"..."}` with `embedded = true` gives `Embedded`, `Unknown`.
  - `unrelated_log_is_none`; `invalid_utf8_and_blank_messages_ok`; `line_over_1mib_is_capped`.
  - `clean_strips_escapes`: `clean("\x1b[31m<red>Bad</>\u{202e}")` contains no ESC, tag or U+202E.
- [ ] **Step 2:** `cargo test --test log_parse`; expect compile failure.
- [ ] **Step 3: Implement.** Read bytes with a capped `read_until`, then lossy UTF-8. JSON message key is `msg` or `message`.
- [ ] **Step 4:** Same command; expect PASS.
- [ ] **Step 5:** Commit `feat: parse Velociraptor logs`.

### Task 2: Log rules

**Files:** Create `src/log/rules.rs`; Modify `src/log/mod.rs`; Test `tests/log_rules.rs`

**Interfaces:** Produces `rules::classify(message: &str) -> Option<(Severity, &'static str, &'static str)>` (severity, code, title); `None` for ordinary progress. `analyze` fills `findings`, worst first, grouped by code for known rules and by normalized text (paths and digits replaced) for `unrecognized`.

Rules, in order, matched case-insensitively on cleaned text:

| Match | Severity | Code |
|---|---|---|
| `not enough space on the disk`, `no space left on device`, `disk full` | Critical | `out-of-space` (sets `out_of_space`) |
| `panic:`, `fatal error:` | Critical | `crash` |
| `MemoryError`, `memory limit` | Critical | `memory-limit` |
| Starts with `Collecting file`, `Processing Device`, `Wrote`, `tempfile: removed`, `Query Stats`, `Found `, `Starting collection`, `Collected `, `Autoexec`, `Output Prefix`, `Log file is at`, `Will collect`, `Container hash`, or contains `Selecting glob` | none | |
| `Timeout Error`, `timed out` | Warning | `timeout` |
| `OpenProcess`/`token:` with `Access is denied`; `Module32First` | Harmless | `protected-process` |
| `switch to tempfile backing` | Harmless | `tempfile-backing` |
| `Unable to open file /uploads/` with `not a valid zip file` | Harmless | `no-bundled-tools` |
| `GetFileInformationByHandle` with `GLOBALROOT` | Harmless | `raw-disk-probe` |
| `upload: Unable to open` | Warning | `file-not-collected` |
| `Corruption detected`, `Unable to parse` | Warning | `corrupt-source` |
| `wmi:` with `Invalid namespace` | Info | `wmi-namespace` |
| Word `error`, `failed`, `failure`, `denied`, `unable`, `cannot`, `invalid`, `cancelled` | Warning | `unrecognized` |

Out-of-space and crash rules come before the progress exclusion, but must not match inside a path: skip them for lines starting `Collecting file`.

- [ ] **Step 1: Write failing tests:** one assertion per row, plus `errorlog_path_not_flagged` (`auto: Selecting glob ...\LOG\ERRORLOG` and `Collecting file C:\disk full\error.log into ...` both `None`), `groups_repeats` (500 `OpenProcess` denials with varying pids give one finding, count 500), `unknown_error_visible`, `group_cap` (5,000 distinct unknown messages give at most 1,001 findings and counts summing to 5,000).
- [ ] **Step 2:** `cargo test --test log_rules`; expect FAIL.
- [ ] **Step 3: Implement** with a `RegexSet` or ordered table built once.
- [ ] **Step 4:** Same command; expect PASS.
- [ ] **Step 5:** Commit `feat: classify log messages`.

### Task 3: Zip checks

**Files:** Create `src/source.rs`, `src/zipcheck.rs`, `tests/common/mod.rs`; Test `tests/zipcheck.rs`

**Interfaces (produces):**

```rust
#[derive(Clone)] pub struct Source { pub path: PathBuf, pub offset: u64, pub len: u64 }
impl Source { pub fn file(path: &Path) -> io::Result<Self>;
              pub fn slice(&self, offset: u64, len: u64) -> Self;
              pub fn open(&self) -> io::Result<SourceReader>; }  // Read + Seek, own handle
pub enum ZipState { Intact, Partial, Damaged }                    // model.rs, Serialize
pub struct ZipReport { pub state: ZipState, pub sha256: Option<String>, pub size: u64,
    pub entries: u64, pub is_capture: bool, pub findings: Vec<Finding> }
pub fn check(src: &Source, quick: bool, progress: &(dyn Fn(u64) + Sync)) -> io::Result<ZipReport>;
```

Codes: `truncated`, `bad-directory`, `bad-entry` (Critical); `encrypted`, `duplicate-names`, `unsupported-method`, `quick`, `missing-member` (Warning).

- [ ] **Step 1: Write failing tests:**
  - `intact_stored` and `intact_deflated`: `Intact`, `sha256` equals an independently computed hash, `is_capture` when `collection_context.json` is present.
  - `truncated`: last 30% removed gives `Damaged`, `truncated`, and a hash.
  - `truncated_with_inner_zip`: capture holding a stored valid zip as its last upload, cut exactly at that inner zip's end, gives `Damaged`.
  - `bad_crc`: one flipped data byte gives `Damaged`, `bad-entry` naming the entry.
  - `zip64`: 70,000 empty entries give `Intact`, `entries == 70_000`.
  - `duplicate_names`: `Partial`. Build by writing `a1`/`a2` and patching the name bytes in both headers.
  - `encrypted`: AES entry gives `Partial`. `quick`: `Partial`, `sha256 == None`.
  - `missing_member`: capture without `uploads.json` gives a Warning; without `client_info.json`, none.
  - `empty_file`: zero bytes gives `Damaged`.
- [ ] **Step 2:** `cargo test --test zipcheck`; expect FAIL.
- [ ] **Step 3: Implement.** Parse the end record ourselves first: accept only one whose end plus comment length equals the file length and whose directory offset plus size meets the end record (or Zip64 record). None found means `truncated`. Then open the crate with `ArchiveOffset::Known(0)` and compare its entry count to the declared count for duplicates. Hash and entry reads run on two scoped threads with separate handles and 1 MiB buffers. A capture has `collection_context.json`, or both `metadata.json` and `data.zip`; skip the member check for the latter.
- [ ] **Step 4:** Same command; expect PASS.
- [ ] **Step 5:** Commit `feat: verify zip integrity`.

### Task 4: Diagnosis

**Files:** Create `src/diagnose.rs`; Test `tests/diagnose.rs`

**Interfaces:** Consumes `ZipReport`, `LogReport`. Produces in `model.rs` `enum Verdict { Pass, Warn, Fail }` and `struct Diagnosis { pub verdict: Verdict, pub conclusion: String, pub actions: Vec<String> }`; and `diagnose(zip: Option<&ZipReport>, log: Option<&LogReport>) -> Diagnosis`.

- [ ] **Step 1: Write failing tests**, one per row, asserting the verdict and the quoted text:

| Zip | Log | Verdict | Text must contain |
|---|---|---|---|
| Intact | complete, hash equal | Pass | |
| Intact | hash differs | Warn | "another run" |
| Intact | stopped early | Warn | "log is incomplete" |
| Intact | none | Pass | "no log" |
| Intact | `file-not-collected` finding | Warn | "gaps" |
| Damaged | complete, hash differs | Fail | "after collection"; action "Re-copy", no `--tempdir` |
| Damaged | complete, no hash | Fail | "after collection", "could not be confirmed" |
| Damaged | hash equal | Fail | "when it was written"; action has `--tempdir` |
| Damaged | stopped early | Fail | "likely"; action has the command below |
| Damaged | `out_of_space` | Fail | "disk full", not "likely" |
| Damaged | none | Fail | "unknown"; action asks for the `.log` |
| Partial | any not worse | Warn | "partly verified" |
| none | any | Warn | "no zip" |

  Hash comparison ignores case. Any Critical log finding makes an otherwise passing capture Warn.
- [ ] **Step 2:** `cargo test --test diagnose`; expect FAIL.
- [ ] **Step 3: Implement.** Exact command: `Collector.exe -- --tempdir E:\Temp --args OutputPrefix=E:\`, followed by "E: is an example. The zip is written to the output folder, so changing only the temp folder may not help." Quote `output_prefix` and `temp_dir` when known.
- [ ] **Step 4:** Same command; expect PASS.
- [ ] **Step 5:** Commit `feat: diagnose captures`.

### Task 5: Discovery and nesting

**Files:** Create `src/discover.rs`; Test `tests/discover.rs`

**Interfaces:** Produces `struct CaptureReport { pub name: String, pub zip: Option<ZipReport>, pub log: Option<LogReport>, pub diagnosis: Diagnosis, pub children: Vec<CaptureReport> }`, `struct RunReport { pub captures: Vec<CaptureReport>, pub errors: Vec<String> }`, `struct Options { pub quick: bool }`, and `run(inputs: &[PathBuf], opts: &Options, progress: &(dyn Fn(u64) + Sync)) -> RunReport`.

- [ ] **Step 1: Write failing tests:**
  - `pairs_sibling_log` for a zip given alone; `pairs_browser_suffix`: `C (1).zip` with `C.log`.
  - `uses_embedded_log` when there is no external log.
  - `bundle`: outer zip with a stored good capture, a stored truncated one and a deflated `.log` gives two children, the right verdicts, and the log paired by name; the outer verdict is the worst child's.
  - `compressed_inner_zip`: child is Warn, conclusion contains "not checked" and "extract".
  - `evidence_zip_not_descended`: a broken `.zip` under `uploads/` in a good capture leaves it Pass with no children.
  - `macos_stub_ignored`: `__MACOSX/._C.zip` gives no child.
  - `folder_ignores_unrelated_logs`; `lone_velociraptor_log_reported`.
  - `missing_input_continues`: a nonexistent path plus a good zip gives one error and one capture.
  - `inputs_unchanged`: directory listing, sizes and mtimes are identical after a run.
- [ ] **Step 2:** `cargo test --test discover`; expect FAIL.
- [ ] **Step 3: Implement.** Do not follow symlinks. Do not descend into captures. Limit nesting to 4 levels; deeper zips are "not checked". Skip names starting `._`. Sort results by path.
- [ ] **Step 4:** Same command; expect PASS.
- [ ] **Step 5:** Commit `feat: find captures and check bundles`.

### Task 6: Command line and output

**Files:** Create `src/render.rs`, `src/main.rs`; Test `tests/cli.rs`

**Interfaces:** Consumes `run`, `RunReport`. Produces `render::text(&RunReport, verbose: bool, out: &mut dyn Write) -> io::Result<()>`.

Layout per capture; children are indented:

```
FAIL  HOST01.zip   1.8 GB, 412 entries
  CRITICAL  Zip is truncated
  WARNING   3 files could not be opened   e.g. C:\...
  INFO      Output folder D:, temp folder C:\T
  harmless: 212 messages hidden (--verbose to show)
  RESULT    Probably damaged after collection
  ACTION    Re-copy ...
```

A final line gives the counts of passed, warned and failed captures.

- [ ] **Step 1: Write failing tests** with `assert_cmd`:
  - `exit_codes`: good 0, `--quick` 1, truncated 2, nonexistent 3.
  - `no_ansi_when_piped`, and with `--no-color` and `NO_COLOR=1`.
  - `render_colors`: `render::text` output has red for CRITICAL and yellow for WARNING.
  - `json_is_valid`: `--json` stdout parses and has `captures[0].diagnosis.verdict`.
  - `harmless_hidden_until_verbose`.
  - `hostile_names`: an entry name and log line containing ESC print without ESC.
- [ ] **Step 2:** `cargo test --test cli`; expect FAIL.
- [ ] **Step 3: Implement.** Pass every untrusted string through `clean`. Progress goes to stderr, only when it is a terminal and `--json` is off. clap usage errors must exit 3, not its default 2.
- [ ] **Step 4:** `cargo test`; expect all PASS. `cargo clippy --all-targets -- -D warnings`; expect clean.
- [ ] **Step 5:** Commit `feat: add command line`.

### Task 7: Real captures and handoff

**Files:** Create `README.md`

- [ ] **Step 1:** `cargo build --release`, then run it read-only on the known captures in `~/Downloads`, a few at a time in parallel. Expected: the seven hash-matched captures do not FAIL; the November capture whose log stops mid-file says "likely" and gives the command; the two damaged captures with complete logs say "after collection". Record results in the session only, never in the repo.
- [ ] **Step 2:** Fix any mismatch by first adding a synthetic test that reproduces it. Review `unrecognized` findings and add rules for confirmed noise the same way.
- [ ] **Step 3:** Check Windows and Linux builds with `cargo check --target`. Adding rustup targets changes the user's toolchain, so ask first; if declined, report those builds as unchecked.
- [ ] **Step 4:** Write `README.md`: install, usage, exit codes, what each verdict means, and that the re-collection command still needs one test on Windows.
- [ ] **Step 5:** `git grep` for the hostnames and client names seen in Step 1; expect none. Commit `docs: add README`.
