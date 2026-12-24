# VeloCheck

VeloCheck tells you whether a Velociraptor capture is usable before you analyze it. It checks the capture zip and its
`.log`, shows problems in color, and recommends what to do next. It never changes the files it checks.

It checks:

- **The zip**: its directory, and the contents of every file in it.
- **The hash**: the zip's SHA-256 against the `Container hash` in the log.
- **The log**: whether the collection finished, and messages about full disks, crashes, timeouts and files that could
  not be collected.

A log is matched to its zip in this order:

1. By hash, whatever the names and folders: the log's `Container hash` is the zip's SHA-256. `--quick` cannot do this.
2. By file name, in the same folder: `C.log` or `C.zip.log` for `C.zip`. Browser suffixes such as ` (1)` are ignored, and
   the closest name wins.
3. If you name exactly one zip and one log and nothing else, they are taken as a pair.

Every log that was read is accounted for. One that has a zip's hash or name but was not used gets its own result if it
shows an unfinished collection, a warning, or another run. If it adds nothing, it is listed as `SKIPPED` with the reason.

If a zip and a log are still left over, both say that no match was found: give them the same name in one folder. A zip
without a log is checked with the `log.json` inside it.

## Install

### Mac

Download [VeloCheck 0.1.0 for Mac](https://github.com/DarkOperator/VeloCheck/releases/download/v0.1.0/velocheck-0.1.0-macos-universal.tar.gz)
(Apple Silicon and Intel), or do it in Terminal:

    curl -LO https://github.com/DarkOperator/VeloCheck/releases/download/v0.1.0/velocheck-0.1.0-macos-universal.tar.gz
    tar -xzf velocheck-0.1.0-macos-universal.tar.gz
    ./velocheck-0.1.0-macos-universal/velocheck --help

Copy `velocheck` anywhere on your `PATH`; it needs no other files. It is not notarized by Apple, so macOS may block it
if you download it with a browser. The [release page](https://github.com/DarkOperator/VeloCheck/releases/tag/v0.1.0) has
its SHA-256 and says how to allow it.

### Windows

Download [VeloCheck 0.1.0 for Windows](https://github.com/DarkOperator/VeloCheck/releases/download/v0.1.0/velocheck-0.1.0-windows-x86_64.zip)
(64-bit, x86-64), or do it in PowerShell:

    curl.exe -LO https://github.com/DarkOperator/VeloCheck/releases/download/v0.1.0/velocheck-0.1.0-windows-x86_64.zip
    Expand-Archive velocheck-0.1.0-windows-x86_64.zip -DestinationPath .
    .\velocheck-0.1.0-windows-x86_64\velocheck.exe --help

Copy `velocheck.exe` anywhere on your `PATH`; it needs no other files. It is not code-signed, so Windows SmartScreen may
warn about it. The [release page](https://github.com/DarkOperator/VeloCheck/releases/tag/v0.1.0) has its SHA-256.

### From source

You need [Rust](https://rustup.rs) 1.95 or later.

    git clone https://github.com/DarkOperator/VeloCheck.git
    cd VeloCheck
    cargo build --release

The program is `target/release/velocheck` (`velocheck.exe` on Windows). Copy it anywhere on your `PATH`; it needs no
other files. Or let Cargo install it:

    cargo install --git https://github.com/DarkOperator/VeloCheck

## Quick start

1. Put the capture zip and its `.log` in one folder, with the same name: `Collection-HOST01.zip` and
   `Collection-HOST01.log`.
2. Check the folder:

       velocheck captures/

3. Read the `RESULT` line of each capture, and do what its `ACTION` lines say. See [Results](#results).

Example output (hashes shortened):

```
PASS  captures/Collection-HOST01.zip   5.0 KB, 6 entries
  SHA-256   bc87bd8a...
  INFO      Collection started 2026-01-01T10:00:00Z, ended 2026-01-01T10:05:00Z
  RESULT    The zip is intact and matches the log's hash.

FAIL  captures/Collection-HOST02.zip   3.0 KB, no readable entries
  SHA-256   bb37caa2...
  CRITICAL  The end of the zip is missing or damaged
  INFO      Collection started 2026-01-01T10:00:00Z, last log entry 2026-01-01T10:02:00Z
  RESULT    The zip is damaged, and the log stops before the collection finished. The likely cause
            is that the collection was interrupted by a full disk, a removed drive, or a stopped
            process.
  ACTION    Re-collect to a drive with more free space:
            `Collector.exe -- --tempdir E:\Temp --args OutputPrefix=E:\` E: is an example. The zip
            is written to the output folder, so changing only the temp folder may not help.

1 passed, 0 warned, 1 failed
```

## Use

    velocheck Collection-HOST01.zip
    velocheck captures/

You can give zips, logs and folders. Folders are searched with their subfolders. On Windows, give the folder instead of
`*.zip`: cmd and PowerShell do not expand it.

To check only some of the files in a folder, use wildcards:

    velocheck captures/ --filter "*HOST01*"
    velocheck captures/ --filter "*DC*" --filter "*SQL*"

`*` is any text and `?` is any one character. The pattern must match the whole file name, without its folder; upper and
lower case are the same. Keep the quotes, or the shell may expand the pattern itself.

- Files that you name are always checked, and so is everything inside a zip that matches.
- A zip that matches still gets the log with its name in the same folder. A log with another name must match too, or it
  is not compared by hash.
- The last line says how many files were filtered out, as does `filtered_out` in the `--json` output. If nothing in a
  folder matches, the exit code is 3.

| Flag | Effect |
|---|---|
| `--filter <pattern>` | In folders, check only files whose name matches. Can be repeated. |
| `--quick` | Check only the zip's structure. The result is "not fully verified". |
| `--verbose` | Also show harmless messages, and up to 100 examples of each finding. |
| `--json` | Print machine-readable JSON. |
| `--no-color` | No colors. `NO_COLOR` and redirected output do the same. |

| Exit code | Meaning |
|---|---|
| 0 | All passed |
| 1 | Warnings, or only partly verified |
| 2 | At least one failed |
| 3 | VeloCheck could not run, could not read an input, or found nothing to check in a folder you named |

`SKIPPED` items, such as symbolic links, unfinished downloads (`*.zip.part`, `*.zip.crdownload`, `*.zip.partial`),
empty logs without a zip, and the evidence in extracted captures, do not change the exit code. Scripts should read them
from `skipped` in the `--json` output.

## Results

**PASS**: the zip is intact, and the log shows nothing that puts the collection in doubt. The log can still have
warnings: the result then says how many, so review them. If there is no `.log`, the result says that the hash could not
be compared.

**WARN**: read the reason before you use the capture. Often it is usable, but some warnings mean that part or all of it
was not checked. Common ones:

| Cause | What to do |
|---|---|
| Some files were not collected or parsed, or a step timed out | Review the listed files, and re-collect only what matters. |
| The hash differs from the log's, but the zip is intact | Check that the zip and the log are from the same run. |
| The log stops early | Get the complete log from the endpoint. |
| A zip inside another zip, or a zip that could not be read: it was not checked | Extract it, or make it readable, and check it again. |
| A log without its zip: no collected files were checked | Get the zip, or give both the same name in one folder. |
| Some file names are repeated | Extract with a tool that can keep every copy. |
| Encrypted files, or `--quick`: not everything was checked | Decrypt them and check the result, or run without `--quick`. |

**FAIL**: the zip is damaged. Main causes:

| Cause | How it looks | What to do |
|---|---|---|
| Cut off during collection | The end of the zip is missing, and the log stops early or says that the disk is full | Re-collect to a drive with more space. |
| Damaged after collection | The log shows a finished collection, but the hash differs | Copy the zip from the endpoint again. Compare hashes before you re-collect, even if the log also says that the disk was full. |
| Not a zip | The file is empty, or is something else, such as a saved web page | Download or copy it again. |
| Overlapping entries | Files in the zip share the same bytes, which no normal zip does; its contents are not read | Do not extract it. Copy it again. |
| Files split by a failed write | Damaged files appear twice under the same name, often with a matching hash | Re-collect those files to a different drive. |

For a split file, the zip holds a damaged first piece and then the rest of the data under the same name. **Extracting
overwrites one piece with the other**, so do not rely on an extracted copy: it can look normal.

To re-collect to another drive, VeloCheck suggests:

    Collector.exe -- --tempdir E:\Temp --args OutputPrefix=E:\

`E:` is an example. The zip is written to the output folder, so changing only the temp folder may not help.

A cause that the log does not state is always called "likely". Error messages that VeloCheck does not know are shown as
"Unrecognized error message".

## What it does not do

It does not repair or extract zips, decrypt files, or analyze evidence.

## Limits

- "Intact" means that the zip's directory and every file in it were verified. It does not mean that everything you
  wanted was collected.
- A zip inside another zip is checked only if it is stored there without encryption or compression. If not, VeloCheck
  says so: extract it, then check it.
- The re-collect command comes from Velociraptor's source code and help text. It has not been tried on Windows.
- VeloCheck has been tested only on macOS and Windows 11.

## License

[MIT](LICENSE)
