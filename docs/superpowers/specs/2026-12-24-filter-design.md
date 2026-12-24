# `--filter`: check only files whose names match a wildcard

**Goal:** point VeloCheck at a folder and check only some of the captures in it, for example one host out of hundreds.

## Design

- `--filter <PATTERN>` can be repeated; a file needs to match one pattern. `*` is any text and `?` is any one character.
- A pattern is compared with the whole file name, without its folder, ignoring case. An empty pattern, or one with `/`
  or `\`, could never match and is a usage error.
- It applies only to files found in folders. Files named on the command line are always checked.
- An unfinished download (`C.zip.part`) also matches by the name it would have had (`C.zip`).
- A matching zip still gets the log with its name in its folder, whether or not the log matches. A log that pairs only
  by hash must match.
- Zips inside a matching zip are all checked.
- The summary and `filtered_out` in the JSON count the files left out. The exit code does not depend on that count.
- A folder in which no file matches is an error (exit code 3).

## Approaches

- **A repeatable flag (chosen):** behaves the same in every shell, and always searches subfolders.
- **Wildcards in the path:** whether subfolders are searched would depend on the shell and on quoting.
- **Also `--exclude`:** left out until it is needed.

Patterns become anchored regexes, so there is no new dependency.
