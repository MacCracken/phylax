# CLI Reference

## Global Options

```
phylax --version, -V    Print version and exit
phylax --help, -h       Print help text
phylax help             Print help text
```

## Commands

### phylax scan

Scan files or directories for threats using YARA rules, entropy analysis, magic bytes detection, PE/ELF parsing, and archive scanning.

```
phylax scan [OPTIONS] <PATHS...>
```

**Options:**

| Flag | Description |
|------|-------------|
| `--rules <file>` | Load custom YARA rules from a `.yar` file (default: `[scan] rules_path`; TOML rules are library-only) |
| `--triage` | Enable LLM-assisted triage via Hoosh |
| `--hoosh-url <url>` | Hoosh endpoint (default: `http://localhost:8080`) |
| `--block-size <n>` | Block size for entropy analysis |
| `--severity-threshold <level>` | Minimum severity to trigger exit code (`info`, `low`, `medium`, `high`, `critical`) |
| `--exit-code <n>` | Exit code when threshold is met, 1 to 255 (default: 1; 0 counts as 1) |

**Behavior:**

- Single files are scanned directly
- Directories are recursed (hidden files/dirs starting with `.` are skipped)
- Files > 50 MB (or `[scan] max_file_size`) are skipped and reported as `[skipped]`
- If >= 4 files, scanning is parallelized across 4 threads
- A symlink to a file of 64 KiB or less is followed; a larger one is `[skipped]`
- FIFOs, sockets and devices are `[skipped]`, never opened
- A file or directory that cannot be read is `[error]` and makes the exit code 2
- A rules file that cannot be read or has an error, from `--rules` or the config, stops the command before it scans

**Output lines:**

| Line | Meaning |
|------|---------|
| `[!] <path>` | Scanned, with findings listed below it |
| `[ok] <path>` | Scanned, no findings |
| `[skipped] <path>: <reason>` | Left out on purpose; not scanned |
| `[error] <path>: <reason>` | Could not be read; not scanned |

**Scan Pipeline:**

1. Read file (mmap for > 64KB, alloc+read for smaller)
2. Binary analysis: file type, entropy, SHA-256, a second format in the same file, an embedded program
3. YARA engine: 18 [built-in rules](built-in-rules.md) + custom rules, all searched for in one pass
4. Severity escalation (entropy+polyglot, executable type, multiple signals)
5. Archive scanning: uncompressed ZIP and TAR entries (recursive, depth 3). What is not scanned, such as a compressed or encrypted entry, is an INFO finding named `compressed_archive`
6. Baseline filtering via `.phylax-ignore` (if present)

**Exit Codes:**

| Code | Meaning |
|------|---------|
| 0 | Scan complete, no findings at or above threshold. An ordinary program exits 0 (since 1.4.0; every ELF and PE file had an INFO finding before) |
| 1 (default) | Findings at or above severity threshold |
| N | Custom exit code via `--exit-code` |
| 2 | Incomplete: something could not be read or nothing was scanned (since 1.3.4), or the rules file could not be used (since 1.3.5) |

An archive with compressed entries has an INFO finding, so it exits 1 at the default
threshold; `--severity-threshold low` ignores it.

Findings win over an incomplete scan. Avoid `--exit-code 2`: it makes the two
indistinguishable. phylax does not refuse a number outside 1 to 255, and only its lowest byte
reaches the shell: with `--exit-code 256` a scan with findings exits 0.

**Examples:**

```bash
phylax scan /tmp/suspicious
phylax scan /home/user/downloads --rules custom.yar
phylax scan /opt/uploads --severity-threshold high --exit-code 3
```

### phylax report

Generate a threat report by scanning targets and rendering results.

```
phylax report [OPTIONS] <PATH>
```

**Options:**

| Flag | Description |
|------|-------------|
| `--format <fmt>` | Output format: `json`, `markdown`, `sarif` (default: `markdown`) |
| `--rules <file>` | Load custom YARA rules from a `.yar` file (default: `[scan] rules_path`) |

**Output Formats:**

- **markdown** (default): Pipe-escaped table with findings, severity, and metadata
- **json**: Machine-readable JSON with all scan results and metadata. Each scanned target has its `file_type` (`ELF`, `PE`, `Script`, …; `Unknown` when phylax does not know it)
- **sarif**: SARIF v2.1.0 format for integration with code analysis platforms

Every format lists the targets that were not scanned and why. The exit code is 2 when
something could not be read or nothing was scanned, otherwise 0: findings do not
change it.

**Examples:**

```bash
phylax report /var/log --format sarif
phylax report /tmp/malware-sample --format json
phylax report /opt/builds
```

### phylax watch

Watch directories for file changes using inotify and scan on events.

```
phylax watch [OPTIONS] <PATHS...>
```

**Options:**

| Flag | Description |
|------|-------------|
| `--recursive` | Watch directories recursively (one level of subdirectories) |
| `--extensions <exts>` | Comma-separated file extensions to filter (e.g., `exe,dll,so`) |
| `--rules <file>` | Load custom YARA rules from a `.yar` file (default: `[scan] rules_path`) |

**Monitored Events:**

- `IN_CREATE` — new file created
- `IN_MODIFY` — file modified
- `IN_CLOSE_WRITE` — file closed after writing
- `IN_MOVED_TO` — file moved into watched directory

**Behavior:**

- Runs indefinitely until Ctrl+C
- Prints `[ALERT]` lines for files with findings
- Uses the full scan pipeline per event

**Examples:**

```bash
phylax watch /opt/uploads --recursive
phylax watch /tmp --extensions exe,dll --rules custom.yar
```

### phylax daemon

Run as a daemon listening on a Unix domain socket for scan requests.

```
phylax daemon [OPTIONS]
```

**Options:**

| Flag | Description |
|------|-------------|
| `--socket <path>` | Unix socket path (default: `/tmp/phylax.sock`) |
| `--rules <file>` | Load custom YARA rules from a `.yar` file (default: `[scan] rules_path`) |

**Protocol:**

1. Client connects to the Unix domain socket
2. Client sends a file path (max 4095 bytes, newline-terminated)
3. Daemon scans the file using the full pipeline
4. Daemon responds with JSON and closes the connection

**Response Format:**

```json
{"findings":N,"status":"ok"}
```

Where `N` is the number of threat findings. A path that was not scanned answers with
the reason instead (since 1.3.4):

```json
{"findings":0,"status":"error","error":"cannot be read"}
```

**Behavior:**

- Single-threaded, one connection at a time
- Existing socket file is removed on startup
- Socket file is cleaned up on shutdown

**Examples:**

```bash
phylax daemon --socket /tmp/phylax.sock
phylax daemon --rules /etc/phylax/rules.yar

# Client usage:
echo "/path/to/file" | socat - UNIX-CONNECT:/tmp/phylax.sock
```

### phylax rules

Manage YARA rules: list, validate, or fetch.

#### phylax rules list

```
phylax rules list [file]
```

List all loaded rules in a table format. If a file is specified, rules from that file are loaded in addition to the 18 built-in rules.

**Output:**

```
Loaded 18 rule(s)

Name                           | Severity | Tags
-------------------------------|----------|-----
EicarTestFile                  | CRITICAL | test
MiraiBot                       | CRITICAL | botnet, linux
...
```

#### phylax rules validate

```
phylax rules validate <FILES...>
```

Check `.yar` files. Each error is listed with its line, at most one per rule:

```
[FAIL] custom.yar: 2 error(s)
    line 6: string is never closed
    line 10: $z is not defined
```

A file with an error is not used at all: `scan`, `report`, `watch`, `daemon` and
`rules list` refuse it.

**Supported syntax.** Anything else is reported as an error (since 1.3.5):

| Part | Supported |
|------|-----------|
| File | `rule Name : tags { … }`, `import "…"`, `//` and `/* */` comments |
| `meta:` | Strings, numbers, `true` / `false`; `description` and `severity` are used |
| `strings:` | `"text"` with `\\` `\"` `\t` `\n` `\r` `\xHH`, and `nocase` / `ascii`; `{ 4D 5A }` hex bytes; anonymous `$` |
| `condition:` | `$a`, `all of them`, `any of them`, `N of them`, `and`, `or`, `not`, parentheses, `true` / `false` |
| | `filesize` compared with a number (`KB`, `MB`, `0x…`) |
| | `hash.sha256(0, filesize)` compared (`==`, `!=`) with 64 hex digits |
| | `pe.is_dll`, `pe.is_64bit`, and `pe.machine`, `elf.machine`, `elf.type` compared with a number |

**Exit Codes:**

| Code | Meaning |
|------|---------|
| 0 | All files valid |
| 1 | One or more files cannot be read or have an error |

#### phylax rules fetch

```
phylax rules fetch <URL> [output_file]
```

Download YARA rules from an `http://` URL and save to a local file. phylax has no TLS, so
an `https://` URL is refused: download such a file with another tool, then run
`rules validate`.

- Default output: `rules.yar`
- At most 64 KiB, the answer's headers included. A longer answer, or one that is shorter than
  its `Content-Length`, is an error and nothing is saved (since 1.4.1; half a file was saved
  before)
- **A server that gives no `Content-Length`** ends its answer by closing the connection, and
  phylax cannot tell that from a connection that broke. It saves what came, and says so.
  Compare the size with the original, or use another tool
- The new file is finished first and then takes the place of the old one, so a full disk
  leaves the old one as it was (since 1.4.1). Exceptions, which are written in place and which
  a full disk can cut short: a file that belongs to another user, a device or a pipe, and a
  file in a folder where you cannot create one
- Checks the rules after saving; exits 1 when the file has an error (it stays on disk)
- `.yar` files only

**Examples:**

```bash
phylax rules list
phylax rules list custom.yar
phylax rules validate rules/*.yar
phylax rules fetch http://rules.example/rules.yar custom-rules.yar
```

### phylax intel

Import threat intelligence indicators.

#### phylax intel import

```
phylax intel import <STIX_FILE>
```

Import STIX 2.1 JSON threat intelligence. Extracts SHA-256 hash indicators and generates YARA rules.

**Behavior:**

- Finds the SHA-256 hashes in the STIX JSON: runs of exactly 64 hex digits, each one once
- Generates one YARA rule per hash, which matches the file that has it
- Writes output to `phylax-intel.yar` in the current directory, replacing it once the new one
  is complete, as `rules fetch` does
- Files imported before 1.3.5 are refused; import the feed again

**Example:**

```bash
phylax intel import stix-bundle.json
# Output: Extracted 42 SHA-256 indicators -> phylax-intel.yar (12297 bytes)
phylax scan /opt/uploads --rules phylax-intel.yar
```

### phylax status

Show engine status and capabilities.

```
phylax status
```

**Output:**

```
Phylax Threat Detection Engine v1.0.0-rc1

Status: active
Timestamp: 2026-04-16 12:00:00

Default rules loaded: 18
Capabilities: 11
  - file_scan
  - binary_analysis
  - yara_matching
  - pe_parsing
  - elf_parsing
  - entropy_analysis
  - string_extraction
  - ssdeep_hashing
  - tlsh_hashing
  - quarantine
  - threat_reporting

Consumers: daimon, aegis, t-ron
```

## Configuration

Phylax reads one TOML config file, the first it finds:

1. `./phylax.toml` (current directory)
2. `$HOME/.config/phylax/config.toml`

The two are not merged. **A CLI flag overrides the config file, and the config
file overrides the built-in default:**

| key | applies to | flag that overrides it | built-in default |
|---|---|---|---|
| `[scan] rules_path` | `scan`, `report`, `watch`, `daemon` | `--rules` | built-in rules only |
| `[scan] max_file_size` | the per-file size limit of every scan | — | 52428800 (50 MB) |
| `[hoosh] url` | `scan --triage` | `--hoosh-url` | `http://localhost:8080` |
| `[daimon] url` | shown by `phylax status`; no CLI command contacts daimon | — | — |

- `rules_path` names a native YARA (`.yar`) file. It is loaded once per run,
  alongside the built-in rules.
- `max_file_size` is a whole number of bytes, quoted or bare. A value that is
  not a number, or is 0 or negative, is ignored with a warning. A value above
  104857600 (100 MB, the largest file phylax reads) is clamped to it. Files over
  the limit are skipped with a `skipping oversized file` warning.
- An empty value (`rules_path = ""`) counts as not set.
- A config file that does not parse is reported (`config: could not parse
  <path>`) and nothing from it is applied.

**Example `phylax.toml`:**

```toml
[scan]
rules_path = "/etc/phylax/rules.yar"
max_file_size = 10485760

[hoosh]
url = "http://localhost:8080"

[daimon]
url = "http://localhost:9090"
```

`phylax status` shows which file was applied and the values in effect:

```
Config: phylax.toml
  rules_path:    /etc/phylax/rules.yar
  max_file_size: 10485760 bytes
  hoosh url:     http://localhost:8080
  daimon url:    http://localhost:9090 (no CLI command contacts daimon)
```

(Until 1.3.3 the config file was parsed but none of its values took effect,
and `.yar` rules did not load; see CHANGELOG 1.3.3.)

## Built-in Rules

18 rules apply to every file. [Built-in rules](built-in-rules.md) lists them with the
source and the reason for each severity, the false positives measured on clean files, and
what phylax does not detect.

To check that detection works, scan the [EICAR test
file](https://www.eicar.org/download-anti-malware-testfile/). It is harmless, and phylax
reports it as CRITICAL:

```
[!] eicar.com
    CRITICAL | EicarTestFile: EICAR anti-malware test file (harmless; it shows that detection works)
```

What a file is does not count as a finding. To find programs, use a rule of your own:

```
rule Program {
  meta:
    description = "an ELF or PE program"
    severity = "info"
  condition:
    elf.type >= 0 or pe.machine >= 0
}
```
