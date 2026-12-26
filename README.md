# Phylax

**AI-native threat detection engine for AGNOS.**

> **Name**: Phylax (Greek: φύλαξ) — guardian, watchman. Real-time threat detection with YARA rules, binary analysis, and LLM-assisted triage.

[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE)

---

## Capabilities

| Capability | Details |
|------------|---------|
| **YARA rules** | Literal and hex patterns; TOML rule format; native .yar parser (a subset of YARA, errors reported by line); All/Any/AtLeast conditions; file size + offset constraints; 18 built-in detection rules, [a starter set](docs/guides/built-in-rules.md) that includes the EICAR test file |
| **Entropy analysis** | Shannon entropy, chi-squared randomness test, block profiling, suspicious threshold (>7.5 bits/byte) |
| **Magic bytes** | ELF, PE, Mach-O, PDF, ZIP, GZIP, PNG, JPEG, Script detection |
| **Binary parsing** | PE headers (sections, imports, exports, Rich header, TLS callbacks, imphash); ELF headers (sections, symbols, DT_NEEDED, security features) |
| **String extraction** | ASCII + UTF-16 LE with configurable minimum length |
| **Script analysis** | 6-language classification (PowerShell, VBScript, JavaScript, Python, Batch, Shell) with obfuscation detection |
| **Similarity hashing** | SSDEEP (context-triggered piecewise) and TLSH (trend locality-sensitive) |
| **Polyglot detection** | Files that open as two formats (PDF, ZIP), and whole programs inside other files |
| **Severity escalation** | Auto-escalation based on combined signals |
| **Watch mode** | inotify filesystem monitoring with auto-scan |
| **LLM triage** | Findings sent to hoosh for classification via `/v1/chat/completions` |
| **MCP tools** | Five tools for a bote MCP server, two of them with a handler (library only) |
| **Daemon** | Unix socket listener, one path per connection. The library also has daimon calls (register, heartbeat, deregister), which no command uses |
| **Reports** | JSON, Markdown, and SARIF v2.1.0 threat reports with severity summary |
| **Quarantine** | File quarantine/release with persistent index |

## Modules

One file each in `src/`. `src/lib.cyr` lists the library's modules, `src/lib_core.cyr` those
of the smaller `core` bundle, which only detects. `src/main.cyr` is the program.

| Module | In `core` | Description |
|--------|:---------:|-------------|
| `types` | yes | Severity, category and file-type constants, the finding and result structs, the baseline filter |
| `agnos_compat` | yes | What agnos does differently and the standard library does not bridge |
| `utils` | yes | Bounds check, byte search, hex, reading files, HTTP POST |
| `analyze` | yes | Entropy, chi-squared, magic bytes, SHA-256, polyglot and embedded-program checks, severity escalation |
| `strings` | yes | ASCII and UTF-16 LE string extraction |
| `script` | yes | Script language classification and obfuscation detection |
| `hashing` | yes | SSDEEP and TLSH |
| `pe` | yes | PE headers — sections, imports, exports, Rich header, TLS callbacks, import hash |
| `elf` | yes | ELF, 32- and 64-bit — sections, segments, symbols, needed libraries, security features |
| `archive` | yes | Entries of ZIP and TAR files that are not compressed; what is compressed is reported as not scanned |
| `yara` | yes | YARA rules — the search, conditions, TOML loading, the `.yar` parser |
| `rules` | yes | The built-in rules |
| `report` | yes | JSON, Markdown and SARIF reports |
| `queue` | | Priority scan queue |
| `quarantine` | | Quarantine and release, with a JSON index |
| `integration` | | hoosh triage, the daimon calls, bote's MCP tools |
| `cli` | not a library module | The commands: scan, report, watch, rules, intel, daemon, status |

`syscall_x86_64_linux` and `syscall_aarch64_linux` hold no code at present; they are the place
for a system call that the standard library lacks on one processor.

## Quick Start

```bash
# Scan a file
phylax scan /path/to/suspicious.bin

# Scan a directory (recursive)
phylax scan /var/uploads/

# Scan with YARA rules + LLM triage
phylax scan /path/to/file --rules threats.yar --triage

# Watch a directory for changes
phylax watch /opt/artifacts --extensions bin,exe,dll

# Generate a report
phylax report /path/to/file --format markdown

# Run as daemon, one path per connection on a Unix socket
phylax daemon --socket /tmp/phylax.sock

# List YARA rules
phylax rules list threats.yar

# Validate YARA rules
phylax rules validate threats.yar

# Engine status
phylax status
```

## Configuration

`./phylax.toml` (or `~/.config/phylax/config.toml`) sets defaults that CLI flags
override: `[scan] rules_path` (a `.yar` file), `[scan] max_file_size` (bytes),
`[hoosh] url`. `phylax status` shows what is in effect. Details:
[docs/guides/cli-reference.md](docs/guides/cli-reference.md#configuration).

## What it does not detect

phylax finds the EICAR test file, a few well-known Linux threats and common attack
scripts. It has no signature database and does not unpack compressed files, so it is not a
replacement for an antivirus scanner. The [full list](docs/guides/built-in-rules.md#what-it-does-not-detect)
is in the guide.

## YARA Rules Format

```toml
[[rule]]
name = "detect_elf"
description = "Detects ELF binaries"
severity = "medium"
tags = ["elf", "linux"]
condition = "any"
min_file_size = 4

[[rule.patterns]]
id = "$magic"
type = "hex"
value = "7f454c46"
```

Pattern types: `hex`, and `string` for a literal (in TOML rules every type other than `hex` is a literal — `regex` is not a regex there yet). Conditions: `condition = "all"` (the default; any word phylax does not know counts as `all`) or `condition = "any"`. For at least N of the patterns write `condition_count = N`, which overrides `condition`. Constraints: `min_file_size`, `max_file_size`, `at_offset`.

Native `.yar` files go to `--rules` and are checked by `phylax rules validate`; the supported syntax is in the [CLI reference](docs/guides/cli-reference.md#phylax-rules-validate).

## Building

Phylax is written in [Cyrius](https://github.com/MacCracken/cyrius) and compiles to a single static binary.

```bash
CYRIUS_DCE=1 cyrius build src/main.cyr build/phylax   # ~0.33 MB static binary (1.4.1)
for t in tests/*.tcyr; do cyrius test "$t"; done      # 1,197 assertions across 21 files
for t in tests/*.tcyr; do cyrius test --aarch64 "$t"; done   # the same suite on aarch64 (qemu)
cyrius bench tests/phylax.bcyr                        # benchmark groups
```

### Dependencies

- **Cyrius** 6.7.24 toolchain
- **stdlib** (34 modules): string, fmt, alloc, vec, str, syscalls, io, args, assert, hashmap, regex, fs, net, tagged, fnptr, atomic, sync, thread, bench, bounds, math, process, chrono, freelist, http, mmap, ct, keccak, random, slice, thread_local, bayan, sakshi, sigil — note `bayan` is the cyrius 6.1.25 carve that supplies the former `json`/`toml`/`csv`/`base64`/`bigint` stdlib modules
- **sakshi** 2.7.1 — structured logging (folded stdlib module, not a git dep)
- **sigil** 3.14.9 — SHA-256 (SHA-NI dispatch) (folded stdlib module, not a git dep)
- **bayan** 1.11.7 — JSON/TOML (folded stdlib module, not a git dep)
- **bote** 3.9.0 — MCP tool registry and dispatch (`dist/bote-core.cyr` transport-free bundle)
- **majra** 2.13.1 — pubsub/counter (vestigial since bote-core dropped `events_majra`; staged, DCE-pruned)
- **libro** 2.15.0 — belt-and-suspenders pin aligned to bote's transitive libro (DCE-pruned)

Targets: x86_64 Linux and aarch64 Linux (the full suite runs on both; aarch64 under qemu in CI). AGNOS x86_64 (`cyrius build --agnos`) also works, without `watch` and `daemon`: it has no inotify or Unix sockets.

Zero external runtime dependencies. No libc, no allocator, no async runtime.

## License

GPL-3.0-only
