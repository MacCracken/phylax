# Architecture Overview

## Design Principles

1. **One static binary, two library bundles** — modules in `src/`, listed by `src/lib.cyr` and `src/lib_core.cyr`; `cyrius distlib --all` writes `dist/phylax.cyr` and `dist/phylax-core.cyr` from them
2. **Zero external runtime** — Cyrius, no libc, no LLVM, no interpreter
3. **Extensible rules** — native `.yar` rules with module conditions, and TOML rules through the library
4. **AI optional** — hoosh LLM triage when asked for (`--triage`), bote MCP tools in the library
5. **Real-time detection** — inotify filesystem monitoring (`phylax watch`)
6. **Defense in depth** — O_NOFOLLOW, fstat, allocation limits, bomb protection

## Source Layout

```
src/
├── main.cyr         The program: lib.cyr and cli.cyr, then main()
├── lib.cyr          The library's modules, as in the [lib] profile
├── lib_core.cyr     The detection modules alone, as in [lib.core]
├── cli.cyr          The commands (in the program only)
└── <module>.cyr     One module each; the README lists them

tests/
├── test_*.tcyr      One test file per module, see guides/testing.md
├── phylax-core.tcyr The core bundle's modules on their own
├── scratch.cyr      Removes what a test wrote under /tmp
├── phylax.bcyr      Benchmarks (phylax-core.bcyr: the core's)
└── phylax.fcyr      Fuzz harness
```

## Module Map

```
Constants & Enums ─── Severity, Category, FileType, Error codes
        │
Structs ──────────── ThreatFinding, ScanResult, ScanConfig, BinaryAnalysis,
        │             Baseline, ScanTarget
        │
Utilities ────────── phylax_hex_encode, memmem, str_lower, str_to_cstr, phylax_alloc,
        │             phylax_read_file (mmap + O_NOFOLLOW), phylax_timestamp
        │
Analysis ─────────── shannon_entropy, chi_squared, classify_randomness,
        │             detect_file_type (10 formats), detect_polyglot, embedded_program,
        │             file_sha256 (via sigil), escalate_severity,
        │             section_entropy_findings
        │
Strings ──────────── extract_ascii, extract_utf16le, extract_strings
        │
Script ───────────── classify_script (6 languages), detect_obfuscation,
        │             per-language patterns (PowerShell, VBScript, JavaScript)
        │
Similarity ───────── ssdeep_hash, ssdeep_compare (CTPH),
        │             tlsh_hash, tlsh_distance (locality-sensitive)
        │
Archives ─────────── zip_scan_entries (stored), gzip_scan, tar_scan_entries,
        │             detect_tar, bomb protection (depth/entries/expand limits)
        │
PE Parser ────────── parse_pe: DOS/COFF/Optional, sections (96 cap),
        │             imports (256 cap) + ILT, exports (1024 cap),
        │             TLS callbacks, PDB path, Rich header, imphash,
        │             resources, Authenticode, rich_product_name
        │
ELF Parser ───────── parse_elf: 32/64-bit, LE/BE, sections (1024 cap),
        │             segments, DT_NEEDED, symbols (4096 cap),
        │             interpreter, security (RELRO, RWX, stack exec)
        │
YARA Engine ──────── Pattern matching (literal, hex, string, nocase),
        │             TOML + .yar parsers, condition AST evaluation,
        │             module conditions (pe.*, elf.*),
        │             one search pass for all patterns (yara_engine_find)
        │
Built-in rules ───── 18 rules (src/rules.cyr, docs/guides/built-in-rules.md)
        │
Queue ────────────── Binary heap priority queue (O(log n))
        │
Quarantine ───────── File isolation, JSON index, path traversal rejection
        │
Report ───────────── JSON, Markdown (pipe escaping), SARIF v2.1.0
        │
Integration ──────── hoosh (HTTP POST triage), daimon (register/heartbeat),
        │             bote MCP (5 tools, 2 handlers)
        │
CLI ──────────────── scan, report, watch, daemon, rules (list/validate/fetch),
                      intel (import), status, help
                      Config file (phylax.toml), progress indicator
```

## Scan Pipeline

```
File Path
    │
    ▼
┌─────────────────┐
│ scan_read_target │ ← not read: marked skipped or unreadable, never clean
│ O_NOFOLLOW       │ ← symlink rejection (>64KB)
│ fstat            │ ← regular file check
│ mmap / read      │ ← mmap (>64KB) or alloc+read; 100MB per file
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Binary Analysis  │ ← entropy, chi-squared, magic bytes, SHA-256
│ detect_file_type │ ← u32 compare (10 formats)
│ detect_polyglot  │ ← also opens as a PDF or a ZIP
│ embedded_program │ ← a whole PE / ELF header inside
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ YARA Engine      │ ← pattern matching + condition evaluation
│ builtin rules    │ ← 18 default detection rules
│ module conditions│ ← pe.is_dll, elf.machine, filesize
│ custom .yar      │ ← user-supplied rules (TOML: library only)
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Escalation       │ ← entropy+polyglot→Critical, executable→High
│ Archive Scan     │ ← ZIP stored, TAR (recursive, depth 3); the rest noted
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Output           │ ← CLI findings, JSON report, Markdown, SARIF
│ Triage (optional)│ ← hoosh LLM classification
└─────────────────┘
```

A library caller can drop known findings from a result: `baseline_from_ignore_file` reads a
list of fingerprints and rule names, and `baseline_filter` applies it. No command does.

## Dependencies

Current as of **1.4.1** (cyrius 6.7.24). Canonical detail — including why the
declaration *shape* of the folded modules matters — lives in
[`docs/development/dependency-watch.md`](../development/dependency-watch.md).

| Dependency | Version | Kind | Purpose |
|-----------|---------|------|---------|
| Cyrius stdlib | 6.7.24 | toolchain | 34 declared modules (string, vec, hashmap, io, fs, net, bayan, ...) |
| sakshi | 2.7.1 | folded stdlib | Structured logging |
| sigil | 3.14.9 | folded stdlib | SHA-256 cryptographic hashing (SHA-NI dispatch) |
| bayan | 1.11.7 | folded stdlib | JSON / TOML / CSV / base64 / bigint |
| bote | 3.9.0 | git dep | MCP tool registry and JSON-RPC dispatch (`dist/bote-core.cyr`) |
| majra | 2.13.1 | git dep | Pub/sub events — **vestigial**, staged + DCE-pruned |
| libro | 2.15.0 | git dep | Audit chain — **vestigial**, staged + DCE-pruned |

Consumer bundles (`dist/phylax.cyr`, `dist/phylax-core.cyr`) carry a
compile-verified requires block; their `.deps` sidecars name only the leaves the
bundle needs (`sakshi math tagged http net sigil bayan fs syscalls` / the same
minus `fs`, since 1.3.1). See CHANGELOG 1.2.8 → Breaking and 1.3.1 → dist bundles.
From 1.4.1 the bundles need cyrius 6.7.21 or later, for `fl_allocator`.
Per-target syscall numbers and flags (`SYS_*`, `O_*`, `STAT_*`, `IN_*`) come
from the stdlib only — phylax defines none (CHANGELOG 1.3.0).

`bayan` (cyrius 6.1.25 carve) supplies the former `json` / `toml` / `csv` /
`base64` / `bigint` stdlib modules.

## Consumers

| Project | Integration |
|---------|-------------|
| **daimon** | Orchestrator — the library has the calls to register phylax as an agent; no command uses them |
| **hoosh** | LLM gateway — triage findings via chat completions |
| **bote** | MCP protocol — the library registers 5 tools for a program that serves them |
| **aegis** | Quarantine — file isolation on threat detection |
| **t-ron** | Complement — output scanning for generated content |

## Memory Model

- **Heap**: Cyrius bump allocator, which grows as needed, for small objects (<64KB). What a scan allocates is kept until the process ends
- **mmap**: `mmap_anon` for large allocations (≥64KB) — OS virtual memory
- **mmap I/O**: `mmap_file_ro` for files >64KB — zero-copy scanning
- **Own files**: 200MB total for the rules, config and STIX files a process loads; scan targets are outside it
- **YARA engine**: Global singleton, created once, reused across all scans

## Security Hardening

| Layer | Mechanism |
|-------|-----------|
| File open | `O_NOFOLLOW` rejects symlinks to files over 64KB |
| File verify | `fstat` confirms regular file |
| Size limits | 100MB per file; 200MB total for phylax's own files |
| Archive bombs | Depth 3, 1024 entries, 100MB expand |
| Path traversal | Quarantine ID validation, agent ID validation |
| Quarantine | Regular files only; names claimed with an exclusive create; index changed under a lock and replaced atomically |
| Pattern DoS | 4096 max match offsets |
| PE/ELF caps | 96 sections (PE), 1024 sections (ELF), 4096 symbols |
| Daemon | Single-threaded, one request per connection |
