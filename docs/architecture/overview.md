# Architecture Overview

## Design Principles

1. **Single flat binary** — all code in `src/phylax.cyr`, compiled to one static ELF
2. **Zero external runtime** — Cyrius 5.1.7, no libc, no LLVM, no interpreter
3. **Extensible rules** — YARA-compatible TOML + native .yar syntax with module conditions
4. **AI-native** — hoosh LLM triage, daimon orchestration, bote MCP tools
5. **Watch-first** — inotify filesystem monitoring for real-time detection
6. **Defense in depth** — O_NOFOLLOW, fstat, allocation limits, bomb protection

## Source Layout

```
src/
├── phylax.cyr       Library (8,500+ lines — all modules)
└── main.cyr         Entry point (includes phylax.cyr)

tests/
├── phylax.tcyr      Test suite (120+ assertions)
├── phylax.bcyr      Benchmarks (12 groups)
└── phylax.fcyr      Fuzz harness

```

## Module Map (within phylax.cyr)

```
Constants & Enums ─── Severity, Category, FileType, Error codes
        │
Structs ──────────── ThreatFinding, ScanResult, ScanConfig, BinaryAnalysis,
        │             Baseline, ScanTarget
        │
Utilities ────────── hex_encode, memmem, str_lower, str_to_cstr, phylax_alloc,
        │             phylax_read_file (mmap + O_NOFOLLOW), phylax_timestamp
        │
Analysis ─────────── shannon_entropy, chi_squared, classify_randomness,
        │             detect_file_type (10 formats), detect_polyglot, embedded_program,
        │             sha256 (via sigil), escalate_severity, section_entropy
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
│ custom .yar/.toml│ ← user-supplied rules
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Escalation       │ ← entropy+polyglot→Critical, executable→High
│ Archive Scan     │ ← ZIP stored, TAR (recursive, depth 3); the rest noted
│ Baseline Filter  │ ← .phylax-ignore suppression
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│ Output           │ ← CLI findings, JSON report, Markdown, SARIF
│ Triage (optional)│ ← hoosh LLM classification
│ Fingerprint      │ ← SHA-256 dedup for baseline
└─────────────────┘
```

## Dependencies

Current as of **1.3.2** (cyrius 6.7.18). Canonical detail — including why the
declaration *shape* of the folded modules matters — lives in
[`docs/development/dependency-watch.md`](../development/dependency-watch.md).

| Dependency | Version | Kind | Purpose |
|-----------|---------|------|---------|
| Cyrius stdlib | 6.7.18 | toolchain | 34 declared modules (string, vec, hashmap, io, fs, net, bayan, ...) |
| sakshi | 2.5.10 | folded stdlib | Structured logging |
| sigil | 3.13.15 | folded stdlib | SHA-256 cryptographic hashing (SHA-NI dispatch) |
| bayan | 1.11.1 | folded stdlib | JSON / TOML / CSV / base64 / bigint |
| bote | 3.8.11 | git dep | MCP tool registry and JSON-RPC dispatch (`dist/bote-core.cyr`) |
| majra | 2.13.0 | git dep | Pub/sub events — **vestigial**, staged + DCE-pruned |
| libro | 2.11.3 | git dep | Audit chain — **vestigial**, staged + DCE-pruned |

Consumer bundles (`dist/phylax.cyr`, `dist/phylax-core.cyr`) carry a
compile-verified requires block; their `.deps` sidecars name only the leaves the
bundle needs (`sakshi math tagged http net sigil bayan fs syscalls` / the same
minus `fs` at 1.3.1). See CHANGELOG 1.2.8 → Breaking and 1.3.1 → dist bundles.
Per-target syscall numbers and flags (`SYS_*`, `O_*`, `STAT_*`, `IN_*`) come
from the stdlib only — phylax defines none (CHANGELOG 1.3.0).

`bayan` (cyrius 6.1.25 carve) supplies the former `json` / `toml` / `csv` /
`base64` / `bigint` stdlib modules.

## Consumers

| Project | Integration |
|---------|-------------|
| **daimon** | Orchestrator — phylax registers as threat-scanning agent |
| **hoosh** | LLM gateway — triage findings via chat completions |
| **bote** | MCP protocol — 5 registered tools for external access |
| **aegis** | Quarantine — file isolation on threat detection |
| **t-ron** | Complement — output scanning for generated content |

## Memory Model

- **Heap**: Cyrius bump allocator (~21MB) for small objects (<64KB)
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
| Daemon | Single-threaded, per-connection isolation |
