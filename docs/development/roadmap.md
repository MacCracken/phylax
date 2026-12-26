# Roadmap

## Completed

### v0.7.5 — Cyrius Port (2026-04-16)
- Full port from Rust (14,133 lines) to Cyrius
- 86 tests, 804KB binary, all 22 modules ported

### v0.8.0 — Feature Parity (2026-04-16)
- YARA module conditions (pe.*/elf.*)
- Config file (phylax.toml)
- CI pipeline gating (--severity-threshold, --exit-code)
- Timestamp formatting, queue binary heap, file detection u32

### v0.8.1 — mmap I/O (2026-04-16)
- Memory-mapped file access, 100MB limit (was 1MB)

### v0.8.2 — Parallel Scanning (2026-04-16)
- 4-thread worker pool for multi-file scans

### v0.8.3 — Archive Scanning (2026-04-16)
- ZIP stored entry scanning with recursive detection
- GZIP detection (deflate decompression pending)
- Bomb protection (depth 3, 1024 entries, 100MB expand)

### v0.9.0 — Hardening & Daemon (2026-04-16)
- O_NOFOLLOW + fstat scan hardening
- Per-scan allocation limits (200MB)
- Unix domain socket daemon mode
- Directory recursion fix (Str path plumbing)
- Rules fetch from URL
- Progress indicator for multi-file scans

### v1.2.6 — P(-1) Closeout (2026-08-23)
- Hostile-input sweep of every public entry point: 17 of 29 probed calls
  segfaulted on a null buffer/handle; all now return their empty-case sentinel
- **OOB read in the ELF parser** (`read_strtab_entry`) — upper-bound-only check
  let a negative, file-derived offset read below the buffer. Found as a real
  SIGSEGV with a `PROT_NONE` guard page, not inferred
- Shared `in_bounds(off, need, data_len)` now backs ~20 offset tests in
  `pe.cyr`/`elf.cyr`; rejects negatives and cannot overflow
- `hex_encode`/`str_to_int`/`str_contains` → `phylax_`-prefixed; closes a
  return-type mismatch with sigil's `hex_encode` (Str vs cstr) reachable inside
  sigil's own `sha256_hex`. Phylax-side duplicate-fn warnings 6 → 0
- tlsh_distance segfault issue closed — does not reproduce on cyrius 6.5.35
- Suite 188 → **404 assertions across 18 files**; 0 over-reads across 6,306
  guard-page combinations; ADR 0002 records the contract

### v1.2.8 — cyrius 6.6.20 + three pre-existing defects (2026-11-03)
- cyrius 6.6.2 → **6.6.20**; majra 2.9.3 / bote 3.3.17 / libro 2.10.8 (newest tags
  pinned to 6.6.20); folded sakshi 2.5.7 / sigil 3.13.10 / bayan 1.5.12
- **Files > 64 KiB were never read** (C-style octal in the `S_ISREG` test is decimal
  in Cyrius) — scan, quarantine, rules/STIX/config loaders, MCP scan tool. Since 0.9
- **`http_post` never connected** (host C string passed as a packed IPv4) — fixed via
  6.6.9's `net_resolve_ipv4`; tested against a forked real listener
- `WATCH_MASK` collapsed to one definition (the dist had shipped 266, the CLI used 394)
- `path =` overrides removed — local builds had been vendoring sibling working trees
- Sidecars compile-verified (34 → 5 / 22 → 4); `lib/math.cyr` include seeds aarch64
- Suite 404 → **421 across 18 files**, also 421/421 on aarch64 under qemu
- Binary 915,728 → 866,640 B; 232 duplicate-fn warnings → 0

### v1.3.0 — cyrius 6.7.9 + aarch64 correctness (2026-11-04)
- cyrius 6.6.20 → **6.7.9**; majra 2.12.0 / bote 3.4.10 / libro 2.11.0 (newest
  tags pinned to 6.7.9); folded sakshi 2.5.8 / sigil 3.13.11 / bayan 1.5.13
- **aarch64 correct, not just compiling:** phylax's x86 `SYS_*` / `O_NOFOLLOW`
  globals overrode the stdlib's per-target values program-wide → `phylax watch`
  got `-ENOSYS`, the mmap path followed symlinks. 19 names removed; daemon on
  stdlib `sys_*` wrappers; x86 peer guard back to `CYRIUS_ARCH_X86`
- `tests/test_platform.tcyr` (14, live per-target checks); suite **441 / 19 files
  on x86_64 and aarch64**; CI runs the suite under qemu; releases ship aarch64
- CI/release check the lock with `cyrius deps --locked` before anything writes it
- `F64_255` / `F64_ONE` removed (mabda `const` collision for consumers)
- ⚠ DCE binary 866 KB → 2.36 MB: compaction cap (fixed in cyrius 6.7.14)

### v1.3.1 — cyrius 6.7.18 + deps latest; bayan key-type fixes (2026-11-04)
- cyrius 6.7.9 → **6.7.18**; majra 2.13.0 / bote 3.8.6 / libro 2.11.3 (latest);
  folded sakshi 2.5.10 / sigil 3.13.15 / bayan 1.11.1
- **The MCP surface never worked:** bote refused all five tools (Str names, a
  JSON string where a ToolSchema object belongs) and `phylax_scan` SIGSEGV'd on
  bote's raw-JSON arguments — fixed; tested end to end through bote's dispatcher
- **TOML YARA rules loaded no fields; the config file was never read** —
  Str keys passed to bayan's cstr-keyed `toml_get` (exposed by bayan 1.11.1's
  typed keys) — fixed with `_by_cstr` lookups
- Binary 2.36 MB → **914 KB** (6.7.14 removed the DCE compaction cap); build
  warnings 3 → 1; sidecars now name sigil/bayan/tagged themselves
- `sakshi` seeded into the sidecars (it reached consumers only via vestigial libro)
- Suite 441 → **479 / 19 files, on x86_64 and aarch64**

### v1.3.2 — bote 3.8.11 (2026-11-04)
- bote 3.8.6 → **3.8.11** (libro/majra already at its pins; cyrius unchanged).
  No source change: the 11 bote fns phylax calls are unchanged.
- `mcp_bote_e2e` now pins bote's argument checking for phylax's tools (enum,
  required, type, duplicate keys) — bote's schema enforcement moves each release
- Suite 479 → **483**, on x86_64 and aarch64; binary 914 KB → 918 KB

### v1.3.3 — config applied; `.yar` rules load (2026-11-04)
- Config values now take effect: flag > config file > default for
  `rules_path`, `max_file_size` (validated, clamped) and the hoosh URL;
  `phylax status` shows them; `$HOME` overflow in the loader fixed
- **No `.yar` rule had ever loaded**: the lexer passed lengths to
  `str_substr`, which takes an end index; `$name` lookups used a cstr-keyed
  map; `--rules` was re-added per file (k copies on file k) — all fixed
- Same `str_substr` bug in `ssdeep_compare` / `tlsh_distance` — fixed
- Suite 483 → **523**, on x86_64 and aarch64; 14 end-to-end config checks

### v1.3.4 — unscanned is not clean; runs on agnos (2026-12-10)
- **Unread files were reported clean** by `scan`, `report` and the daemon, and after
  200 MB of reading nothing was read at all. Now `[error]` / `[skipped]`, exit 2, and
  a daemon error reply
- **Quarantine:** symlinks refused; names claimed exclusively, so two managers cannot
  overwrite each other's file
- **agnos:** builds, and runs on the real kernel (`src/agnos_compat.cyr`)
- Suite 523 → **575**, on x86_64 and aarch64

### v1.3.5 — requested rules always apply; quarantine index locked (2026-12-10)
- **`--rules` raced the worker threads:** scans of four or more files reported matches as
  `[ok]` in 297 of 300 runs. Rules now load first, and an unreadable rules file stops the
  command
- **Quarantine index:** changed under a lock, re-read and replaced atomically; concurrent
  managers keep every record, and a move that cannot be recorded is undone
- **`.yar` parser reports errors** with their line and refuses the file; it skipped unknown
  syntax or took it as true, and `rules validate` passed it. String escapes decoded
- **`phylax intel import` rules match their hash**, through `hash.sha256(0, filesize)`; they
  matched every file. Rule matches inside archives are named
- **An archive not scanned in full says so**; compressed and encrypted ZIP entries were `[ok]`
- Suite 575 → **786**, on x86_64 and aarch64

### v1.4.0 — EICAR, a starter rule set, quiet on ordinary programs (2026-12-10)
- **`EicarTestFile`** and 13 new rules (18 in all), each with a source, a true positive, near
  misses and a measured false-positive count: `docs/guides/built-in-rules.md`
- **What a file is, is not a finding** (ADR 0003): `IsPE` / `IsELF` removed, type in the JSON
  report; `scan` exits 0 on ordinary programs. Partly scanned archives still exit 1
- **Polyglot and embedded-program checks read headers** instead of looking for magic numbers;
  209 of 2,301 files in one `/usr/bin` had been HIGH or CRITICAL
- **One search pass for all patterns**: 3.35 ms → 0.15 ms per 64 KiB, with more rules
- Suite 786 → **979**, on x86_64 and aarch64; 783 of them on agnos in QEMU

### v1.4.1 — cyrius 6.7.24, and files built to crash the scanner (2026-12-24)
- cyrius 6.7.18 → **6.7.24**; bote 3.9.0 / majra 2.13.1 / libro 2.15.0; folded
  sakshi 2.7.1 / sigil 3.14.9 / bayan 1.11.7
- **A crafted ELF file ended `phylax scan` with SIGSEGV**; four PE names and the ELF
  header tables were read past the end of the file
- **What phylax keeps survives the caller's allocation scopes** (cyrius 6.7.19)
- **A client that hung up ended the daemon**; `rules fetch` saved half a file, and lost the
  old one when the disk was full; `http_post` could send half a body, and named no port in
  `Host`
- **`at_offset` in TOML rules** (library): an offset near the largest i64 ended the scan with
  SIGSEGV; larger ones wrapped, `nocase` was ignored, and findings named other places
- `scripts/check-names.sh` holds ADR 0002's name rule in CI. The 6.7.24 library had just
  made one of phylax's names a hard error for a program that also uses sankoch
- Suite 979 → **1,197**, on x86_64 and aarch64; x86_64 binary 957 KB → 329 KB

## Backlog

### What phylax still does not detect
The starter set is small on purpose. In the order that would help most:
- **Contents of compressed files.** Nothing inside a deflated ZIP, a GZIP, zstd, xz or 7z is
  seen (see v0.9.3 below). Most malware arrives compressed.
- **Variants.** Rules are exact text. Regular expressions and hex wildcards in `.yar` files
  would allow rules that survive a changed variable or address (see "CLI rules files").
- **Most known malware.** No signature set and no feed. A source with a license that allows
  redistribution has to be chosen first; `phylax intel import` already takes hash lists.
- **Whole classes without a rule:** Office macros, PDF scripts, macOS programs, Java and
  Android packages, Linux kernel rootkits, altered configuration.
- **Detection rate is unknown.** No rule has been run against real samples. That needs an
  isolated machine and a sample source, and is the first thing to do before adding more rules.

### Compressed formats phylax does not recognize
- zstd, xz, bzip2 and 7z are reported as `high_entropy` (MEDIUM): 12,509 of the 12,970 such
  findings on clean files. They should be known types with the INFO note that GZIP has.

### ~~v0.9.1 — TAR Support~~ (DONE)
- TAR headers are parsed and the files inside are scanned (`tar_scan_entries` in `src/archive.cyr`).

### v0.9.2 — Threat Intel
- STIX/TAXII JSON indicator import
- Convert indicators to YARA rules
- MalwareBazaar SHA-256 hash feed

### v0.9.3 — Deflate Decompression
- GZIP/ZIP deflate decompression for compressed entry scanning
- ~~Inflate algorithm implementation in Cyrius~~ — not needed. The stdlib's `sankoch` has
  `gzip_decompress_capped` and `deflate_decompress_with_ratio_cap` (checked in cyrius
  6.7.24); use the capped forms, the input is untrusted. It also has zstd, xz and bzip2,
  and no 7z container reader. What is left is phylax's: the output limits per archive,
  the entries inside, and the tests.

### ~~Dep hygiene — drop transitive agnosys~~ (RESOLVED)
- Closed by the ordinary pin sweeps: sigil 3.8.1 internalized its trust/firmware
  modules and dropped `[deps.agnosys]`, and phylax has been well past that tag
  for several releases (3.12.9 as of 1.2.5). No transitive agnosys edge remains.

### ~~Fix the JSON and SARIF report renderers (SIGSEGV)~~ (RESOLVED)
- Fixed on main immediately after the 1.2.5 sweep — see the CHANGELOG
  `[1.2.6]` section and `docs/adr/0001-string-and-json-representation-boundaries.md`.
- Root cause was two representation mistakes, not one: raw argv C-strings handed
  to functions expecting `Str` fat pointers, and a HashMap handed to `json_build`,
  which wants a flat `Vec` of `{key, value}` pairs. Both classes were also live in
  `quarantine.cyr` and `integration.cyr`.
- The pass found **three more crashes** than the original filing: markdown itself
  segfaulted once a scan produced a finding (the empty-report case was the only
  one the old test covered), `Session`/`Generated` rendered as pointer values, and
  `phylax <unknown-command>` crashed on certain argument lengths.
- Renderers now build a `json_v_*` tagged-value tree, so nesting, numbers and
  booleans are real and strings are escaped at build time. Verified: output parses
  as JSON, and the SARIF is valid 2.1.0 with a boolean `executionSuccessful`.
- Coverage: suite **188 → 342 assertions across 15 → 17 files**; JSON/SARIF output
  is parsed back rather than length-checked.

### Dep pruning — the vestigial majra/libro blocks
- `[deps.majra]` and `[deps.libro]` are referenced by nothing in phylax's link
  closure (staged, DCE-pruned) and have been flagged for a dedicated pruning
  pass since 1.2.4.
- ⚠ Measured at 1.2.5: **simply deleting the two blocks does not help.** The
  pull survives transitively through bote, phylax loses control of the
  versions, and a *larger* majra bundle is staged (locked files 65 → 79).
- Measured again at 1.4.1 (cyrius 6.7.24, bote 3.9.0): still no help. The locked files
  go from 69 to 68, but bote's own majra (`dist/majra.cyr`, 240,791 bytes) is staged in
  place of the two small modules, the x86_64 binary is 480 bytes larger, and five
  warnings appear. Four are for values: majra numbers `PRIORITY_CRITICAL` … `PRIORITY_LOW`
  from 0 up, `src/queue.cyr` from 3 down. One is for a function: majra has an `err_name`
  too, and phylax's (`src/types.cyr`) replaces it. It needs bote to make the two deps
  optional for `bote-core`.
- ~~The sigil double-stage~~ — **RESOLVED by cyrius 6.6.11** (S2): a git dep's
  thin sigil files are no longer vendored when `sigil` is a stdlib leaf. At 1.2.8
  the `lib/sigil_*.cyr` leaves are gone and the 232 duplicate-fn warnings with them.

### ~~aarch64 correctness~~ (DONE at 1.3.0)
- x86-hardcoded `SYS_*` / `O_*` / `IN_*` globals removed from `src/types.cyr`;
  daemon moved to stdlib wrappers; duplicate aarch64 `sys_rename` removed; CI's
  aarch64 step fixed (`cycc_aarch64`) and now runs the suite under qemu.
  `tests/test_platform.tcyr` keeps it honest. See CHANGELOG 1.3.0.

### ~~Binary size — the DCE compaction cap~~ (x86 RESOLVED at 1.3.1)
- cyrius 6.7.14 removed the 4,096-run cap; at 1.3.1 on 6.7.18 the x86_64 binary
  is 914 KB again (it was 2.36 MB at 1.3.0).
- Remaining: **aarch64 does not compact at all** ("no compaction repair model
  yet", still so in cyrius 6.7.24), so the aarch64 binary is 2.51 MB at 1.4.1 (3.43 MB
  at 1.4.0) where the x86_64 one is 329 KB. Toolchain-side.

### ~~Config file has no effect~~ (DONE at 1.3.3)
- The `CFG_*` values are applied with flag > config > default, and shown by
  `phylax status`. `[daimon] url` is read and shown but no CLI command contacts
  daimon — wire it only with a feature that needs it.

### CLI rules files beyond `.yar`
- `--rules` / `rules_path` take `.yar` only; TOML rules load through
  `yara_engine_load_rules_toml` (library API). Dispatch on extension if wanted.
- YARA syntax still missing from the `.yar` parser (reported as an error since 1.3.5):
  regular expressions, hex wildcards / jumps / alternatives, `wide`, `fullword`, `$a at N`,
  `#a`, `any of ($a*)`, `uint16(…)`. Most published rule sets need several of these.
- A `filesize` in `KB` or `MB` is multiplied without a check (`yar_parse_size`). From 8 EiB
  on, `8796093022208MB`, the number wraps and the comparison can be wrong. It should be an error,
  as a number that is too large by itself is.

### `--exit-code` takes any number
- Only the lowest byte of an exit code reaches the shell, so `--exit-code 256` makes a scan
  with findings exit 0, and so does every number below the smallest 64-bit one. `cmd_scan`
  should refuse what is not 1 to 255.

### Quarantine callers
- Releasing a file replaces whatever is now at its original path.
- Nothing calls quarantine yet: no CLI subcommand, and the MCP tool has no handler.

### TOML rule pattern type `regex`
- The TOML loader treats every pattern type other than `hex` as a literal
  string, so a `type = "regex"` pattern is matched literally. phylax has no regular
  expressions (the `.yar` parser refuses them), so either they come to both, or this
  loader refuses the type too.

### Outbound HTTP
- ~~Partial sends, `Host` without its port, SIGPIPE in the daemon's reply~~ — DONE at 1.4.1.
- **`http_post` has no deadline.** A server that accepts and never answers holds
  `scan --triage` for as long as it likes. The stdlib's `http_get` gives up after 5 s of
  silence; a model may think for longer, so the limit has to be chosen, and probably
  configured.
- **`rules fetch` takes `http://` only, and 64 KiB at most.** Rules should not travel
  unprotected. TLS brings a much larger program, so it needs a decision; until then,
  download with another tool and check with `rules validate`.
- **An answer without a `Content-Length` is saved even when its connection broke.** The HTTP
  client of cyrius 6.7.24 does not tell a reset from the end; the one of 6.8.3 does. After a
  move there, `http_answer_is_whole` in `src/cli.cyr` can go.

### Folders with links that lead back
- `scan`, `report` and `collect_files` follow a link to a folder, also to one they are in. One
  such link scans its files 41 times, until the kernel refuses the path; two in one folder
  double the paths at each of these steps, and a scan of such a folder was still running
  after a minute (both measured at 1.4.1, and 1.4.0 does the same). Looking at each
  folder once stops both. It also means that a file which can be reached by two names is
  listed under one of them, so which name that is has to be decided.

### Long-running processes
- `daemon` and `watch` never give back what a scan allocated: 200 requests for one file of
  1 MB took the daemon from 4 MB of memory to 202 MB (1.4.1). An allocation scope around each
  scan (`alloc_push`, cyrius 6.7.19) and an `munmap` for the mapped file would do it. What
  phylax keeps between scans is out of the scope's reach since 1.4.1.
- The daemon reads each request without a deadline, so a client that says nothing holds up the
  others.

### The daimon client
`src/integration.cyr` speaks an interface that daimon 2.5.6 does not have, read in its
source on 2026-12-24. Nothing in the CLI calls these functions, so this is library only.
- `daimon_register` posts to `/v1/agents/register` and reads `agent_id`. daimon takes
  `POST /v1/agents` and answers with a numeric `id`.
- `daimon_heartbeat` posts to `/v1/agents/{id}/heartbeat`, for which daimon has no route.
- `daimon_deregister` posts to `/v1/agents/{id}/deregister`. daimon takes
  `DELETE /v1/agents/{id}`, and `http_post` can only POST.
Settle the interface with daimon first, then change the client, the integration guide and
the tests in one step.

### TLSH digests come from a wrongly sorted list
- The insertion sort in `tlsh_hash` writes the key to slot 0 when it should stop above
  it: 5, 9, 7, 1, 8 becomes 8, 7, 9, 9, 9. The quartiles are read from that list, so a
  digest is stable and comparable with phylax's own, but it is not what the algorithm
  asks for. A repair changes every digest, and with it every stored one: it needs a
  minor version and a note, and is the time to compare with the reference
  implementation's test vectors.

### CI gate gaps
- ~~CI ran `cyrius deps` before `--verify`, so a missing lock row could not fail
  the gate~~ — closed at 1.3.0 with `cyrius deps --locked` run first.
- Nothing builds a *consumer* of `dist/phylax*.cyr`; 1.2.8, 1.3.0 and 1.4.1 did it by
  hand in scratch (`CYRIUS_LOCAL=1` for the `path` override since 6.7.6). A tiny
  consumer job would make the sidecar contract a gate.
- ~~Nothing gates ADR 0002's name rule~~ — closed at 1.4.1 by `scripts/check-names.sh`,
  which reads the vendored `lib/` and the whole library of the pinned cyrius. majra's
  full bundle is in neither, and a program that links it beside phylax gets five names twice,
  of which the last definition wins everywhere. The four `PRIORITY_*` values of
  `src/queue.cyr` differ from majra's. `err_name` of `src/types.cyr`, which is in the `core`
  bundle too, returns a `Str` where majra's returns a C string: the case that ADR 0002's
  rule 3 is about. Renaming them in phylax is a breaking change.

## v1.0 Criteria

- All v0.9.x items complete
- ~~Heap management: mmap_anon for large allocs~~ — done on Linux: files are mapped and large
  buffers come from `mmap_anon` (agnos has neither, `src/agnos_compat.cyr`)
- ~~cc5 register spill fix for exit code propagation~~ — dropped: it was not a compiler bug
  (`docs/bugs/cc5-register-spill-response.md`)
- 95%+ test coverage
- Benchmark parity within 5x for core operations
- Security audit complete
- Stable CLI interface (no breaking changes after 1.0)
- Documentation: architecture, API reference, integration guide

## Non-goals

- Full antivirus engine (not a replacement for ClamAV)
- Network packet inspection (out of scope)
- Kernel-level monitoring (userspace only)
- WASM plugin system (reconsider post-v1)

## ~~Moving the cyrius pin to 6.6.6~~ (DONE — superseded by the 6.6.20 bump at 1.2.8)

All four findings of the 6.6.6 plan are closed:

- **Windows `O_TRUNC` on report writes** (`src/cli.cyr` `sys_open(path, 577, 420)`)
  — fixed in the compiler at 6.6.6; the pin bump was the whole fix.
- **`WATCH_MASK` declared twice with different values** — collapsed to one
  definition in `src/types.cyr` (394 = `0x18A`, the value the CLI always used) at
  1.2.8; regression-tested in `tests/test_cli.tcyr`. 6.6.20 is the first
  toolchain to flag it ("redefined with conflicting value").
- **`scan_result_highest_severity` pair-return warning** — not emitted on 6.6.20
  (6.6.9 removed the nullary-`None()` false positive), and the function has no
  callers in phylax.
- **"Confirm the diagnostic count is still 236"** — it is now **3**: 232 of the
  236 were libro's duplicate sigil leaves, which 6.6.11 stopped vendoring.

## Adopting cmdit (CLI parsing)

**Demand-gated, not a forced sweep.** phylax is a Tier-2 verb tool in the
2026-06-25 ecosystem CLI review, and one of the five it found hand-validating
enum flags. The "Stable CLI interface" v1.0 criterion applies, so each visible
delta below needs a CHANGELOG decision. Checked against the tree, not assumed.

### What is hand-rolled, and where

All of it is `src/cli.cyr`, which sits outside both `[lib]` and `[lib.core]`
(`cyrius.cyml:22-60`). No stdlib `flags`.

- **Dispatch** — `streq(argv(1), …)` in `main()` (`:1171-1363`): `help`, `scan`,
  `report`, `watch`, `rules {list|validate|fetch}`, `intel {import}`, `daemon`,
  `status`; `--help`/`-h`/`--version`/`-V` only at `argv(1)` (`:1192-1213`). No
  args → usage, exit **0** (`:1184-1187`); unknown verb or sub-verb → stdout,
  exit **1** (`:1324`, `:1342`, `:1360`). The sub-verbs read raw `argv(3)`/`argv(4)`
  (`:1297-1340`), so `rules list --x` reads a rules file named `--x`.
- **Flags are not verb-scoped.** `arg_find_option`/`arg_has_flag` (`:906-925`)
  search all of argv, first match wins, and a dangling value flag reads as absent.
  `arg_collect_positional` (`:928-961`) drops every `-` token and hard-codes the
  eight value flags to skip their values (`:944-951`) — a ninth not added there
  leaks its value into the path list. Unknown and cross-verb flags pass silently.
- **Enums with no error path** — `--format` → markdown on anything but
  `json`/`sarif` (`:402`); `--severity-threshold` → `parse_severity`
  (`src/yara.cyr:864-872`), case-insensitive, unknown → `info`; `--exit-code`
  maps 0 and non-numeric to 1 (`:1233-1238`).
- **Help drift** — `print_usage` (`:1046-1098`) omits `--severity-threshold` and
  `--exit-code` (documented at `docs/guides/cli-reference.md:29-30`) and
  `rules fetch` (which `:1293` lists), and advertises `--block-size`, which
  `cmd_scan` takes (`:279`) and never reads. `load_config` (`:1112-1165`) fills
  `CFG_*` that nothing reads — a dead cascade, so cmdit lacking one blocks nothing.

### Site → cmdit

- `argv(1)` chain → `cmdit_new("phylax")` + eight `cmdit_verb` + `cmdit_dispatch`;
  `rules`/`intel` re-enter with their own verbs on `cmdit_verb_argv(h)` (depth 2).
- One child handle per flag-taking verb (scan/report/watch/daemon) via
  `cmdit_parse_verb`, each registering only its own flags; the two scanners and
  the skip-list go away.
- `--format` → `cmdit_enum(…, "markdown", "json|markdown|sarif", …)`;
  `--exit-code` → `cmdit_int` (keep 0→1 caller-side, or `cmdit_range` 1..255 as a
  contract change); `--extensions` stays `cmdit_str` + `str_split`.
- Positionals → `cmdit_require_positionals` (scan/watch/validate), `_exact`
  (`intel import`; `report`, which silently uses only its first path, `:1265`),
  `_max` (`rules list` 1, `rules fetch` 2). They come back as raw cstrs, like
  `argv(i)`, so ADR 0001's cstr/Str boundary does not move.

### Gaps (none block)

- [x] ~~**Case-insensitive enum.**~~ cmdit has `cmdit_enum_nocase(h, idx)` since 1.3.6, so
  `--severity-threshold HIGH` stays accepted.
- [ ] **Streams and exit codes.** Help and errors go to stdout and usage errors exit
  1; cmdit renders to stderr and uses 2. Keep `print_usage` (fix the three
  omissions by hand) and the existing messages; decide 1 vs 2 for the new errors
  (usage and default findings already share 1, `cli-reference.md:50-56`).
- [ ] **Offending token.** `Unknown command: X` and both sub-verb messages need X,
  which cmdit keeps internal; rebuild it from the raw argv or take its wording.
- [ ] **CHANGELOG** — unknown, cross-verb and dangling value flags now error;
  `--rules a --rules b` is last-wins; `scan p --help` shows help instead of
  scanning; `--key=value` (ignored today) works.

### The manifest change

Append after `[deps.libro]`, without a `path` line, like the blocks above it.
`"io"`/`"args"` are already listed and there is no `"flags"`:

```
[deps.cmdit]
git = "https://github.com/MacCracken/cmdit.git"
tag = "1.5.3"
modules = ["dist/cmdit.cyr"]
```

- [ ] Re-cut both profiles: neither dist may reference `cmdit_`, and the `.deps`
  sidecars stay unchanged. Git deps stage transitively (the `[deps.libro]` note),
  so check daimon/aegis/t-ron's lockfiles for a DCE-pruned `dist/cmdit.cyr`.

### Tests and the output-identity bar

- [ ] No argv-level test: `tests/test_cli.tcyr` includes `src/cli.cyr` but tests
  the layer below the parser — keep it green, and add a synthetic-argv group
  through `cmdit_dispatch_argv`. `tests/phylax.fcyr` fuzzes parsers, not argv.
- [ ] No golden, and CI only builds (`ci.yml:101-105`). Capture `(stdout, stderr,
  exit)` from the current binary for every verb, sub-verb and flag, the help and
  version forms, no args and unknown (sub-)verbs; diff clean but for the
  CHANGELOG'd deltas.

Pointers: cmdit's `README.md` and `docs/adr/0002-verb-dispatch.md`; stiva's
`src/main.cyr` is the worked verb-tool migration.
