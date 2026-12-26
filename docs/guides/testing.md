# Testing Guide

## Running Tests

```bash
# All tests — one binary per module, so a crash in one doesn't poison the rest
for t in tests/*.tcyr; do cyrius test "$t"; done

# A single module
cyrius test tests/test_report.tcyr

# [lib.core] profile smoke test
cyrius test tests/phylax-core.tcyr

# Run benchmarks
cyrius bench tests/phylax.bcyr
cyrius bench tests/phylax-core.bcyr

# Track regressions over time
./scripts/bench-history.sh
```

Each `tests/test_<module>.tcyr` includes `src/lib.cyr` and defines its own
`main()`. `tests/test_cli.tcyr` additionally includes `src/cli.cyr` — its
`main()` shadows cli.cyr's (last definition wins), which is what makes the
argv-facing subcommand helpers reachable from a test. CLI-boundary tests
belong there.

A test that writes files keeps them in one folder under `/tmp`, and its last assertion
removes that folder with `scratch_remove` (`tests/scratch.cyr`).

## Test Groups

| File | Groups | What it tests |
|------|--------|--------------|
| `test_severity.tcyr` | severity, category, errors, parse_severity | Ordering, ranking, names, error codes |
| `test_analyze.tcyr` | entropy, chi_squared, file_detection, tar_detection, polyglot, embedded_program, entropy_by_type | Shannon entropy, chi-squared classification, 9 magic-byte signatures; files that open as two formats, programs inside other files, and what is not reported for ordinary ones |
| `test_rules.tcyr` | eicar, eicar_findings, linux_programs, reverse_shell, scripts, windows_programs, ransom_note, nop_sled, ordinary_files | Every built-in rule: text it must match, alone, and near misses it must not |
| `test_sha256.tcyr` | sha256 | Known values, determinism |
| `test_strings.tcyr` | strings | ASCII + UTF-16 extraction, printable byte checks |
| `test_pe.tcyr` | pe_parser | Not-PE rejection, too-short, minimal valid header, imports |
| `test_elf.tcyr` | elf_parser | Not-ELF rejection, minimal 64-bit header, security features |
| `test_archive.tcyr` | archive, archive_rule_matches, zip_notes, archive_limits_noted | ZIP / TAR / GZIP entry walking |
| `test_yara.tcyr` | yara, yara_engine, yara_toml_rules, yara_at_offset, yara_at_offset_without_bytes, yara_native_rules, yar_syntax_errors, yar_unsupported, yar_errors_per_rule, yar_applied, yar_limits, yar_sha256, engine_find | Engine creation, pattern matching, non-matching; a pattern tied to one offset, for offsets inside, at the end of and far outside the data; one-pass search against 3,600 single searches |
| `test_queue.tcyr` | queue | Empty, enqueue/dequeue, priority ordering, capacity |
| `test_ssdeep.tcyr` | ssdeep | Empty, single byte, determinism |
| `test_tlsh.tcyr` | tlsh | Too-short, varied data, determinism, identical distance |
| `test_utils.tcyr` | memmem, memmem_variants, hex, hex_decode, str_to_int, read_file_sizes | Found / not-found / empty needle; encode and decode; decimal numbers up to and beyond 64 bits; files around the 64 KiB limit |
| `test_report.tcyr` | report_summary, report_json_*, report_sarif_*, report_markdown_*, report_not_scanned | Summary accounting, and each renderer separately — JSON/SARIF output is parsed back with `json_v_parse` and walked field by field, plus metacharacter round-trips, markdown pipe escaping and null-`ScanTarget.data` handling |
| `test_cli.tcyr` | rules_validate, collect_files, run_scan_target, run_scan_rules, path_extension, not_scanned_status, scan_read_budget, scan_exit_code, daemon_response, collect_empty_directory, rules_must_load, rules_before_threads, intel_import, scan_exit_by_content, daemon_reply, daemon_outlives_a_client, answer_is_whole, save_whole_file, rules_fetch, intel_import_full_disk | The argv-cstr → `Str` boundary: `cmd_rules_validate` over valid / unreadable / rule-less / mixed batches, `collect_files`, `run_scan` target typing through all three renderers, `--rules` edge cases, `--extensions` matching; unscanned targets never reported clean, and the exit code and daemon reply that say so; the daemon itself, with a client that hangs up; rules fetched from a forked server, whole and cut short; a disk that takes only a part of the file (a file size limit stands in for it) |
| `test_quarantine.tcyr` | quarantine_id, quarantine_roundtrip, quarantine_release, quarantine_missing, quarantine_symlink, quarantine_collision, quarantine_no_store, quarantine_damaged_index | Id validation + generation, index save→reload round-trip, release-by-id with traversal/unknown-id rejection, missing source, symlink refusal, two managers claiming one name and sharing one index, a damaged index left alone |
| `test_integration.tcyr` | fingerprint, baseline, timestamp, config, scan_pipeline, http_post_roundtrip, http_post_whole_request, http_send_request, http_post_head, daimon_failures_are_seen, triage_text, mcp_scan_handler, mcp_bote_e2e | Cross-module paths: MCP calls through bote's dispatcher, and requests to a forked server on a loopback port |
| `test_hardening.tcyr` | in_bounds, null_inputs_analyze, null_inputs_rules, null_inputs_strings_utils, null_inputs_hashing, null_inputs_parsers, negative_lengths, truncated_headers, pe_names_at_the_end, pe_numbers_at_the_end, elf_interp_bounds, elf_short_entries, archive_hostile | Null and hostile input to every public entry point; offsets in PE and ELF files that lead outside the file |
| `test_platform.tcyr` | platform_constants, inotify_live, symlink_refused | This target's syscall numbers and flags, live |
| `test_alloc_scope.tcyr` | first_use_in_a_scope, scope_rewound, every_scope_taken, heap_reset | What phylax keeps between calls survives a caller's `alloc_push` / `alloc_pop` and `alloc_reset` |
| `phylax-core.tcyr` | core_* | `[lib.core]` compiles standalone and its primitives behave |

Renderer and quarantine coverage is deliberately assertion-heavy: through
1.2.5 `test_report.tcyr` held two assertions and exercised only
`report_render_markdown` on an empty report, which hid SIGSEGVs in both other
renderers and in markdown-with-findings. See the 1.2.6 CHANGELOG entry.

## Benchmarks (19 groups)

| Group | What it measures |
|-------|-----------------|
| entropy_1k | Shannon entropy on 1KB |
| entropy_1m | Shannon entropy on 1MB |
| chi_squared | Chi-squared on 4KB |
| file_detection | Magic bytes detection |
| sha256_4k | SHA-256 on 4KB |
| memmem_4k | Byte search in 4KB |
| hex_encode_256 | Hex encoding 256 bytes |
| extract_ascii | String extraction from 4KB |
| ssdeep_4k | SSDEEP hash on 4KB |
| tlsh_1k | TLSH hash on 1KB |
| queue_enqueue | 1000 enqueue operations |
| queue_dequeue | 1000 enqueue + dequeue |
| report_json_100 | `report_render_json` on a 100-finding report |
| report_sarif_100 | `report_render_sarif` on a 100-finding report |
| report_markdown_100 | `report_render_markdown` on a 100-finding report |
| ssdeep_compare | Comparing two SSDEEP digests |
| tlsh_distance | Distance of two TLSH digests |
| yara_parse_rules | Parsing a two-rule `.yar` source |
| builtin_rules_64k | All built-in rules over 64 KiB that match none |

## Fuzzing

```bash
cyrius fuzz            # every tests/*.fcyr
cyrius fuzz --poison   # with freed and unused heap filled with a pattern
```

## Testing Patterns

- **Edge cases**: empty input, truncated data, oversized files
- **Error paths**: invalid hex, bad patterns, unknown conditions, path traversal
- **Security**: agent_id validation, quarantine path traversal rejection
- **Bounds checking**: every parser tested with too-short data
- **Determinism**: hash functions tested for reproducibility
- **Built-in rules**: a true positive, a near miss, and a false-positive count on clean files before a rule is accepted ([how](built-in-rules.md#adding-a-rule))
