# Threat Model

## Trust Boundaries

| Boundary | Trust Level |
|----------|-------------|
| Scanned files | Untrusted — arbitrary binary content |
| YARA rule files | Semi-trusted — authored by analysts |
| CLI arguments | Semi-trusted — local user input |
| Unix socket clients | Semi-trusted — local processes |
| Daimon HTTP API | Trusted — plain HTTP, wherever the library's caller points it. No command contacts it |
| Hoosh HTTP API | Trusted — plain HTTP, localhost unless `--hoosh-url` or the config file says otherwise |

## Attack Surface

### core
| Vector | Risk | Mitigation |
|--------|------|-----------|
| Scan paths | Reading a file the caller may not see | None in phylax: a path is opened as given, with the rights of the process |
| Symbolic links to files | Scanning something else | Not followed for files over 64 KB, and reported as skipped; followed below that |
| Folders with links that lead back | A scan that does not end | None yet: see "Folders with links that lead back" in the [roadmap](roadmap.md) |
| Oversized files | Memory exhaustion | `max_file_size` limit (50 MB default, 100 MB at most); a larger file is reported as skipped |

### yara
| Vector | Risk | Mitigation |
|--------|------|-----------|
| Malicious regex in rules | ReDoS | There are no regular expressions: a `.yar` file with one is refused |
| Invalid `.yar` rules | A rule that means something else | An error with its line, and nothing of the file is loaded |
| `at_offset` of a TOML rule (library only) | Out-of-bounds read | `in_bounds` refuses an offset outside the data (since 1.4.1) |
| Oversized rule files | Memory exhaustion | 200 MB in all for the files phylax loads for itself; 5000 terms and 100 levels per condition |

### analyze
| Vector | Risk | Mitigation |
|--------|------|-----------|
| Truncated files | Buffer overread | Offset checks before each read (`in_bounds`, [ADR 0002](../adr/0002-untrusted-input-contract.md)) |
| Crafted polyglot files | False negatives | Multiple detection passes |
| Empty input | Division by zero | Returns 0.0 for empty data |

### pe / elf
| Vector | Risk | Mitigation |
|--------|------|-----------|
| Crafted headers | Offsets that are negative or wrap | `in_bounds` refuses both |
| Malformed section tables | Out-of-bounds read | `in_bounds` with the size that is read, also where the file states a smaller one (since 1.4.1) |
| Large counts | Time and memory | Limits: 96 sections, 256 imports and 1024 exports in PE files; 1024 sections and 4096 symbols in ELF files |

### strings
| Vector | Risk | Mitigation |
|--------|------|-----------|
| Large files | Memory from extracted strings | `max_file_size` pre-check |

### hoosh
| Vector | Risk | Mitigation |
|--------|------|-----------|
| Hoosh refuses the connection | No verdict | The finding is printed without a triage line |
| Hoosh accepts and never answers | `scan --triage` waits for ever | None yet: see "Outbound HTTP" in the [roadmap](roadmap.md) |
| Malicious LLM response | Classification injection | JSON parsing with fallback, confidence bounds |

### daimon
| Vector | Risk | Mitigation |
|--------|------|-----------|
| SSRF via base_url | Network access | None in phylax: the library's caller supplies the URL |
| Path traversal in agent_id | URL injection | Rejects `/`, `\` and `..` in agent_id |

### watch
| Vector | Risk | Mitigation |
|--------|------|-----------|
| Symlink loops | Infinite recursion | `--recursive` watches one level of subdirectories |
| Event flood | Time and memory | None yet: every event is a scan, and its memory is kept (see "Long-running processes" in the [roadmap](roadmap.md)) |

### quarantine
| Vector | Risk | Mitigation |
|--------|------|-----------|
| Index corruption | Lost quarantine metadata | Changed under a lock and replaced atomically; a damaged index is refused, not overwritten |
| Cross-filesystem move | The file cannot be moved | An error, and the file stays where it is |

### queue
| Vector | Risk | Mitigation |
|--------|------|-----------|
| Unbounded enqueue | Memory exhaustion | Bounded capacity; `scan_queue_enqueue` returns -1 when full |
| ID overflow | Duplicate request IDs | A 64-bit counter (practically infinite) |

### report
| Vector | Risk | Mitigation |
|--------|------|-----------|
| Pipe characters in markdown | Broken table formatting | Escaped with `\|` in render output |
| Large reports | Memory from many findings | Bounded by scan file count |

### bote MCP tools (library only)
| Vector | Risk | Mitigation |
|--------|------|-----------|
| Any path via `phylax_scan` | Learning about a file | None in phylax: it answers with the type, SHA-256 and size of any file the server can read, and whether its entropy is suspicious, never with its contents |
| Unvalidated tool arguments | Injection | Schema validation by bote before the handler runs |

### daemon (Unix socket)
| Vector | Risk | Mitigation |
|--------|------|-----------|
| Any path from a client | Scanning files the client may not read | Only the count of findings goes back, or why there was no scan. Connecting needs write permission on the socket, which the usual umask gives to the daemon's own user |
| Oversized requests | Memory exhaustion | At most 4095 bytes of a request are read |
| Client connects and sends nothing | Later clients wait | None yet: one client at a time, no deadline |
| Many requests | Memory exhaustion | None yet: the memory of every scan is kept (see "Long-running processes" in the [roadmap](roadmap.md)) |
| Client hangs up before the reply | SIGPIPE ends the daemon | Reply sent without raising it (since 1.4.1) |

## Memory Safety

Cyrius reads memory directly. What keeps a parser inside the file is the offset check in
front of each read ([ADR 0002](../adr/0002-untrusted-input-contract.md)), held by
`tests/test_hardening.tcyr`.

## Supply Chain

- `cyrius lint` — static analysis for common issues
- `cyrius vet` — include verification
- `cyrius deny` — policy enforcement
- sakshi and sigil come with the pinned toolchain; the git deps are bote, majra and libro — all AGNOS-maintained
