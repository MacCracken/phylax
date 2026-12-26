# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.7.x   | Yes       |
| < 0.7   | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in Phylax:

1. **Do not** open a public GitHub issue
2. Use [GitHub Security Advisories](https://github.com/MacCracken/phylax/security/advisories/new) to report privately
3. Include: description, steps to reproduce, impact assessment
4. **Response SLA**: acknowledgement within 48 hours, fix within 14 days for critical issues
5. We will coordinate disclosure timing with you

## Scope

Phylax is a threat detection engine that processes untrusted binary data. Security-relevant areas:

| Area | Risk | Mitigation |
|------|------|-----------|
| YARA rule files | Rules that never end, or mean something else | No regular expressions; conditions of limited size; a file with an error is refused whole |
| File scanning | Symlink following, very large files | Links to files over 64 KB are not followed; `max_file_size`. A path is opened with the rights of the process. Folders with links that lead back are not caught yet |
| PE/ELF parsing | Integer overflow, out-of-bounds | Bounds-checked `load8/16/32/64` with offset validation |
| String extraction | Memory from large files | `max_file_size` pre-check |
| Entropy analysis | Memory exhaustion on large files | `max_file_size` config (default 50 MB) |
| Magic bytes detection | Buffer overread on truncated files | Bounds-checked buffer access |
| Hoosh HTTP client | A server that never answers, response injection | No deadline yet; JSON parsing with fallback, confidence bounds |
| Daimon HTTP client | SSRF, URL injection | agent_id validation; the URL is the caller's |
| Quarantine index | Corruption, lost records | Changed under a lock and replaced atomically; a damaged index is refused |
| Watch mode, daemon | Event flood, memory | None yet: each event or request is a scan, and its memory is kept |

## Security Practices

- No `unsafe` code — Cyrius provides direct memory access with explicit bounds checking
- CI runs `cyrius lint` (static analysis)
- CI runs `cyrius vet` (include verification)
- `cyrius deny` (policy enforcement) is part of the cleanliness check before a release, not of CI
- `cyrius fuzz` runs file detection, the PE and ELF parsers, the built-in rules and string extraction
- Scan targets respect `max_file_size`; the files phylax loads for itself are limited to 200 MB in all
- Pattern matching uses bounded iteration (4096 max match offsets)
- PE section count capped to 96, ELF to 1024, symbols to 4096
- Path traversal rejection on quarantine IDs and agent IDs
- No panicking paths in production code

## Threat Model

See [docs/development/threat-model.md](docs/development/threat-model.md) for the full threat model including attack surface analysis per module.
