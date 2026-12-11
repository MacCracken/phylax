# ADR 0003 — What a file is, is not a finding

- **Status**: Accepted
- **Date**: 2026-12-10
- **Context**: `phylax scan` exited 1 on every ordinary program

## Context

`phylax scan` exits 1 when a finding reaches the severity threshold, and the default
threshold is INFO. Two built-in rules, `IsPE` and `IsELF`, were INFO findings that said what
a file was. So every program "had a finding": on one machine's `/usr/bin` 1.3.5 printed `[!]`
for 1,969 of 2,301 files. Exit code 1 carried no information, `phylax watch` raised an alert
for every program written, and the daemon answered `"findings":1` for `/bin/ls`.

INFO has one other use. Since 1.3.5 an archive that was not scanned in full gets an INFO
finding, so that it is not mistaken for a clean one.

## Options

**A. Raise the default threshold to LOW.** One line. Measured and reasoned through:

| | A: threshold LOW | B: type is not a finding |
|---|---|---|
| `scan` on an ordinary program | exits 0, still prints `[!]` | exits 0, prints `[ok]` |
| `report`, `watch`, daemon | unchanged: they have no threshold, so every program is still a finding | no finding |
| An archive that was not scanned in full | **exits 0** | exits 1, as in 1.3.5 |
| Any later INFO note | silent by default | heard by default |

A fixes one of four places and breaks the guarantee 1.3.5 added: a partly scanned archive
would look clean to any script that reads the exit code. Exempting that note from the
threshold would work, and would leave an INFO level that sometimes counts.

**B. Stop reporting the type as a finding,** and keep the threshold.

## Decision

**B.** A finding is something a person might act on. "This is an ELF file" is a property.

- `IsPE` and `IsELF` are gone. The type is `ScanResult.file_type`, and `file_type` in the
  JSON report.
- The default threshold stays INFO, so every finding counts unless the caller says otherwise.
- The note about an archive that was not scanned in full stays an INFO finding and still
  exits 1.

Neither option was enough alone. 212 of those 2,301 files also had a finding above INFO,
209 of them `polyglot_file`, rated HIGH or CRITICAL because the two bytes `MZ` occur
somewhere in most large files. The same principle applies: a property that ordinary files
have is not evidence.

- **A second format is reported only when the file opens as one.** `polyglot_file` reads the
  structure a reader uses (a PDF header in the first 1024 bytes, a ZIP end record at the
  end). A program inside another kind of file is reported as what it is, `EmbeddedPE` or
  `EmbeddedELF`, when its whole header is there.
- **High entropy is not reported for formats compressed by design** (ZIP, GZIP, PNG, JPEG).
  There it repeats the type. It stays for formats phylax does not know, where it is the only
  sign that the contents were not understood.

After the change the same scan of `/usr/bin` has 1 finding, on a program that is 83%
compressed web pages, and the agnos tools have none once phylax itself is rebuilt (1.3.5
contains the text its own ransom-note rule looks for).

## Consequences

- Exit codes change, which is breaking: `scan` exits 0 for an ordinary ELF or PE file. The
  CHANGELOG has the migration, a four-line rule for anyone who used `IsELF` to find programs.
- A new INFO finding has to be worth exit code 1 for everybody. If it is not, it belongs on
  the result, not among the findings. `tests/test_rules.tcyr` checks that no built-in rule is
  INFO.
- A picture with a program appended is HIGH. It was CRITICAL, because a picture's ordinary
  compression counted as a second signal.
