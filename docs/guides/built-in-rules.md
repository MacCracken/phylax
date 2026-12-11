# Built-in rules

The rules phylax applies to every file without being given any, defined in
`src/rules.cyr`. It is a small starter set: the EICAR test file, some widespread Linux
malware, and the script and command patterns that attacks on servers share. It is not a
signature database. [What it does not detect](#what-it-does-not-detect) is the longer list.

`phylax rules list` prints the rules. Your own go in a `.yar` file given to `--rules`.

## The rules

| Rule | Severity | Matches |
|------|----------|---------|
| `EicarTestFile` | CRITICAL | The EICAR anti-malware test file, as its definition gives it |
| `MiraiBot` | CRITICAL | An ELF program with two strings encoded as Mirai encodes them |
| `XzBackdoor` | CRITICAL | An ELF file with the code of the xz / liblzma backdoor, CVE-2024-3094 |
| `PreloadRootkit` | HIGH | A shared library up to 2 MB that names `readdir`, `dlsym` and the system preload file |
| `CoinMiner` | MEDIUM | Two terms of the Stratum mining-pool protocol |
| `UPXPacked` | MEDIUM | A Linux or Windows program packed with UPX |
| `ReverseShell` | HIGH | A command that connects a shell to another machine: bash, named pipe, netcat, Python, Perl, PHP, Ruby |
| `IoTDropperScript` | HIGH | The directory search that starts Mirai-like installers |
| `CryptojackingScript` | HIGH | A miner's name beside a command that weakens the system or edits its schedule |
| `WebShell` | HIGH | A PHP or ASPX page that runs code taken from the request, or code it hides |
| `EncodedScriptPayload` | MEDIUM | Python, shell or JavaScript that decodes text and runs it |
| `PowerShellDownload` | MEDIUM | PowerShell that downloads text and runs it |
| `SuspiciousAPIs` | MEDIUM | A Windows program, or a script using .NET's import attribute, that names two process-injection functions |
| `ReflectiveLoader` | HIGH | A Windows program that can load itself from memory |
| `Mimikatz` | HIGH | Two commands or parts of the mimikatz password extractor |
| `RecoveryDeletion` | HIGH | A command that deletes Windows backups, or both settings that turn recovery off |
| `RansomwareIndicators` | CRITICAL | A ransom note: what happened to the files, and how to pay or where to write |
| `NopSled` | HIGH | 32 no-operation bytes in a file that is neither a program nor a static library |

A MEDIUM finding in an ELF or PE file is raised to HIGH, and two findings of MEDIUM or more
in one file raise the highest to CRITICAL. That is phylax's escalation, not the rule's.

Three checks beside the rules look at the structure of a file:

| Finding | Severity | Reports |
|---------|----------|---------|
| `polyglot_file` | HIGH | A file that opens as two formats: a PDF header in the first 1024 bytes, or the end record of a ZIP at its end |
| `EmbeddedPE`, `EmbeddedELF` | HIGH | A whole program header inside a file of another kind |
| `high_entropy` | MEDIUM | More than 7.5 bits per byte, except in ZIP, GZIP, PNG and JPEG, which are compressed by design |

What a file *is* (ELF, PE, script, …) is not a finding; `report --format json` gives it as
`file_type`. See [ADR 0003](../adr/0003-file-type-is-not-a-finding.md).

## Why each severity, and where it comes from

Each rule was written for phylax from the public description named here. None was copied
from a rule collection.

**`EicarTestFile`, CRITICAL.** The file is harmless and exists to be treated as the worst
kind of find. At CRITICAL it also tests a pipeline that stops only on those. Matched as
[EICAR defines it](https://www.eicar.org/download-anti-malware-testfile/): the 68 bytes
first, then nothing but spaces, tabs, LF, CR and Ctrl-Z, 128 bytes at most. A text that
quotes the string is not the test file.

**`MiraiBot`, CRITICAL.** The bot XORs its strings with one byte, 0x22. Two of them in one
program do not come about by chance. Analyses by
[MalwareMustDie](https://blog.malwaremustdie.org/2016/08/mmd-0056-2016-linuxmirai-just.html)
and [Imperva](https://www.imperva.com/blog/malware-analysis-mirai-ddos-botnet/) show the
encoded strings; the key follows from them and is in the bot's published source.

**`XzBackdoor`, CRITICAL.** 34 bytes of the backdoor's own code, from the detection script
attached to [its disclosure](https://www.openwall.com/lists/oss-security/2024/03/29/4).

**`PreloadRootkit`, HIGH.** A library named in the system preload file is loaded into every
program and can filter what they see. It looks up the real function with `dlsym` and drops
entries: [MITRE T1574.006](https://attack.mitre.org/techniques/T1574/006/) and
[Wiz](https://www.wiz.io/blog/linux-rootkits-explained-part-1-dynamic-linker-hijacking).
The size limit leaves out the Java runtime, which names all three and is over 20 MB.

**`CoinMiner`, MEDIUM.** A miner can be wanted. The terms are the methods of the
[Stratum protocol](https://en.bitcoin.it/wiki/Stratum_mining_protocol) and the pool address
schemes in [XMRig's documentation](https://xmrig.com/docs/miner/config/pool).

**`UPXPacked`, MEDIUM.** Packing hides code from a scanner and is also ordinary. The strings
are in [UPX's source](https://github.com/upx/upx) and in the programs it packs, its own
Linux release among them. The earlier rule looked for Windows section names only, so it
never matched a Linux program.

**`ReverseShell`, HIGH.** These commands have no other common use. Sources:
[a published list](https://pentestmonkey.net/cheat-sheet/shells/reverse-shell-cheat-sheet),
the [OpenBSD nc manual](https://man.openbsd.org/nc.1) for the named pipe, and the
[Bash manual](https://www.gnu.org/software/bash/manual/html_node/Redirections.html) for its
network redirection.

**`IoTDropperScript`, HIGH.** The same chain of directories starts the generated installers
in [this SANS diary](https://isc.sans.edu/diary/29624).

**`CryptojackingScript`, HIGH.** From Aqua's description of the
[Kinsing installer](https://www.aquasec.com/blog/threat-alert-kinsing-malware-container-vulnerability/)
and [MITRE S0599](https://attack.mitre.org/software/S0599/). A guide to removing such a miner
can match too.

**`WebShell`, HIGH.** The PHP and ASPX lines of
[China Chopper](https://cloud.google.com/blog/topics/threat-intelligence/breaking-down-china-chopper-web-shell-part-i)
and the same thing with PHP's other execution functions.

**`EncodedScriptPayload`, MEDIUM.** Some installers do it honestly. The forms are those in
malicious Python packages described by
[Veracode](https://www.veracode.com/blog/phylum-discovers-dozens-more-pypi-packages-attempting-to-deliver-w4sp-steal)
and [JFrog](https://jfrog.com/blog/new-malware-targets-python-developers-uses-tor-for-c2-communication),
and their shell and JavaScript equivalents.

**`PowerShellDownload`, MEDIUM.** Described by
[Red Canary](https://redcanary.com/threat-detection-report/techniques/powershell/), whose
page also shows why it is not higher: Chocolatey's documented installation is the same command.

**`SuspiciousAPIs`, MEDIUM.** Debuggers need these functions too. The libraries that define
them match.

**`ReflectiveLoader`, HIGH.** The name
[the published technique](https://github.com/stephenfewer/ReflectiveDLLInjection) gives its
exported function.

**`Mimikatz`, HIGH.** Command names from [the project itself](https://github.com/gentilkiwi/mimikatz).
A tool of penetration testers as well, but not one a machine should have unnoticed.

**`RecoveryDeletion`, HIGH.** The commands listed in
[MITRE T1490](https://attack.mitre.org/techniques/T1490/).

**`RansomwareIndicators`, CRITICAL.** Notes quoted in CISA's advisories on
[BlackSuit](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-061a) and
[LockBit](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-075a), and the
WannaCry note. An article that quotes one matches too. The earlier rule matched any file
with the words for bitcoin and decryption.

**`NopSled`, HIGH.** Shellcode is padded with these bytes. So are programs, between
functions, which is why they are left out.

## False positives

Measured on 2026-12-10 on one Arch Linux machine, all files assumed clean. "Files" is what
was scanned; links and unreadable files are not in it.

| Files in | Files | Hits |
|----------|------:|------|
| `/usr/bin` | 2,301 | none |
| The 16 tools of the first agnos image | 16 | 1: `RansomwareIndicators` in phylax 1.3.5, which contains that rule's text |
| `/usr/lib` | 158,743 | 5: `SuspiciousAPIs` in Wine's `kernel32`, `kernelbase` and `w32skrnl`, which define the functions |
| `/usr/share` | 75,066 | 1: `NopSled` in a QEMU boot ROM |
| WordPress 7.2 (source) | 4,124 | none |

Every rule not named in the table had **0 hits in 240,250 files**. The structural checks:

| Finding | Hits | In |
|---------|-----:|----|
| `polyglot_file`, `EmbeddedELF` | 0 | |
| `EmbeddedPE` | 27 | UEFI firmware images (25) and two CMake macro files, which do contain Windows code |
| `high_entropy` | 12,970 | 12,509 of them zstd files, nearly all kernel modules and firmware: phylax does not know the format. One program in `/usr/bin`, 83% of which is compressed web pages |

Rules were dropped or narrowed until the table looked like this. A rule that has no hits on
clean files is precise; that says nothing about how much malware it finds. The true
positives in `tests/test_rules.tcyr` are built from the descriptions above, plus one real
file checked by hand (UPX's own packed release). **No rule has been run against a collection
of real malware.**

## What it does not detect

- **Most malware.** There is no signature set, no feed and no update mechanism. `--rules`
  and `phylax intel import` are the way to add your own.
- **Variants.** Every rule is exact text or bytes. A renamed variable, a split string or
  another encoding gets past it. Regular expressions and wildcards are not supported.
- **Anything compressed or encrypted:** deflated ZIP entries, GZIP, zstd, xz, 7z, and the
  contents of a packed program. An unscanned ZIP or GZIP entry is noted; a packed program is
  reported as packed, not unpacked.
- **Behavior.** phylax reads files. It does not watch processes, memory or the network.
- **macOS programs, Office macros, PDF scripts, Java and Android packages:** no rules.
- **Linux kernel rootkits, stolen keys, changed configuration:** no rules.
- **Anything written for agnos.** No such malware is known; the Linux ELF rules also apply
  to agnos programs.

## Adding a rule

1. Write it from a description you can cite, not from someone else's rule.
2. Give each text in two halves. phylax must not contain what it searches for, or it finds
   itself.
3. Add a true positive and a near miss to `tests/test_rules.tcyr`.
4. Scan `/usr/bin`, `/usr/lib`, `/usr/share` and the agnos tools, and put the counts here.
   Narrow or drop a rule that hits ordinary files.
