# Automated PCAP Forensic Analysis Tool

[![CI](https://github.com/salihogz/automated-pcap-forensic/actions/workflows/ci.yml/badge.svg)](https://github.com/salihogz/automated-pcap-forensic/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.14-blue)
![License](https://img.shields.io/badge/license-MIT-green)

> An automated PCAP/PCAPNG forensic analysis tool developed in Python for Digital Forensics & Incident Response (DFIR) and Network Security.

> **Project status:** feature-complete learning and portfolio project ([what's left](#development-status)). Treat its output as input for an analyst, not as a verdict; see [Known limitations](#known-limitations).

---

## The Report

> **The generated reports are in Turkish.** This README, the API and the code identifiers are English; the analyst-facing output — report headings, finding descriptions, verdict labels — is Turkish, as are the code comments and docstrings. That is a deliberate convention, not an oversight, and the [verdict labels are translated below](#threat-intelligence-verdicts) so the screenshots and outputs stay readable either way.

A single self-contained HTML file — no external references, no internet required. Every screenshot below is generated from the demo capture in this repository:

```bash
python main.py -f samples/malicious/demo_capture.pcapng
```

**Executive summary and traffic overview** — including the SHA-256 of the source file for chain of custody:

![Report overview](docs/report-overview.png)

**Protocol breakdown** — two complementary views. The first counts each packet once, by the highest layer identified; the second breaks down all three layers separately, so you can see that the TLS packets are also the TCP packets. The x-axis switches to a logarithmic scale when one protocol dominates — real traffic is routinely 98% HTTPS, and in DFIR the interesting thing is usually the *tail*, not the bulk. Bar labels always carry the true packet count:

![Protocol distribution](docs/report-protocols.png)

**Threat findings** — every finding carries the evidence it was derived from (counts, time window, first/last seen, sampled values), so a reviewer can check the engine's reasoning rather than trusting a verdict:

![Threat findings](docs/report-findings.png)

**Weighted risk summary** — the score is an unbounded weighted sum (CRITICAL 30, HIGH 15, MEDIUM 5, LOW 1), so it keeps rising with the number of findings instead of saturating. The bar tracks the *risk band*, not the raw number, so it can never contradict the label next to it:

![Risk summary](docs/report-risk.png)

---

## Overview

This project automatically analyzes `.pcap` and `.pcapng` files and generates a forensic report containing network statistics, threat detection results, threat intelligence enrichment, and risk assessment. Results can be produced as an offline HTML report, machine-readable JSON, spreadsheet-ready CSV, or a printable PDF, and the whole tool runs from a container.

The primary goal of this project is to improve my Python, DFIR, and software engineering skills while building a production-oriented portfolio project.

Every planned capability is implemented; see [Development Status](#development-status) for what remains.

---

## Installation

Requires **Python 3.14**.

```bash
git clone https://github.com/salihogz/automated-pcap-forensic.git
cd automated-pcap-forensic

python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate

pip install -r requirements.txt                       # runtime only
pip install -r requirements.txt -r requirements-dev.txt   # + tests & linting
```

### API keys (optional)

Threat intelligence enrichment reads its keys from a `.env` file in the project root. Start from the tracked template:

```bash
cp .env.example .env    # then fill in the keys you have
```

```dotenv
VT_API_KEY=your_virustotal_key
ABUSEIPDB_API_KEY=your_abuseipdb_key
OTX_API_KEY=your_otx_key
```

A provider with no key configured is **skipped**, not treated as an error — the tool runs fine with no `.env` at all, it just won't enrich IPs. If keys *are* configured, up to 100 public IPs per run (`--intel-limit`) are sent to those providers, IPs that appear in findings first, then the ones that moved the most data. The report states how many were not queried and why. A provider whose quota runs out is not asked again in that run; pass `--no-intel` when the investigation is confidential. Free tiers are enough to try it: VirusTotal gives 500 lookups/day, AbuseIPDB 1000 checks/day.

Each provider has a **threshold** before its verdict counts as malicious (`config.py`: 3 VirusTotal engines, AbuseIPDB confidence 25, 3 OTX pulses). One or two engines flagging a CDN address is routine noise, so without thresholds ordinary infrastructure gets stamped malicious. The raw score is always reported either way — a below-threshold signal stays visible, it just doesn't become a verdict.

`.env` is gitignored; `.env.example` is the tracked template and must never contain a real key.

### Docker

No Python setup needed — the image pins the interpreter and every dependency, which also means an analysis can be reproduced later with exactly the same toolchain:

```bash
docker build -t pcap-forensic .

# Analyze the demo capture bundled in the image
docker run --rm -v "$PWD/reports:/app/reports" pcap-forensic \
    -f samples/malicious/demo_capture.pcapng --format all

# Analyze your own captures: mount them read-only, write reports back out
docker run --rm \
    --user "$(id -u):$(id -g)" \
    -v "$PWD/samples:/app/samples:ro" \
    -v "$PWD/reports:/app/reports" \
    --env-file .env \
    pcap-forensic -f samples/malicious/your_capture.pcapng --format all
```

Everything after the image name is passed straight to `main.py`, so all the flags above work unchanged.

Notes that affect how you run it:

- **Captures are never baked into the image** — mount them read-only at runtime. Only the synthetic demo capture ships inside, so `docker run` works with no volumes at all.
- **`.env` is never baked in either** — pass it with `--env-file`.
- **The container runs as non-root** (`forensic`, UID 1000). If your host UID isn't 1000, add `--user "$(id -u):$(id -g)"` so files written to the mounted `reports/` belong to you.
- **The container clock is UTC.** Capture times are always reported in UTC, and generation times carry an explicit zone or offset, so nothing is ambiguous.

---

## Usage

```bash
# Analyze the demo capture shipped with the repository
python main.py -f samples/malicious/demo_capture.pcapng

# No -f: the first capture found under samples/ (searched recursively) is used
python main.py

# DEBUG-level logging
python main.py -v

# Send nothing to external threat-intel providers
python main.py -f capture.pcapng --no-intel

# Additional output formats (see "Output formats" below)
python main.py --format json
python main.py --format html json pdf
python main.py --format all
```

| Flag | Description |
| --- | --- |
| `-f`, `--file` | Path to the PCAP/PCAPNG file to analyze |
| `-v`, `--verbose` | Enable DEBUG-level logging |
| `--no-intel` | Never contact threat-intel providers, even if keys are configured |
| `--intel-limit N` | Query at most N public IPs. Default: 100 |
| `--format` | Output formats to produce: `html`, `json`, `csv`, `pdf`, or `all`. Multiple values allowed. Default: `html` |

All outputs are written to `reports/<clean|malicious>/`. The subfolder is derived from the capture's parent directory name (`samples/malicious/x.pcapng` → `reports/malicious/`); anything else falls back to `clean/`. File names carry the first 8 digits of the capture's SHA-256 (`dump_3fa91c02_report.html`), so two captures with the same name never overwrite each other; re-analysing the same capture replaces its own files.

The exit code is 1 if an output could not be produced or a detection rule crashed. In the latter case the reports are still written and name the rule that did not run.

The HTML report is fully self-contained — charts are embedded as base64, so it has **no external references** and can be opened offline on an air-gapped forensic workstation.

---

## Output formats

| `--format` | Files produced | Intended consumer |
| --- | --- | --- |
| `html` | `<capture>_<sha8>_report.html` | An analyst reading the full report |
| `json` | `<capture>_<sha8>_report.json` | A machine — SIEM ingest, correlation, diffing two analyses |
| `csv` | `<capture>_<sha8>_findings.csv`, `…_threat_intel.csv`, `…_statistics.csv` | Excel/pivot tables, IOC lists, timeline tools |
| `pdf` | `<capture>_<sha8>_report.pdf` | A printed/signed document for a case file |

**Machine formats carry raw data; human formats carry presentation.** JSON and CSV keep every finding as its own record with raw epoch timestamps. HTML and PDF collapse repeated detections of the same rule into one row and format times for reading — a grouped row can't be un-grouped, so the lossless representation is the one that gets exported.

CSV is three files because a single CSV is one flat table and findings / threat-intel / statistics have three different shapes. The statistics file uses a long layout (`category,key,value`) so totals, distributions, top-N lists and the timeline share one schema.

### Threat Intelligence verdicts

Each enriched IP gets one consensus verdict, computed once and reused by every format, so the HTML report and the PDF can never disagree about the same address:

| Label (as printed) | Meaning |
| --- | --- |
| `ZARARLI` | Malicious — every provider that answered crossed its threshold |
| `ÇELİŞKİLİ` | Conflicting — some providers say malicious, others do not |
| `ŞÜPHELİ` | Suspicious — nobody crossed a threshold, but at least one returned a **non-zero** score |
| `KISMİ TEMİZ` | Partially clean — those that answered said clean, but some never answered |
| `VERİ YOK` | No data — no provider could render a verdict |
| `TEMİZ` | Clean — every provider answered and every score was zero |

**A provider that couldn't answer is never counted as clean.** `is_malicious` is tri-state and stays tri-state everywhere: `true`/`false`/`null` in JSON, `true`/`false`/`unknown` in CSV (never a blank cell, which reads as "false"), "no verdict" in the PDF.

### Damaged or partial captures

A capture cut off mid-write (Ctrl+C, full disk) or corrupted halfway is still evidence. The tool keeps every packet it could read and states what is missing (truncation point, skipped packets, unreadable timestamps) in **every** output format, not just the log. Only a file that yields no packets at all is an error. Sizes are on-the-wire lengths, so captures taken with a short snap length (`tcpdump -s 96`) still report real traffic volume.

### The demo capture

`samples/malicious/demo_capture.pcapng` is committed to the repository so the tool can be run immediately after cloning. It is **synthetic**: every address is from RFC 5737 (TEST-NET) or RFC 1918, so none of it can belong to a real host. It deliberately triggers 9 of the 12 rules (the others need a SYN flood, a 50 MB transfer or a provider verdict), and also contains ordinary DNS/NTP response traffic as a regression guard against the port-scan false positive.

Regenerate it (deterministic — same bytes every run) with:

```bash
python scripts/generate_sample_capture.py
```

Any other capture you drop under `samples/` is gitignored, so your own traffic never gets committed by accident.

---

## Current Features

- PCAP / PCAPNG parsing
- Streaming packet parsing (`RawPcapReader`, never `rdpcap`), with ordinary TCP/UDP headers read directly and Scapy reserved for the rest — but see [the memory limitation](#memory-on-very-large-captures)
- General traffic statistics
- Protocol statistics
- Rule-based threat detection (12 rules, see below)
- Threat Intelligence enrichment
    - VirusTotal
    - AbuseIPDB
    - AlienVault OTX
- HTML report generation
- JSON / CSV / PDF export (see [Output formats](#output-formats))
- Risk scoring
- Environment-based API configuration (.env)
- Comprehensive error handling
- Unit testing with Pytest
- Static analysis with Ruff

### Detection Rules

| Rule ID | Detects |
| --- | --- |
| `SEC-PORT-SCAN-001` | Many distinct destination ports contacted within a time window |
| `SEC-SYN-SCAN-001` | TCP SYN scanning at the flag level (one source → many ports) |
| `SEC-HOST-SWEEP-001` | Horizontal scanning: one source trying the same port on many hosts that never answer (worm spread, network discovery) |
| `SEC-SYN-FLOOD-001` | Volumetric TCP SYN flood against a single service (grouped by target, since flood sources are usually spoofed) |
| `SEC-UDP-FLOOD-001` | UDP flooding: heavy traffic to one host that goes *unanswered* (under 2% replies), whatever the port or source — MEDIUM |
| `SEC-ICMP-FLOOD-001` | ICMP / ICMPv6 flooding (solicited echo replies are not blamed on the victim) |
| `SEC-FAILED-TCP-001` | Bursts of TCP SYNs that were never answered by a SYN-ACK (RST-refused connections count as failed) |
| `SEC-LOGIN-BURST-001` | Many *accepted* connections from one host to a login service (FTP, SSH, Telnet, MSSQL, MySQL, RDP, VNC) in 5 minutes: possible password guessing — MEDIUM |
| `SEC-BEACON-001` | Connections to the same public service at regular intervals, as malware does to reach its controller — LOW, because updaters and analytics do it too (INFO for a short list of known ones) |
| `SEC-SPAM-001` | One host trying many different outside mail servers on port 25 within 5 minutes, connected or not — MEDIUM, because a real mail server does the same |
| `SEC-STEALTH-SCAN-001` | FIN, NULL or XMAS packets to many ports of one host — HIGH, and the finding names the method |
| `SEC-PING-SWEEP-001` | One host pinging many different hosts within a minute — LOW, because monitoring software does it too |
| `SEC-P2P-001` | One host calling many outside addresses over UDP on scattered ports, part of them silent, as peer-to-peer botnets do — LOW, because BitTorrent looks the same |
| `SEC-ICMP-TUNNEL-001` | Data carried inside ping: replies whose size matches no recent request, in several sizes — HIGH |
| `SEC-DNS-TUNNEL-001` | DNS tunneling: many *distinct* data-carrying names (CRITICAL) or heavy TXT/NULL/CNAME polling (HIGH) per client and base domain |
| `SEC-LONG-DOMAIN-001` | Abnormally long domain names |
| `SEC-DGA-001` | Algorithmically generated (DGA) registrable domains — MEDIUM, HIGH from 3 distinct names |
| `SEC-DGA-002` | Random-looking *sub*domains (INFO, no effect on the risk score; normal for CDNs and cloud services) |
| `SEC-EXFIL-001` | Large outbound data transfers to public IPs (for IPv6 the direction is inferred from who opened the flow, reported as HIGH) |
| `SEC-INTEL-001` | Traffic with an IP that threat-intel providers call malicious |

All thresholds and time windows are defined in `config.py`, which is the single source of truth for tunable values. Every report lists the values it was produced with.

---

## Technology Stack

**Runtime:** Python 3.14 · Scapy · Requests · urllib3 · Matplotlib · Jinja2 · python-dotenv · ReportLab

**Development:** Pytest · pytest-cov · BeautifulSoup4 (report DOM assertions) · pypdf (PDF text assertions) · Ruff · pip-audit

---

## Project Structure

```
Automated-PCAP-Forensic/
├── modules/                 # analysis, parser, statistics, threat_detector, threat_intel, models, fast_headers, fast_dns
│   │                        # risk, integrity, intel_consensus, intel_findings, presentation, charts, reporter
│   ├── rules/               # detection rules by family + shared helpers (RULES list)
│   └── exporters/           # JSON / CSV / PDF export formats (shared ExportPayload)
├── templates/               # report.html.j2 (Jinja2 view layer)
├── tests/                   # pytest suite + snapshots/
├── reports/                 # generated reports & exports (gitignored)
├── samples/                 # captures (gitignored, except the synthetic demo)
├── scripts/                 # generate_sample_capture.py
├── docs/                    # ARCHITECTURE.md + README screenshots
├── logs/                    # analysis.log (gitignored)
├── .github/workflows/       # CI: ruff + pip-audit + pytest + docker build on every push
├── Dockerfile               # multi-stage build, non-root runtime
├── .dockerignore            # keeps evidence and .env out of the build context
├── .gitattributes           # LF for text, binary for captures (a CRLF rewrite would corrupt evidence)
├── config.py                # thresholds, windows, paths, API config
├── main.py                  # CLI entry point: arguments, outputs, exit code
├── pyproject.toml           # ruff / pytest / coverage configuration
├── requirements.txt         # runtime dependencies
├── requirements-dev.txt     # test & lint dependencies
├── SECURITY.md              # threat model & vulnerability reporting
├── LICENSE
└── README.md
```

---

## Architecture

The pipeline is run by `modules/analysis.py` (callable without the CLI) and is single-pass / streaming wherever possible:

```
PCAPParser.parse()           →  list[PacketInfo]
build_general_statistics()   →  GeneralStatistics
ThreatDetector.detect()      →  list[ThreatFinding]
ThreatIntelService.enrich()  →  dict[str, list[NormalizedIOCResult]]   (parallel, public IPs only)
build_intel_findings()       →  list[ThreatFinding]                   (known-bad IPs reach the risk level)
        │
        ├─ Reporter.generate()   →  reports/<clean|malicious>/<name>_<sha8>_report.html
        └─ Exporter.export()     →  ...json / ...csv / ...pdf     (--format)
```

The export formats all consume one `ExportPayload`, built once per run. That is what guarantees the SHA-256 of a multi-gigabyte capture is computed a single time instead of once per output, and that every format reports the same risk score.

Design decisions — what each module owns, which behaviours must not be "simplified" away, and the concrete failure each one prevents — are documented in **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

Data contracts live in `modules/models.py` and are shared across every stage. `PacketInfo` and `ThreatFinding` are frozen dataclasses — treated as immutable for chain-of-custody/data-integrity reasons.

---

## Development Status

Every capability the project set out to build is implemented, tested and running in CI. Two open-ended items remain.

### Completed

- Parser
- Statistics Engine
- Threat Detection (15 rules)
- Threat Intelligence (3 providers)
- HTML Reporter
- JSON Export
- CSV Export
- PDF Export
- Docker Support
- Test suite (809 tests, 97% coverage)
- Environment-based Configuration
- Comprehensive Error Handling

### Remaining

- **Additional detection rules** — open-ended by nature; a rule set is never "finished". The 20 shipped rules are a baseline, and the architecture (a threshold pair in `config.py` + a `detect_*` function listed in `modules/rules/__init__.py`) lets a new rule land without touching the existing ones.
- **Chunked processing for very large captures** — deliberately deferred, because getting the window overlap or deduplication wrong produces *silent false negatives*, the worst failure mode a forensic tool can have. See [Known Limitation](#memory-on-very-large-captures); analysis is never refused, only warned about.

---

## Testing

```bash
pytest                                              # full suite
pytest tests/test_parser.py                         # single file
pytest tests/test_parser.py::test_name -v           # single test
pytest --cov --cov-report=html                      # coverage → htmlcov/
ruff check .                                        # lint
pip-audit                                           # dependency vulnerability scan
```

Ruff and pytest are configured in `pyproject.toml`. CI runs lint, a dependency vulnerability scan (`pip-audit`, covering transitive dependencies) and the test suite on every push.

**Current status:** 809 / 809 tests passing · **97%** total coverage (branch coverage enabled)

| Module | Coverage |
| --- | --- |
| `config.py` | 100% |
| `modules/exporters/base.py` | 100% |
| `modules/output_paths.py` | 100% |
| `modules/integrity.py` | 100% |
| `modules/fast_headers.py` | 100% |
| `modules/fast_dns.py` | 100% |
| `modules/intel_consensus.py` | 100% |
| `modules/analysis.py` | 99% |
| `modules/charts.py` | 99% |
| `modules/risk.py` | 98% |
| `modules/presentation.py` | 96% |
| `modules/reporter.py` | 96% |
| `modules/threat_detector.py` | 100% |
| `modules/rules/` | 93–100% |
| `main.py` | 97% |
| `modules/exporters/pdf_exporter.py` | 97% |
| `modules/models.py` | 96% |
| `modules/statistics.py` | 96% |
| `modules/exporters/csv_exporter.py` | 93% |
| `modules/parser.py` | 95% |
| `modules/exporters/json_exporter.py` | 89% |
| `modules/intel_findings.py` | 95% |
| `modules/threat_intel.py` | 90% |

The uncovered lines in `modules/threat_intel.py` are mostly provider-specific HTTP error branches. The remaining gaps in `parser.py` are the module-level `ImportError` fallbacks for optional Scapy TLS/HTTP layers, which cannot be exercised without breaking the Scapy install.

The reporter has a snapshot test against `tests/snapshots/report_snapshot.html`. When a template change is intentional, regenerate the baseline instead of hand-editing it, then review the diff:

```bash
UPDATE_SNAPSHOT=1 pytest tests/test_reporter.py -k snapshot
```

---

## Known limitations

- **Detection is heuristic.** DGA scoring was measured at 0.9% false positives on 20,000 word pairs, catching about 97% of random letter+digit names but only about half of random letters-only names. Some security products encode data in DNS lookups and look like tunnels.
- **Measured on public labelled captures** (38 files, 4.0M packets; CTU-13 botnets, CTU-Normal, a DNS-tunnel set covering 8 tools):

  | Set | Result |
  | --- | --- |
  | DNS tunnels | 12 of 12 reported as tunneling |
  | Botnet captures | infected host reported in 9 of 10 |
  | Normal traffic | no finding above LOW in 8 of 9; the other really contains an attack: 70 RDP logins from one outside host, all with the user name `a` |
  | Benign DNS | no finding above LOW in 5 of 6; a crawler resolving a million sites is reported as tunneling |

  The miss is a bot whose only traffic was 40 ordinary HTTP connections. The UDP flood, login burst and beacon rules and two false-alarm fixes were tuned on this same data, so these figures are not from unseen captures.
- **Measured on captures not used for tuning** (thresholds were fixed first and not changed afterwards):

  | Capture | Result |
  | --- | --- |
  | 3 CTU-Normal captures | no finding above LOW; one LOW beacon, Firefox's connectivity check |
  | CTU-13 scenario 12 (NSIS, peer-to-peer) | missed when first measured. `SEC-P2P-001` was then written using this capture and reports all three infected hosts, so it no longer counts as independent evidence |
  | Public SSH guessing, 128 connections | reported |
  | Public SSH guessing, 8 connections | login rule silent; the port scan in the same capture is reported |
  | Public SSH compromise, one login with a valid password | no finding; a single successful login looks ordinary |
  | Hydra against local FTP, Telnet and MySQL servers | reported in 3 of 3 |
  | Hydra against a local SSH server, 60 passwords | **missed**: SSH allows several guesses per connection, so this took only 14 |
- **The five newest rules were measured on few captures.** None of them fired on the 13 normal captures. These captures were not used for tuning:

  | Capture | Result |
  | --- | --- |
  | nmap FIN, FIN over IPv6, NULL and XMAS scans (lab, target answers) | reported in 4 of 4, method named correctly |
  | nmap SYN scan (lab) | stealth rule silent, as intended; the ordinary scan rules report it |
  | nmap ping sweep of 256 hosts | reported |
  | nmap ping sweep of 16 hosts | **missed**: below the threshold of 20 hosts |
  | Short Zoom and BitTorrent captures | no finding |

  Spam, P2P and ICMP tunnelling have no independent *attack* capture yet; the tunnel threshold rests on a single capture.
- **What the newest rules miss or confuse.** A legitimate mail server or monitoring host triggers the spam or ping rule; the normal captures contain neither, so that error rate is unknown. The P2P rule misses botnets that use TCP or one fixed port. The ICMP rule misses tunnels whose replies copy the request size or keep a constant size, and captures showing only one direction. The spam rule stayed silent on one slow CTU-13 bot (6 servers in 5 minutes).
- **UDP flood detection relies on missing replies.** One-way streams (IP cameras, log collectors) and captures that see only one direction can look the same, hence MEDIUM; a flood whose target answers is not reported.
- **Regular connections are not proof of malware.** `SEC-BEACON-001` also matches updaters and analytics; only those listed in `BEACON_KNOWN_SERVICES` drop to INFO. It misses malware that randomises its timing, keeps one connection open, uses UDP or DNS, or connects fewer than 10 times during the capture.
- **Login bursts show attempts, not outcomes.** The rule counts connections, not passwords; whether one was tried or accepted is not visible. Short password lists over SSH and guessing spread over many sources stay below the threshold. MSSQL and VNC are untested.
- **Encrypted traffic is not decrypted**; rules work on metadata, timing and volume.
- **Tunnels (GRE, IP-in-IP)** are reported by their outer addresses; inner connections are not analysed separately.
- **IPv6 direction is inferred.** Without NAT, "inside" cannot be read from the address, so IPv6 exfiltration is reported as HIGH rather than CRITICAL.

### Memory on very large captures

Parsing streams the file (`RawPcapReader`, never `rdpcap`), but the resulting `PacketInfo` objects are all held in memory, because the detection rules need to see the whole capture.

Measured on a 300k-packet capture with realistic IP diversity: roughly **310 bytes per packet** held after parsing, peaking at ~500 bytes during detection. So roughly:

| Capture | Approx. memory |
| --- | --- |
| 300k packets | ~90 MB |
| 1M packets | ~310 MB |
| 10M packets | ~3.1 GB |

Memory scales with *packet count*, not file size — a capture of small packets holds far more packets per MB. The spread is wide enough that a single number would mislead: a 1.3 GB capture of 5.7 KB packets measured **269 MB** peak RSS with all four output formats (0.21× the file size, 7 seconds), while the same 1.3 GB made of minimum-size 64-byte packets would need roughly 5× the file size. Captures above 500 MB therefore log a warning giving that *range*, not one figure. The analysis is **not** refused, since refusing to process a large piece of evidence would be unacceptable in a forensic tool.

The planned fix is chunked processing: every detection rule has a bounded time window (the largest is exfiltration's 300s), so the capture can be split into time slices with an overlap of at least that window, with findings deduplicated across the overlap. This is deferred rather than rushed — getting the overlap or deduplication wrong would produce *silent false negatives*, which is the worst possible failure mode for a forensic tool.

---

## Security

The capture file is **untrusted input** — whoever's traffic is captured controls the domain names and packet contents that end up in the report, and the person at risk is the analyst who opens it. Real attacks in that class have already been found and fixed: spreadsheet formula injection through a threat-intel tag, and hostnames that suppressed the HTML or PDF report entirely. See [SECURITY.md](SECURITY.md) for the threat model, the defences in place, and how to report a vulnerability.

---

## Development Principles

This project follows:

- SOLID Principles
- Streaming Architecture (file is never read into memory whole)
- Fail-Fast Error Handling
- Type Hints
- Dataclasses
- Modular Design
- Production-oriented project structure
- Environment-based configuration
- Backward compatibility whenever possible

---

## Development Process

This project is developed as a hands-on learning and portfolio project with a strong focus on software engineering best practices.

AI assistants were used in development, including for code, tests, documentation and review; commits made with one carry a `Co-Authored-By` trailer.

---

## License

MIT License
