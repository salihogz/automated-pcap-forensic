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

Each provider has a **threshold** before its verdict counts as malicious (`config/intel.py`: 3 VirusTotal engines, AbuseIPDB confidence 25, 3 OTX pulses). One or two engines flagging a CDN address is routine noise, so without thresholds ordinary infrastructure gets stamped malicious. The raw score is always reported either way — a below-threshold signal stays visible, it just doesn't become a verdict.

`.env` is gitignored; `.env.example` is the tracked template and must never contain a real key.

### Docker

No Python setup needed — the image brings the interpreter, and `requirements.txt` pins the direct dependencies. The base image digest and transitive dependencies (numpy, pillow, ...) are not pinned; keep the built image if an analysis must be reproduced later with exactly the same toolchain:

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
- **`.env` is never baked in either** — pass it with `--env-file`. Leave that line out if you have no `.env`; Docker refuses a file that does not exist.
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
| `--config FILE.toml` | Change detection thresholds for this run (see [Custom thresholds](#custom-thresholds)) |
| `--format` | Output formats to produce: `html`, `json`, `csv`, `pdf`, or `all`. Multiple values allowed. Default: `html` |

All outputs are written to `reports/<clean|malicious>/`. The subfolder is derived from the capture's parent directory name (`samples/malicious/x.pcapng` → `reports/malicious/`); anything else falls back to `clean/`. File names carry the first 8 digits of the capture's SHA-256 (`dump_3fa91c02_report.html`), so two captures with the same name never overwrite each other; re-analysing the same capture replaces its own files.

### Custom thresholds

Every threshold a report lists can be changed without touching the code:

```toml
# office.toml
PORT_SCAN_PORT_THRESHOLD = 30
LATERAL_PORTS = [445, 3389]
```

```bash
python main.py -f capture.pcapng --config office.toml
```

The names are the ones in `config/`. An unknown name, a wrong type or an impossible value stops the run instead of being ignored, so a typo cannot leave a rule on its default. Every output marks the changed values, because the same capture can give a different result with them.

The exit code is 1 if an output could not be produced or a detection rule crashed (2 for a wrong command line, 130 after Ctrl+C). In the latter case the reports are still written and name the rule that did not run.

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

A capture cut off mid-write (Ctrl+C, full disk) or corrupted halfway is still evidence. The tool keeps every packet it could read and states what is missing (truncation point, skipped packets, unreadable timestamps, unsupported link types, traffic inside tunnels, packets cut by a short snap length) in **every** output format, not just the log, and marks the risk level "analiz eksik" (incomplete). A file that is not a readable capture is an error; a valid capture with zero packets gets a report marked incomplete. Sizes are on-the-wire lengths, so captures taken with a short snap length (`tcpdump -s 96`) still report real traffic volume.

### The demo capture

`samples/malicious/demo_capture.pcapng` is committed to the repository so the tool can be run immediately after cloning. It is **synthetic**: every address is from RFC 5737 (TEST-NET) or RFC 1918, so none of it can belong to a real host. It deliberately triggers 9 of the 60 rules (scans, floods and DNS), and also contains ordinary DNS/NTP response traffic as a regression guard against the port-scan false positive.

Regenerate it (deterministic — same bytes every run) with:

```bash
python scripts/generate_sample_capture.py
```

Any other capture you drop under `samples/` is gitignored, so your own traffic never gets committed by accident.

---

## Current Features

- PCAP / PCAPNG parsing
- Streaming packet parsing (`RawPcapReader`, never `rdpcap`), with ordinary TCP/UDP headers read directly and Scapy reserved for the rest — but see [the memory limitation](#memory-on-very-large-captures)
- Traffic and protocol statistics, the largest connections, and the server names seen in TLS with their JA4 client fingerprint
- Detection thresholds adjustable from a file, changed values marked in every output
- Rule-based threat detection (60 rules, see below)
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
| `SEC-PORT-SCAN-001` | Many distinct destination ports contacted within a time window — HIGH. LOW (MEDIUM for non-DNS data sent from port 53) when the packets look like unrequested replies from a service port, when they stay in the traceroute range without any router answering, or when unanswered SYNs are spread over an hour (30 ports) or over 5 or more sources (50 ports a minute) |
| `SEC-SYN-SCAN-001` | TCP SYN scanning at the flag level (one source → many ports) |
| `SEC-HOST-SWEEP-001` | Horizontal scanning: one source trying the same port on many hosts that never answer (worm spread, network discovery) |
| `SEC-SYN-FLOOD-001` | Volumetric TCP SYN flood against one service, or spread over the ports of one host from 50 or more sources (grouped by target, since flood sources are usually spoofed; connections that both sides really used are not counted). LOW when, below ten times the threshold, the SYNs are explained by health checks or a one-way capture |
| `SEC-UDP-FLOOD-001` | UDP flooding: heavy traffic to one host that goes *unanswered* (under 2% replies per source), whatever the port or source — MEDIUM, LOW for a single stream or log-collection ports |
| `SEC-ICMP-FLOOD-001` | ICMP / ICMPv6 flooding, from 400 packets in 10 seconds, from one host or from 50 or more spoofed sources (echo replies and error messages the target caused itself are not counted) |
| `SEC-FAILED-TCP-001` | Bursts of TCP SYNs that were never answered by a SYN-ACK (RST-refused connections count as failed) |
| `SEC-LOGIN-BURST-001` | Many *accepted* connections from one host to a login service (FTP, SSH, Telnet, POP3, MSSQL, MySQL, RDP, VNC) in 5 minutes, as many passwords *refused* by an SMB, IMAP or SMTP server, 20 FTP/POP3 passwords inside one connection, or 5 short SSH attempts within a minute: possible password guessing — MEDIUM |
| `SEC-LOGIN-SPRAY-001` | Short logins to one service from 15 or more different sources: a password list split over many addresses — MEDIUM |
| `SEC-LATERAL-001` | One internal host *connecting* to 10 or more internal hosts over SMB, RDP or WinRM within 5 minutes — MEDIUM |
| `SEC-EXPOSED-DB-001` | An internal database answering a connection from the internet — HIGH |
| `SEC-EXPOSED-REMOTE-001` | Two-way RDP, SMB, VNC or WinRM traffic with an address on the internet — MEDIUM |
| `SEC-AMPLIFICATION-001` | Large UDP replies nobody asked for, from 10 or more servers (DNS, NTP, SNMP, memcached...) — HIGH |
| `SEC-TCP-FLOOD-001` | ACK, RST, SYN-ACK, FIN or invalid-flag packets that belong to no connection, piled on one host — HIGH |
| `SEC-SLOWLORIS-001` | One source holding 50 or more nearly idle connections to a web server — MEDIUM |
| `SEC-BEACON-001` | Connections to the same public service at regular intervals, as malware does to reach its controller — LOW, because updaters and analytics do it too (INFO for a short list of known ones) |
| `SEC-SPAM-001` | One host trying many different outside mail servers on port 25 within 5 minutes, connected or not — MEDIUM, because a real mail server does the same |
| `SEC-STEALTH-SCAN-001` | FIN, NULL or XMAS packets to many ports of one host — HIGH, and the finding names the method |
| `SEC-PING-SWEEP-001` | One host pinging many different hosts within a minute — LOW, because monitoring software does it too |
| `SEC-P2P-001` | One host calling many outside addresses over UDP on scattered ports, part of them silent, as peer-to-peer botnets do — LOW, because BitTorrent looks the same |
| `SEC-ICMP-TUNNEL-001` | Data carried inside ping: replies whose size matches no recent request, in several sizes — HIGH |
| `SEC-DNS-TUNNEL-001` | DNS tunneling: many *distinct* data-carrying names (CRITICAL) or heavy TXT/NULL/CNAME polling (HIGH) per client and base domain; LOW when the names are mostly readable words, reversed IP addresses or one file hash each (multi-tenant services, blocklists, antivirus lookups), when data may be split into short labels, or when 60 such names a minute are spread over many domains. DNS is also recognised on other UDP ports |
| `SEC-LONG-DOMAIN-001` | Abnormally long domain names |
| `SEC-DGA-001` | Algorithmically generated (DGA) registrable domains — MEDIUM, HIGH from 3 distinct names |
| `SEC-DGA-002` | Random-looking *sub*domains (INFO, no effect on the risk score; normal for CDNs and cloud services) |
| `SEC-EXFIL-001` | Large outbound data transfers to public IPs — CRITICAL (for IPv6 the direction is inferred from who opened the flow, reported as HIGH). MEDIUM when at least 90% goes to port 443 or 22, where uploads and backups are ordinary; data served to a client that connected from outside is LOW |
| `SEC-SLOW-EXFIL-001` | The same volume spread over up to 6 hours, almost entirely one-way — MEDIUM. LOW when 10 to 25% as much data comes back, or when only the total over several destinations reaches the volume |
| `SEC-SQLI-001` | SQL injection in the address, body, cookies or other headers of a plain HTTP request — MEDIUM, HIGH when 3 different attempts got a 2xx answer |
| `SEC-XSS-001` | Script code sent to a web server — MEDIUM, LOW when it got no 2xx answer |
| `SEC-CMDI-001` | Operating-system commands sent to a web server — MEDIUM, HIGH with a 2xx answer |
| `SEC-TRAVERSAL-001` | `../` paths and reads of sensitive files — MEDIUM, HIGH with a 2xx answer |
| `SEC-LOG4SHELL-001` | Log4Shell (`${jndi:...}`), hidden forms included — MEDIUM, HIGH when the server then looks up the attacker's name, CRITICAL when it connects back |
| `SEC-WEBSHELL-001` | Commands sent to a script on the server, or a known web shell name — MEDIUM, HIGH with a 2xx answer |
| `SEC-WEB-SCAN-001` | One client trying 30 or more missing paths within a minute, also when the answers can only be counted and not matched to requests — MEDIUM |
| `SEC-WEB-LOGIN-001` | 20 or more password attempts on one login page within a minute — MEDIUM |
| `SEC-WEB-TOOL-001` | A client that names itself as an attack tool (sqlmap, Nikto, Hydra...) — MEDIUM; scanners such as Nmap LOW |
| `SEC-EXE-DOWNLOAD-001` | A program downloaded over plain HTTP — MEDIUM or LOW, INFO from known update services |
| `SEC-FILE-MISMATCH-001` | A program disguised as another file type — HIGH or MEDIUM |
| `SEC-CLEARTEXT-CRED-001` | A password sent over plain HTTP, FTP, POP3, IMAP, SMTP or Telnet — MEDIUM, LOW when only a header or an unclear field shows it. The password itself is never stored |
| `SEC-NXDOMAIN-001` | Many different domains that do not exist, as malware looking for its controller asks — LOW or MEDIUM |
| `SEC-DNS-REBIND-001` | A name that moves from a public to an internal address — MEDIUM |
| `SEC-DNS-SPOOF-001` | Contradicting answers to one DNS query: HIGH when they repeatedly point inside the network, LOW or INFO when both are public (providers do this). Transaction ID guessing — HIGH |
| `SEC-LLMNR-POISON-001` | One host answering for many different local names (Responder) — HIGH; for many mDNS names, or for `wpad` to several machines — MEDIUM |
| `SEC-ARP-SPOOF-001` | An IP address switching between MAC addresses, or ARP answers nobody asked for that claim someone else's address — MEDIUM or HIGH |
| `SEC-ROGUE-RA-001` | A second IPv6 router announcing itself, or a flood of announcements — MEDIUM or HIGH |
| `SEC-ROGUE-DHCP-001` | A second DHCP server giving out different settings, also when it copies the real server's identity — MEDIUM or HIGH |
| `SEC-DHCP-STARVE-001` | DHCP requests from 50 or more MAC addresses within a minute — MEDIUM or HIGH |
| `SEC-OLD-TLS-001` | TLS 1.1 or older in use — INFO |
| `SEC-BAD-CERT-001` | Expired or self-signed certificates — LOW or INFO |
| `SEC-SMBV1-001` | A file server that accepts SMBv1 — LOW, a weakness and not an attack |
| `SEC-REMOTE-EXEC-001` | Commands run on another machine over SMB (PsExec, atexec) — MEDIUM, administrators do it too |
| `SEC-RANSOMWARE-SMB-001` | 20 shared documents given the same unknown extra extension within a minute — HIGH; a different unknown extension per document, documents renamed to one unknown extension, or 100 overwritten in place — MEDIUM; 20 documents given a common suffix such as `.lock` or `.old` — MEDIUM if they were also opened for writing, otherwise LOW |
| `SEC-SNMP-DEFAULT-001` | A device accepting the factory SNMP password — LOW, HIGH when a setting was changed with it |
| `SEC-KERBEROS-BRUTE-001` | Password guessing or spraying against Kerberos — MEDIUM |
| `SEC-KERBEROAST-001` | Weakly encrypted tickets collected for many accounts (Kerberoasting, AS-REP roasting) — MEDIUM |
| `SEC-CRYPTOMINING-001` | A known mining pool's name, or the Stratum mining protocol to any server — LOW or MEDIUM |
| `SEC-ODD-PORT-001` | A protocol on a port where it does not belong — LOW or INFO |
| `SEC-TOR-001` | Tor use — LOW or INFO |
| `SEC-REMOTE-TOOL-001` | Remote control software such as AnyDesk or TeamViewer — LOW or INFO |
| `SEC-INTEL-001` | Traffic with an IP that threat-intel providers call malicious |

All thresholds and time windows are defined in the `config/` package, which is the single source of truth for tunable values. Every report lists the values it was produced with.

---

## Technology Stack

**Runtime:** Python 3.14 · Scapy · Requests · urllib3 · Matplotlib · Jinja2 · python-dotenv · ReportLab

**Development:** Pytest · pytest-cov · BeautifulSoup4 (report DOM assertions) · pypdf (PDF text assertions) · Ruff · pip-audit

---

## Project Structure

```
Automated-PCAP-Forensic/
├── modules/                 # analysis, parser, statistics, threat_detector, threat_intel, models, fast_headers, fast_dns
│   │                        # risk, integrity, intel_consensus, intel_findings, presentation, charts, reporter, atomic_write
│   ├── app_layer/           # HTTP, TLS, ARP, DHCP, mail, SMB, Kerberos... readers (metadata only, secrets masked)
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
├── config/                  # thresholds, windows, paths, API config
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
- Threat Detection (60 rules)
- Threat Intelligence (3 providers)
- HTML Reporter
- JSON Export
- CSV Export
- PDF Export
- Docker Support
- Test suite (3458 tests, 98% coverage)
- Environment-based Configuration
- Comprehensive Error Handling

### Remaining

- **Additional detection rules** — open-ended by nature; a rule set is never "finished". The 60 shipped rules are a baseline, and the architecture (a threshold pair in `config/` + a `detect_*` function listed in `modules/rules/__init__.py`) lets a new rule land without touching the existing ones.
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

**Current status:** 3458 tests passing, 1 skipped · **98%** total coverage (branch coverage enabled)

| Module | Coverage |
| --- | --- |
| `config/` | 100% |
| `modules/exporters/base.py` | 100% |
| `modules/output_paths.py` | 100% |
| `modules/integrity.py` | 100% |
| `modules/fast_headers.py` | 100% |
| `modules/fast_dns.py` | 100% |
| `modules/intel_consensus.py` | 100% |
| `modules/analysis.py` | 99% |
| `modules/charts.py` | 99% |
| `modules/risk.py` | 99% |
| `modules/presentation.py` | 96% |
| `modules/reporter.py` | 96% |
| `modules/threat_detector.py` | 99% |
| `modules/rules/` | 90–100% |
| `main.py` | 80% |
| `modules/app_layer/` | 93–100% |
| `modules/atomic_write.py` | 87% |
| `modules/capture_stream.py` | 100% |
| `modules/settings_file.py` | 100% |
| `modules/ip_fragments.py` | 98% |
| `modules/scapy_layers.py` | 95% |
| `modules/evidence_labels.py` | 100% |
| `modules/mirror_copies.py` | 100% |
| `modules/exporters/pdf_document.py` | 99% |
| `modules/exporters/pdf_layout.py` | 96% |
| `modules/exporters/pdf_exporter.py` | 90% |
| `modules/models.py` | 100% |
| `modules/statistics.py` | 97% |
| `modules/exporters/csv_exporter.py` | 94% |
| `modules/parser.py` | 98% |
| `modules/exporters/json_exporter.py` | 90% |
| `modules/intel_findings.py` | 98% |
| `modules/threat_intel.py` | 92% |

The start-up and shutdown code in `main.py` (closed pipe, Ctrl+C, unusable log folder) is tested by running the program, which coverage does not see. The uncovered lines in `modules/threat_intel.py` are mostly provider-specific HTTP error branches. The remaining gaps in `parser.py` are the module-level `ImportError` fallbacks for optional Scapy TLS/HTTP layers, which cannot be exercised without breaking the Scapy install.

The reporter has a snapshot test against `tests/snapshots/report_snapshot.html`. When a template change is intentional, regenerate the baseline instead of hand-editing it, then review the diff:

```bash
UPDATE_SNAPSHOT=1 pytest tests/test_reporter.py -k snapshot
```

---

## Known limitations

- **Detection is heuristic.** DGA scoring flags at most 0.55% of two-word names in ten languages. Of random names it catches, at 16 characters, about 96% with letters and digits but only half with letters alone, and at 12 letters about 4%. Some security products encode data in DNS lookups and look like tunnels.
- **Measured on public labelled captures** (38 files, 4.0M packets; CTU-13 botnets, CTU-Normal, a DNS-tunnel set covering 8 tools):

  | Set | Result |
  | --- | --- |
  | DNS tunnels | 12 of 12 reported as tunneling |
  | Botnet captures | infected host reported in 9 of 10 |
  | Normal traffic | no finding above LOW in 8 of 9; the other really contains an attack: 70 RDP logins from one outside host, all with the user name `a` |
  | Benign DNS | no finding above LOW in 5 of 6; a crawler resolving a million sites is reported for generated-looking names (DGA) |

  The miss is a bot whose only traffic was 40 ordinary HTTP connections. The UDP flood, login burst and beacon rules and two false-alarm fixes were tuned on this same data, so these figures are not from unseen captures.
- **Measured on captures not used for tuning** (thresholds were fixed first and not changed afterwards):

  | Capture | Result |
  | --- | --- |
  | 3 CTU-Normal captures | no finding above LOW; one LOW beacon, Firefox's connectivity check |
  | CTU-13 scenario 12 (NSIS, peer-to-peer) | missed when first measured. `SEC-P2P-001` was then written using this capture and reports all three infected hosts, so it no longer counts as independent evidence |
  | Public SSH guessing, 128 connections | reported |
  | Public SSH guessing, 8 connections | missed when first measured; the SSH part of the rule was then adjusted on this capture and reports it |
  | Public SSH compromise, one login with a valid password | no finding; a single successful login looks ordinary |
  | Hydra against local FTP, Telnet and MySQL servers | reported in 3 of 3 |
  | Hydra against a local SSH server, 60 passwords | missed when first measured (only 14 connections); reported since the same adjustment |
- **13 earlier rules, from spam to slowloris, were measured on few captures.** The 13 normal captures trigger none of them. These captures were kept aside, and no threshold was changed after measuring them (the `mtr` false alarm below was fixed later, in an older rule):

  | Capture | Result |
  | --- | --- |
  | Sality and Kelihos botnets (CTU, public) | P2P rule and spam rule report them |
  | DNS RRSIG, memcached, NTP and CLDAP reflection (real attacks, public) | reported in 2 of 2 captures |
  | IKE/NAT-T reflection on port 4500 (real attack, public) | reflection rule **missed** it, the port is not on its list; the UDP flood rule reports it |
  | nmap FIN, FIN over IPv6, NULL and XMAS scans (lab) | reported in 4 of 4, method named correctly |
  | nmap ping sweep of 256 hosts / 16 hosts (lab) | reported / **missed**, below the threshold of 20 |
  | ptunnel ICMP tunnel, slowhttptest (lab) | reported |
  | SMB and RDP spread to 25 hosts, SSH guessing from 50 sources, outside access to MongoDB and SMB (lab) | reported |
  | 160 MB upload stretched to 52 minutes (lab, timestamps edited) | reported |
  | RST flood over a single connection to a silent target (lab) | **missed**, by design: a one-way capture of a download looks the same. The TCP flood rule therefore has no independent success yet; it reports the two captures it was tuned on |
  | Two public slow-HTTP samples with 1 and 4 connections | **no finding**, far below the threshold of 50 concurrent connections |
  | Two normal BitTorrent captures, short Zoom and uTP captures | no finding |

- **The 32 rules added last** (web, local network, TLS, SMB, SNMP, Kerberos, unwanted software) were run on 102 sample captures and 768 small public ones. No capture of normal traffic gets a new finding above LOW, but false alarms found on these captures were fixed on the same data, so this is not an independent result. What each attack rule was tested with:

  | Evidence | Rules |
  | --- | --- |
  | Public attack or malware captures | SQL injection, XSS, command injection, traversal, Log4Shell, web shell, web tool, program download, disguised program, cleartext password, remote execution (PsExec and atexec), mining, Tor, remote tools |
  | Real tools in an isolated lab | ARP spoofing (arpspoof), web scan (Nmap), web password guessing (Hydra) |
  | **Generated packets only**, no real attack capture | LLMNR poisoning, rogue router, rogue DHCP, DHCP starvation, DNS spoofing and rebinding, ransomware, Kerberos guessing, Kerberoasting |

  Known misses: Impacket `smbexec` (its service call does not travel over SMB), encrypted SMB3, web attacks over HTTPS, and attack text after the first 1,024 bytes of a request body or 8 KB of an address (the report counts such requests).
- **What those 13 rules confuse or miss.** A busy mail server (60 servers in 4 minutes) triggers the spam rule, and a monitoring host that pings 40 machines triggers the ping rule. Management and backup servers look like lateral movement, and backups look like slow exfiltration; the findings say so. The normal captures contain no inbound connection from the internet to a private address, so the false alarm rate of the two exposed-service rules is unknown. Networks that use public addresses internally are not covered by those two. Slowloris over HTTPS or from many sources, reflection from fewer than 10 servers, P2P botnets on TCP or one fixed port, and ICMP tunnels with constant-size replies are missed.
- **An independent audit found 35 defects in the 60-rule version**: missed attacks, false alarms and two reporting failures. 33 are fixed and covered by `tests/test_audit_regressions.py`. Not changed: a scan that lasts for an hour still gives one JSON/CSV finding per minute (the HTML and PDF reports merge them, and the risk score counts it once). The audit also lists attacks that remain out of reach: beacons with random timing, over UDP or inside one connection; tunnels kept slow; short or dictionary-based DGA names; a forged virtual-router MAC address.
- **A second independent audit found 25 more defects**, all fixed and covered by `tests/test_audit2_*.py`: attacks split over TCP segments or IP fragments, sent out of order or hidden behind exemptions, false alarms on office and Windows domain traffic, and passwords leaking into evidence. What it left out of reach:
  - *Copied packets* (mirror ports) are removed by comparing IP headers. Copies taken on both sides of a NAT device differ and are still counted twice. IPv6 packets carry no ID, so identical packets really sent within 5 ms of each other can be taken for copies.
  - *Password guessing over SMB and IMAP* is counted by refused logins. It is invisible when the login is encrypted (IMAPS, Kerberos inside SMB) or the capture holds only the client's side. POP3 is still counted by connections.
  - *Rogue DHCP:* a server that is the only one in the capture is not reported, even when it sends a proxy address or its own routes.
  - *DNS spoofing* with an outside address looks like a CDN giving two answers and stays silent or LOW. Tunnel data hidden in valid-looking reverse names (`in-addr.arpa`, `ip6.arpa`) is not recognised.
  - *Reflectors* that send only small non-DNS replies can still be reported as port scanners.
  - *Fragments that contradict each other* are never guessed at. They are not analysed, and the report says so.
- **A third audit of the finished version found 10 serious and 9 medium defects**, covered by `tests/test_audit3_*.py`: a 4 MB gzip file that filled the memory, five rules that took minutes on a crafted 2 MB capture, web attacks hidden behind padding, decoy headers or an odd first character, and CRITICAL findings for video calls and blocklist lookups. Its second half, on outputs and installation, found 9 serious defects, such as one odd character in a community tag stopping every report. A check of those fixes then found new false alarms and one new slowdown, fixed in `tests/test_audit4_rules.py`. What it left out of reach:
  - *ARP poisoning in one direction through requests* (not replies) looks like an address that moved to another machine.
  - *DNS over TCP* is not read when the two length bytes travel in their own segment, and nothing in the report says so.
  - *A tunnel made of dictionary words* only appears as long names (LOW).
  - *Video-call-like traffic* (UDP, at most 8 Mbit/s, a quarter of the volume coming back) lowers exfiltration to LOW, which an attacker who controls the other end can imitate.
  - *Shell and SQL disguises* that are not decoded: a quoted command letter (`'c'at`), `dig`/`host` callbacks, ``select`a` ``, `union values row(...)`, XML-RPC `system.multicall`.
  - *Ransomware that renames a file first and writes it afterwards* under a new extension is not reported.
  - *Search text shaped exactly like a condition* (`2 and 2 = 4`) or a command (`` `ls` ``) is still reported.
  - *A few legitimate habits reach MEDIUM:* an application that opens a new MySQL connection per query, SSH automation, a monitor that polls FTP or RDP, a page with 35 missing images, a client that retries a closed port every two seconds, and a fast one-way QUIC download.
- **A fifth independent audit found 33 defects** in version 1.6.0; the fixes are covered by `tests/test_audit5_*.py`. What it left as it is:
  - *Exit code:* a capture that could only be read in part is marked as incomplete in every output, but the exit code stays 0. Code 1 means that an output or a rule failed.
  - *Short database connections* (a new MySQL connection per query) still count as a login burst, MEDIUM. *Beacons* whose interval varies by 20% are not reported.
  - *Reflection from 9 or fewer servers* appears only as a UDP flood.
  - *Report folder:* `clean/` or `malicious/` repeats the folder of the capture, not the verdict. Reports get the default file permissions of the user.
  - *An upload of any size over port 443 or 22* is MEDIUM at most, because volume alone cannot tell a backup from a theft.
  - *A flood that repeats every packet exactly twice* cannot be told from a mirror port; the report states how many copies were removed.
  - *Scans slower than 30 ports an hour*, and ransomware that uses `.gz` or `.part` without opening the documents for writing first, are not reported.
  - *Request bodies compressed with Brotli or Zstandard* are not decoded; the report counts them as not fully read.
- **Compressed captures** may expand to 100 times their size (at least 100 MB); reading stops there and the report says so.
- **Cleartext logins are recognised step by step.** An SMTP login sent in one packet with its password, an FTP command typed one byte at a time and a Telnet prompt split over two packets are not reported.
- **Slowloris can be made to look idle.** An attacker who first completes a request and then holds half of the next one, or who sends one byte at a time without the PSH flag, is reported as LOW instead of MEDIUM.
- **Web attack signatures are fixed patterns.** Template injection in a header, Smarty templates and some encoded Struts payloads do not match. In the other direction, `java.lang.Runtime` quoted in a harmless JSON body is reported as an attack.
- **JA4 is information only.** No rule uses it: the same fingerprint is shared by every program built on the same TLS library.
- **Password masking has limits.** Values are masked by field name, header or command option. A secret with no such marker still reaches the evidence: XML-RPC positional parameters, prose ("the password is ..."), SQL `VALUES (...)`, a `code=` in a `Referer`, a token inside a URL path. Command injection and path traversal typed into a *password field* are not reported (SQL injection and Log4Shell are, without the value).
- **UDP flood detection relies on missing replies.** One-way streams (IP cameras, log collectors) and captures that see only one direction can look the same, hence MEDIUM (LOW for the recognisable ones); a flood whose target answers every source is not reported.
- **Regular connections are not proof of malware.** `SEC-BEACON-001` also matches updaters and analytics; only those listed in `BEACON_KNOWN_SERVICES` drop to INFO. It misses malware that randomises its timing, keeps one connection open, uses UDP or DNS, or connects fewer than 10 times during the capture.
- **Login bursts show attempts, not outcomes.** The rule counts connections, not passwords; whether one was tried or accepted is not visible. The SSH limit for short lists (1,500 to 3,200 bytes sent per connection) is narrow, so a tool with post-quantum key exchange can slip past it. MSSQL and VNC are untested.
- **Encrypted traffic is not decrypted**; rules work on metadata, timing and volume.
- **Tunnels** (GRE, IP-in-IP, VXLAN, GENEVE, GTP-U, MPLS...) are reported by their outer addresses. The inner connections are not analysed, and the report says how many packets that concerns.
- **IPv6 direction is inferred.** Without NAT, "inside" cannot be read from the address, so IPv6 exfiltration is reported as HIGH rather than CRITICAL.

### Which rule fired on which captures

**This is not an independent accuracy figure.** The rules and thresholds were tuned on these same captures, so the table shows what the rules do, not how they will do on your network. It counts captures (not findings) from the 101 labelled ones: 73 with an attack, malware or unwanted software, and 28 with normal traffic. Most attack captures hold one or two kinds of attack, so a low number does not mean a miss.

| Rule | Attack: MEDIUM or above | Attack: LOW/INFO only | Normal: MEDIUM or above | Normal: LOW/INFO only |
|---|---|---|---|---|
| `SEC-AMPLIFICATION-001` | 4 | – | – | – |
| `SEC-BEACON-001` | – | 6 | – | 2 |
| `SEC-CLEARTEXT-CRED-001` | 6 | 1 | – | 1 |
| `SEC-DGA-001` | – | – | 1 | – |
| `SEC-DGA-002` | – | 14 | – | 12 |
| `SEC-DNS-REBIND-001` | – | 1 | – | – |
| `SEC-DNS-SPOOF-001` | – | – | – | 3 |
| `SEC-DNS-TUNNEL-001` | 12 | – | – | – |
| `SEC-EXE-DOWNLOAD-001` | 7 | – | – | – |
| `SEC-EXFIL-001` | 2 | – | – | – |
| `SEC-EXPOSED-DB-001` | 2 | – | – | – |
| `SEC-EXPOSED-REMOTE-001` | 2 | – | – | – |
| `SEC-FAILED-TCP-001` | 11 | – | – | – |
| `SEC-FILE-MISMATCH-001` | 5 | – | – | – |
| `SEC-HOST-SWEEP-001` | 8 | – | – | – |
| `SEC-ICMP-FLOOD-001` | 2 | – | – | – |
| `SEC-ICMP-TUNNEL-001` | 2 | – | – | – |
| `SEC-LATERAL-001` | 2 | – | – | – |
| `SEC-LOGIN-BURST-001` | 11 | – | 1 | – |
| `SEC-LOGIN-SPRAY-001` | 2 | – | – | – |
| `SEC-LONG-DOMAIN-001` | – | 11 | – | 10 |
| `SEC-NXDOMAIN-001` | – | 2 | – | – |
| `SEC-ODD-PORT-001` | – | 6 | – | 2 |
| `SEC-OLD-TLS-001` | – | 4 | – | 6 |
| `SEC-P2P-001` | – | 2 | – | – |
| `SEC-PING-SWEEP-001` | – | 2 | – | 1 |
| `SEC-PORT-SCAN-001` | 13 | – | – | – |
| `SEC-SLOW-EXFIL-001` | 1 | – | – | – |
| `SEC-SLOWLORIS-001` | 1 | – | – | – |
| `SEC-SMBV1-001` | – | 11 | – | 1 |
| `SEC-SNMP-DEFAULT-001` | – | 3 | – | 1 |
| `SEC-SPAM-001` | 5 | – | 1 | – |
| `SEC-STEALTH-SCAN-001` | 7 | – | – | – |
| `SEC-SYN-SCAN-001` | 6 | – | – | – |
| `SEC-TCP-FLOOD-001` | 2 | – | – | – |
| `SEC-UDP-FLOOD-001` | 5 | – | – | – |
| `SEC-WEB-TOOL-001` | – | 1 | – | – |

The three normal captures with a finding of MEDIUM or above are the ones described above: a busy mail server (spam), a crawler resolving a million names (DGA) and a capture that really contains RDP password guessing (login burst).

These 22 rules found nothing in the labelled captures, because no capture contains what they look for. They were checked with other public captures, lab traffic or generated packets only: `SEC-ARP-SPOOF-001`, `SEC-BAD-CERT-001`, `SEC-CMDI-001`, `SEC-CRYPTOMINING-001`, `SEC-DHCP-STARVE-001`, `SEC-KERBEROAST-001`, `SEC-KERBEROS-BRUTE-001`, `SEC-LLMNR-POISON-001`, `SEC-LOG4SHELL-001`, `SEC-RANSOMWARE-SMB-001`, `SEC-REMOTE-EXEC-001`, `SEC-REMOTE-TOOL-001`, `SEC-ROGUE-DHCP-001`, `SEC-ROGUE-RA-001`, `SEC-SQLI-001`, `SEC-SYN-FLOOD-001`, `SEC-TOR-001`, `SEC-TRAVERSAL-001`, `SEC-WEB-LOGIN-001`, `SEC-WEB-SCAN-001`, `SEC-WEBSHELL-001`, `SEC-XSS-001`.

### Memory on very large captures

Parsing streams the file (`RawPcapReader`, never `rdpcap`), but the resulting `PacketInfo` objects are all held in memory, because the detection rules need to see the whole capture.

Measured on two real captures of 440k packets: roughly **420 bytes per packet**, detection included; a botnet capture of 793k packets needed about 510 (the process itself starts at about 100 MB). So roughly:

| Capture | Approx. memory |
| --- | --- |
| 300k packets | ~130–150 MB |
| 1M packets | ~420–510 MB |
| 10M packets | ~4.2–5.1 GB |

Memory scales with *packet count*, not file size — a capture of small packets holds far more packets per MB. The spread is wide enough that a single number would mislead: a 1.3 GB capture of 5.7 KB packets measured **269 MB** peak RSS with all four output formats (0.21× the file size, 7 seconds), while the same 1.3 GB made of minimum-size 64-byte packets would need roughly 5× the file size. Captures above 500 MB therefore log a warning giving that *range*, not one figure. The analysis is **not** refused, since refusing to process a large piece of evidence would be unacceptable in a forensic tool.

The planned fix is chunked processing: every detection rule has a bounded time window (5 minutes or less for most, one hour for slow port scans, name poisoning and rogue DHCP, six hours for slow exfiltration), so the capture can be split into time slices with an overlap of at least that window, with findings deduplicated across the overlap. This is deferred rather than rushed — getting the overlap or deduplication wrong would produce *silent false negatives*, which is the worst possible failure mode for a forensic tool.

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
