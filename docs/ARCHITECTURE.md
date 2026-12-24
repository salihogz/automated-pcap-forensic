# Architecture

How this tool is put together and **why** each part is the way it is. Most of
the design notes below record a concrete failure the current shape prevents —
they are the reasoning a future maintainer needs before changing something.

## Project Overview

Automated PCAP/PCAPNG forensic analysis tool (DFIR / network security). It parses a capture file, computes traffic statistics, runs a rule-based threat detection engine, enriches offending IPs against external threat-intel providers, and renders everything into a single self-contained offline HTML report. This is a portfolio/learning project (Python, DFIR, software engineering skills) built with production-oriented practices: SOLID, streaming/memory-friendly processing, fail-fast error handling, type hints, dataclasses. Many docstrings and comments in this codebase are in Turkish — match that convention when editing existing files.

## Commands

The venv at `venv/` already has all dependencies installed (Python 3.14).

```bash
# Run the tool (defaults to first file found under samples/, searched recursively)
python main.py
python main.py -f samples/malicious/some_capture.pcapng
python main.py -v                     # DEBUG-level logging
python main.py --format all           # html + json + csv + pdf (default is html only)
python main.py --format json pdf      # any subset
python main.py --no-intel             # never send IPs to external providers

# Tests
pytest                                 # full suite
pytest tests/test_parser.py            # single file
pytest tests/test_parser.py::test_name -v   # single test
pytest --cov --cov-report=html         # coverage (writes htmlcov/)

# Lint + dependency vulnerability scan (both run in CI)
ruff check .
pip-audit

# Docker (image runs the CLI; args after the image name go straight to main.py)
docker build -t pcap-forensic .
docker run --rm -v "$PWD/reports:/app/reports" pcap-forensic \
    -f samples/malicious/demo_capture.pcapng --format all
```

Coverage sources are configured in `pyproject.toml` (`source = ["."]` plus omits). Do **not** revert to `--cov=modules --cov=main`: `main` does not resolve as a module name there, so `main.py` silently dropped out of the report entirely — an uncovered file that simply isn't listed reads as if it were covered.

`SECURITY.md` states the threat model (the capture file is untrusted input) and the vulnerability reporting route; `.gitattributes` forces LF for text but marks `*.pcap*`/`*.png`/`*.pdf` **binary** — a line-ending rewrite would corrupt a capture and change the SHA-256 that the report prints as its chain-of-custody digest.

`pyproject.toml` configures ruff, pytest and coverage (it is **not** a packaging manifest — dependencies live in `requirements.txt` / `requirements-dev.txt`). Two ruff decisions there are deliberate and should not be "fixed": `RUF001/002/003` (ambiguous-unicode) are ignored because the Turkish docstrings/comments trigger 1600+ false positives, and `UP042` is ignored because switching `class X(str, Enum)` to `StrEnum` would change what `str(member)` returns — the report template relies on the current behaviour via `finding.severity|string`. `ruff format` has **not** been applied to the codebase, so CI runs `ruff check` only.

## Environment configuration

API keys for threat-intel providers are read from `.env` (via `python-dotenv`, loaded at the top of `main.py`) — never hardcode or log them:

- `VT_API_KEY` (VirusTotal)
- `ABUSEIPDB_API_KEY` (AbuseIPDB)
- `OTX_API_KEY` (AlienVault OTX)

A provider with no key configured is skipped (`ThreatIntelProvider.is_configured()`), not treated as an error.

## Pipeline and modules

Pipeline, orchestrated by `main.py`, entirely single-pass / streaming where possible:

```
PCAPParser.parse()          modules/parser.py
        │  list[PacketInfo]
        ▼
build_general_statistics()  modules/statistics.py
        │  GeneralStatistics
        ▼
ThreatDetector.detect()     modules/threat_detector.py  (runs modules/rules/)
        │  list[ThreatFinding]
        ▼
ThreatIntelService.enrich() modules/threat_intel.py   (parallel via ThreadPoolExecutor, public IPs only)
        │  dict[str, list[NormalizedIOCResult]]
        ▼
ExportPayload.build()       modules/exporters/base.py
        │
        ├─ Reporter.generate()   modules/reporter.py    →  reports/<clean|malicious>/<stem>_report.html
        └─ Exporter.export()     modules/exporters/     →  <stem>_report.json / <stem>_*.csv / <stem>_report.pdf
```

Data contracts live in `modules/models.py` and are shared across every stage: `PacketInfo` (one parsed packet), `ThreatFinding` (one detection-engine result), `GeneralStatistics` (single-pass traffic summary). Both `PacketInfo` and `ThreatFinding` are `frozen=True, slots=True` dataclasses — treated as immutable for chain-of-custody/data-integrity reasons; never mutate them in place, construct a new instance instead. `GeneralStatistics` distribution fields are plain `dict[str, int]`, deliberately converted from `collections.Counter` before being stored — `dataclasses.asdict()` (used by every `to_dict()`) reconstructs a `Counter` incorrectly, so never assign a raw `Counter` to a dataclass field that will be serialized.

**`modules/parser.py`** — `PCAPParser` streams raw records with Scapy's `RawPcapReader` (not `rdpcap`, to stay memory-friendly on large captures) and converts each one into a `PacketInfo`: ordinary TCP/UDP frames through `fast_headers.py`, everything else through full Scapy dissection. Application-layer protocol detection first checks Scapy layers (DNS/DHCP/NTP/SNMP/TLS/HTTP), then falls back to well-known port numbers. TLS/HTTP layer imports are wrapped in `try/except ImportError` at module level since they may be unavailable depending on the Scapy build. A packet with an unparseable timestamp is kept in the output with `epoch_time=0.0` rather than dropped; a packet that raises during per-field extraction is logged and skipped, and a stream that breaks midway (truncated or corrupt file) keeps every packet read so far. Only a file that yields no packet at all raises `RuntimeError`. Anything missing is written to `capture_notes`, copied by `main.py` into `GeneralStatistics.capture_notes` and shown in **every** output: Scapy silently treats most truncation as end-of-file, so `_CaptureStream` detects short reads and unread leftovers itself. `length` is the on-wire length (`wirelen`), not the captured byte count, otherwise snaplen-limited captures hide exfiltration. For tunnels the *outer* IP header and its own transport are reported; never use `packet.getlayer(TCP)`, which pairs inner ports with outer addresses.

**`modules/fast_headers.py`** — `HeaderReader.read()` reads IP/TCP/UDP headers straight from the bytes. The contract is absolute: it returns **exactly** what the Scapy path would, or `None`, in which case Scapy dissects the packet. A wrong answer here would not crash anything; it would silently alter evidence. It exists because Scapy dissects every packet to the innermost layer, and in a real capture 98% of packets were TCP/443 whose encrypted content only ever becomes the label "TLS": 236,843 packets took 57.8 s and now take about 3 s with identical output. It declines anything but plain Ethernet + IPv4 without options or IPv6 without extension headers, unfragmented, with consistent length fields. It also declines every port whose content Scapy dissects (DNS, DHCP, NTP, SNMP, VXLAN …), read from Scapy's own binding table so an upgrade cannot leave the list stale; TCP 80/443/8080 are the exception because their label does not depend on content. `tests/test_fast_headers.py` compares both paths on thousands of deliberately malformed frames — extend its generator before widening the fast path. VLAN, `tcpdump -i any`, tunnelled and DNS-heavy captures still run at Scapy speed.

**`modules/statistics.py`** — `build_general_statistics()` walks the packet list exactly once (documented O(N) requirement — do not add a second loop over packets here). Packets with `epoch_time <= 0` (the parser's bad-timestamp sentinel) are counted in totals but excluded from first/last-time, `capture_duration`, and the timeline, otherwise a single corrupt packet would blow out the capture duration to decades.

**`modules/threat_detector.py`** — `ThreatDetector.detect()` builds one `DetectionContext` and runs every function in `modules.rules.RULES` in order, concatenating their findings. It holds no detection logic itself. The order of `RULES` is part of the output: findings of equal severity are reported in that order.

**`modules/rules/`** — One file per rule family: `port_scans.py`, `floods.py`, `failed_connections.py`, `dns.py`, `exfiltration.py`. Shared code sits beside them: `windows.py` (sliding windows), `connections.py` (connection keys, flow initiators, unanswered SYNs), `dns_names.py` (base domain, entropy, infrastructure names). `context.py` holds the maps that several rules need, each computed once on first use; a rule must not rebuild them, and must not mutate them.

**Adding a rule:** a threshold/window pair in `config.py`, a `detect_*(ctx) -> list[ThreatFinding]` function in the matching family file (or a new file), one line at the end of `RULES`, and labels for any new evidence keys in `presentation._EVIDENCE_LABELS`. `tests/test_module_boundaries.py` fails if a `detect_*` function is not registered — an unregistered rule never runs, which is a silent false negative — or if one family imports another.

Most rules bucket packets by `(src_ip, dst_ip)` (or `(src_ip, base_domain)` for DNS tunneling) and slide a time window (`_scan_window_for_threshold` is the shared sliding-window implementation reused by the two port-scan-style rules) over sorted-by-time packets, matching against thresholds defined in `config.py`. `_is_egress_traffic`/`_is_public_ip`-style checks (`ipaddress.is_global`) are how "traffic leaving the internal network" is identified for exfiltration and for excluding private/reserved IPs from external TI lookups. `detect_port_scan` additionally filters out probable *response* traffic via `_is_probable_response_packet` (service source port → ephemeral destination port, using `config.EPHEMERAL_PORT_MIN`): without it, a plain DNS/NTP/QUIC server answering a client on a fresh ephemeral port each time reads as "N distinct ports contacted" and turns every clean capture into a HIGH-severity port scan. The documented trade-off is that source-port-spoofing scans (`nmap -g 53`) are missed by this rule; `detect_syn_scan` still catches TCP scans at the flag level, independently of this filter. `detect_failed_tcp_connections` is the one rule that must look **outside** its own bucket: a SYN and its SYN-ACK travel in opposite directions and therefore land in different `(src_ip, dst_ip)` buckets, so "was this SYN answered?" is resolved against a capture-wide map of direction-independent connection keys (`connection_key`, `_collect_syn_ack_times`). Three things there are load-bearing and were each a real false-positive source: (1) matching only within the SYN's own bucket meant no SYN was ever seen as answered, so any client opening 20+ connections to one destination in 60s — an ordinary browser — produced a MEDIUM finding; (2) the answer lookup is **time-bounded** (`FAILED_TCP_HANDSHAKE_TIMEOUT_SECONDS`, via `bisect_left`) because the kernel recycles ephemeral ports, and an unbounded match let a later successful connection on the same 4-tuple retroactively erase an earlier unanswered SYN; (3) SYNs are **deduplicated per connection** (earliest wins) because TCP retransmits an unanswered SYN 6–7 times, which otherwise counted one failed connection as six "attempts" and made the finding's own number untrue. `detect_syn_flood` exists because none of the other rules cover a volumetric flood: SYN-scan keys on *distinct ports* while a flood hammers one, and failed-TCP only counts *unanswered* SYNs while a live target answers every one. It groups by **target** `(dst_ip, dst_port)`, not source, since flood sources are typically spoofed and per-source grouping would shatter the attack into thousands of one-packet buckets.

Detection decisions that must stay: flow direction comes from `collect_flow_initiators` (port numbers alone mistake NAT clients for scan targets); SYN rules use `is_initial_syn`, not `flags == "S"` (ECN SYNs carry `SEC`); DNS behaviour is attributed to `dns_client`, never to the resolver; query *volume* alone is not tunneling; and entropy alone is not DGA (`looks_generated` lists the measured error rates). Names are compared lowercase, but evidence keeps the original spelling.

**`modules/intel_findings.py`** — Turns "a provider called this IP malicious" into a `SEC-INTEL-001` finding so it reaches the risk level; without it a report could say `TEMİZ` about a capture talking to a known-bad IP. HIGH needs two agreeing providers and no dissent, anything weaker is MEDIUM.

**`modules/threat_intel.py`** — Strictly scoped to enrichment only (`IP → provider queries → NormalizedIOCResult`); it does not do scoring, severity, or report generation by design (YAGNI, left to `intel_consensus.py` and `risk.py`). Each provider is a `ThreatIntelProvider` subclass implementing only `query()` and, optionally, `_extract_provider_error()` for its own error JSON shape; shared HTTP mechanics (timeout, retry-aware session, error classification into `ProviderErrorCode`) live in the base class's `_execute_request`. `NormalizedIOCResult.is_malicious` is a tri-state (`True`/`False`/`None`) — `None` means the provider couldn't render a verdict (e.g., no data), and must not be treated as "clean". Each provider applies a **threshold** before returning `True` (`VIRUSTOTAL_MALICIOUS_ENGINE_THRESHOLD`, `ABUSEIPDB_MALICIOUS_SCORE_THRESHOLD`, `OTX_MALICIOUS_PULSE_THRESHOLD`); the criterion used to be `> 0` for all three, which on a real browsing capture stamped GitHub Pages and an AWS host as "ZARARLI — all 3 providers agree" off 1–2 detections out of ~94 VirusTotal engines. This is the mirror image of the "unanswered ≠ clean" rule and matters just as much: `raw_score` is preserved either way, so a sub-threshold signal still reaches the report — the tool declines to render a *verdict*, it never hides evidence. Thresholds also created a third state the consensus has to name: every provider answers, none crosses its threshold, but some returned a **non-zero** score. Calling that "TEMİZ — all providers said clean" would overstate the data (nobody said clean), so `summarize_threat_intel` emits **`ŞÜPHELİ`** there and lists the raw signals in the detail line. Do not collapse it back into `TEMİZ`. The report's per-IP consensus is computed in `intel_consensus.summarize_threat_intel` **and never in the template**, precisely because that rule is easy to break: the old Jinja version fell into a `clean_count > 0` branch and printed "CONSENSUS: CLEAN" for an IP where two of three providers had timed out. Denominators there count *answering* providers, not configured ones, and a partially-answered clean result is labelled "KISMİ TEMİZ", never "TEMİZ". The consensus labels themselves (`ZARARLI` … `TEMİZ`) are named constants and their severity ordering lives in one tuple next to where they are produced (`intel_consensus.CONSENSUS_SEVERITY_ORDER`); the PDF table derives its sort from it. Keeping a second hand-maintained ordering elsewhere failed silently — an unmatched label fell to a default rank and sank to the bottom of the forensic table, below the clean rows. `ThreatIntelService.enrich()` caches per-IP results and never raises on a provider failure — a provider exception becomes an error `NormalizedIOCResult` instead, so one bad provider can't take down enrichment for the rest. Only globally-routable IPs are queried (`main.py`'s `_is_public_ip` filter) since private/reserved ranges are meaningless to these providers and some (e.g. OTX) reject them outright.

**The report layer is split by responsibility, and dependencies point one way:** `reporter.py` uses the modules below, and nothing except `main.py` imports `reporter.py`. It was once a single 1556-line file, and the JSON/CSV exporters had to import the HTML generator just to get the TI consensus. `tests/test_module_boundaries.py` enforces the direction.

**`modules/risk.py`** — `compute_risk_summary` is a pure function (`findings → RiskSummary`) driven by the severity-weight table (`_SEVERITY_WEIGHT`) and ordered threshold table (`_RISK_THRESHOLDS`); the exact threshold values are pinned to test expectations (see the comment in `risk.py`) — treat them as an API contract, not a tunable. `risk_score` is an *unbounded* weighted sum (20 HIGH findings = 300) and the threshold table is calibrated against that raw value, so it must never be scaled or clamped; the template renders it as-is. `risk_score_normalized` is the progress bar's fill percentage and is **not** the score — it is the position of the score's risk *band* on the bar (`_compute_risk_bar_position`: the four non-clean bands each occupy a quarter, interpolated within the band, the unbounded CRITICAL band saturating at `_CRITICAL_BAR_SATURATION_FACTOR` × its threshold). It was previously `min(risk_score, 100)`, which made the bar contradict its own label — one CRITICAL finding scores 30, so the report printed "KRİTİK" above a bar that was 30% full, reading visually as low risk. Use it for presentation only, never for comparisons or thresholds. The severity ordering used to sort findings lives here too.

**`modules/integrity.py`** — `compute_sha256()`, the chain-of-custody digest of the evidence file, read in chunks. An unreadable file yields `None` with a warning instead of aborting the report.

**`modules/intel_consensus.py`** — `summarize_threat_intel()`, the per-IP consensus described under `threat_intel.py`, plus its labels and their severity order. Every output and `intel_findings.py` call this one function.

**`modules/presentation.py`** — Human-readable preparation shared by HTML and PDF: time/byte/evidence formatting, `group_recurring_findings()`, and the template-ready statistics and finding rows. The risk score must be computed from the *ungrouped* findings, otherwise repeated detections collapse into one and the score drops.

**`modules/charts.py`** — `ChartBuilder` turns statistics into base64-embedded matplotlib PNGs (`matplotlib.use("Agg")`, no GUI backend) plus `TableRow` data — it has no knowledge of Jinja2 or the filesystem, so it's unit-testable in isolation. `text.parse_math=False` is set here and must stay: chart labels contain hostnames from the capture, and an attacker-chosen name such as `a$$b.com` used to make the whole report fail. The chart list (which charts, in what order, with which titles and descriptions) lives in the module-level `build_chart_sections()` because the PDF export renders the same set — two forensic artifacts of one capture showing different charts raises "which one is missing?".

**`modules/reporter.py`** — Strict separation between view (`templates/report.html.j2`, Jinja2) and generation logic. `Reporter` only orchestrates: validates input, calls the modules above, renders the template, writes the file. `Reporter.generate()` also takes an optional `sha256=` so `main.py` can hash the evidence file once and hand the same digest to both the report and the exports. The generated report is a single HTML file with no external references (charts inlined as base64) so it can be opened offline on an air-gapped forensic workstation.

**`modules/exporters/`** — JSON/CSV/PDF output formats, selected with `main.py --format` (default `html` only, so a bare `python main.py` behaves exactly as before). All three consume a single `ExportPayload` built once per run (`base.py`): this is not tidiness but correctness/cost — `sha256` reads the whole capture (four independent computations on a 1.3 GB evidence file would be absurd) and `risk_summary` must be identical across outputs, since two artifacts of the same capture reporting different risk levels is a forensic defect. `Exporter.export()` returns `list[Path]`, not `Path`, because CSV legitimately produces three files. **Machine formats keep raw data, human formats keep presentation**: JSON/CSV write ungrouped findings and epoch timestamps; HTML/PDF group repeated detections (`group_recurring_findings`) and format times — a grouped row cannot be un-grouped, so the lossless representation is what gets exported. Every format imports the TI consensus from `intel_consensus.summarize_threat_intel` rather than recomputing it; the tri-state `is_malicious` must never collapse to "clean" (`null` in JSON, the literal `unknown` in CSV — deliberately not a blank cell, which reads as `false` — and "hüküm yok" in the PDF). The PDF (`pdf_exporter.py`) is a paper document, not a rendering of the HTML: A4, `Sayfa X / Y` footers via a two-pass canvas so a removed page is detectable, and it registers **DejaVu Sans from matplotlib's bundled font data** because ReportLab's built-in Helvetica is WinAnsi and has no `ğ ş ı İ` — every Turkish label in the report would be corrupted. Missing font degrades to Helvetica with a warning; missing `reportlab` disables only the PDF format (guarded module-level import) and never breaks JSON/CSV. Text going into a ReportLab `Paragraph` must be escaped (`_esc`) — it is parsed as mini-XML and capture-derived data is untrusted.

**`modules/output_paths.py`** — `resolve_output_dir()`, the `clean`/`malicious` subfolder rule, shared by `reporter.py` and the exporters so all artifacts of one capture land in the same directory. It reads `config.REPORTS_DIR` at *call* time, not import time, because tests monkeypatch that attribute to keep output out of the project tree.

**`config.py`** — Single source of truth for all thresholds, time windows, directory paths (auto-created on import), API base URLs/env-var names, and lookup tables (`PROTOCOL_MAP`, `DNS_QTYPE_MAP`). Detection rules and report thresholds should read from here rather than hardcoding values inline. `TOOL_VERSION` also lives here and is the *only* place the version is written — `main.py`'s banner, `reporter._TOOL_VERSION` (which the report prints under "Araç Sürümü") and `pyproject.toml` must all agree; a test asserts this, because three copies had already drifted apart once.

## Docker

Multi-stage build (`Dockerfile`): dependencies go into a venv in the builder stage, only `/opt/venv` plus runtime sources reach the final image; tests, scripts and docs are excluded via `.dockerignore`. Three things there are load-bearing and easy to break:

- **`.dockerignore` needs `**/*.pcapng`, not `*.pcapng`.** Unlike `.gitignore`, a bare `*.pcapng` in `.dockerignore` only matches the context *root*, so `samples/clean/*.pcapng` was silently copied in — a 1.3 GB development capture ended up baked into the image (3.19 GB → 470 MB once fixed). A CI step asserts the synthetic demo is the only capture in the image, and another asserts `.env` isn't in it.
- **`/app/reports` and `/app/logs` are `0777`.** The image runs as non-root `forensic` (UID 1000), but it must also survive `--user $(id -u):$(id -g)` with an arbitrary UID that doesn't exist in the image — otherwise `config.py`'s directory creation and the log `FileHandler` raise `PermissionError` at startup. Host mounts override these permissions anyway.
- **The version is a build arg (`TOOL_VERSION`), not a hardcoded `LABEL`.** `config.TOOL_VERSION` is the single source of truth (a test pins `main.py`, `reporter.py` and `pyproject.toml` to it); a literal in the Dockerfile would be a fourth copy waiting to drift. The default is `dev`, which is honest rather than wrong.

`MPLCONFIGDIR=/tmp/matplotlib` is set because a non-root (possibly HOME-less) user can't write matplotlib's default cache path. There is deliberately no `docker-compose.yml`: the tool is a one-shot CLI taking different arguments each run, so compose would only add `docker compose run --rm …` in front of the same arguments.

## Testing conventions

- One `tests/test_<module>.py` per module, plus `test_detection_accuracy.py` (false positives and missed attacks) and `test_capture_integrity.py` (damaged captures and how reports show them); no `conftest.py` — fixtures are defined locally per test file.
- `test_exporters.py` asserts on the *meaning* of the output, not just that a file appeared: tri-state `is_malicious` survives every format, findings stay ungrouped in JSON/CSV but grouped in the PDF, the TI consensus matches the HTML report's, and Turkish characters survive PDF font embedding. PDF assertions go through `pypdf` text extraction with whitespace collapsed — ReportLab wraps cell text, so a phrase can be split across lines and a naive substring check fails on layout rather than content.
- Tests must never write into the project tree. `Reporter.generate()` derives its output path from `config.REPORTS_DIR`, so any test that calls it has to monkeypatch that attribute (`test_reporter.py` does it via an autouse `isolated_reports_dir` fixture, `test_main.py` inline); without it every run left artifacts in the real `reports/clean/`.
- `tests/snapshots/report_snapshot.html` is used for reporter snapshot-style assertions.
- Samples for manual/integration testing live under `samples/clean/` and `samples/malicious/`; actual `.pcap`/`.pcapng` files are gitignored (only `.gitkeep` is tracked) — don't assume a sample file exists in a fresh checkout.
