# Incident Response and DFIR Lab

[![CI](https://github.com/mizanurhtx/Incident-Response-and-DFIR-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/mizanurhtx/Incident-Response-and-DFIR-Lab/actions/workflows/ci.yml)

## 1. Title

**Incident Response and DFIR Lab** — a hands-on, synthetic-evidence training lab for security operations centre (SOC) incident response and digital forensics and incident response (DFIR).

Author: Mizanur Rahman · Version 1.0.0 · Verification date: 2026-12-01 · License: MIT

## 2. Overview

This lab teaches the full incident-response workflow — from the first alert to the final report — using eight realistic, fully synthetic incident scenarios. Each scenario ships with an alert, synthetic logs and evidence, indicators of compromise (IOCs), a timeline, MITRE ATT&CK mapping, root-cause analysis, and containment and recovery recommendations.

The lab is built for a SOC analyst, junior DFIR practitioner, or cybersecurity student who wants to practise triage, log analysis, timeline building, evidence correlation, and incident reporting without access to a production environment or a live incident.

**Honest statement:** all evidence and logs in this lab are synthetic and invented for training. The lab was **not** run against a live incident, no real malware is included, and no malware is executed anywhere in this lab. Scenario 04 (simulated ransomware) uses harmless simulated events only — log entries and file-rename records — and encrypts no real data.

## 3. Problem Statement

New SOC and DFIR analysts face a practical gap: textbooks and frameworks (NIST SP 800-61, MITRE ATT&CK) describe what incident response *should* look like, but there are few safe, self-contained labs that provide realistic alerts, logs, and evidence to practise on. Real incident data is confidential and cannot be shared, commercial training ranges are expensive, and practising on a production system is unsafe.

This lab closes that gap with a free, offline, synthetic lab: eight end-to-end scenarios with consistent IOCs, parseable evidence files, timeline exercises, and a worked example final report — so an analyst can practise the whole workflow, from triage to reporting, on their own machine in an isolated VM.

## 4. Objectives

By working through this lab, the analyst will be able to:

1. Triage a security alert and decide whether it is a true positive, false positive, or benign event.
2. Analyse Windows Security and Sysmon-style events (logon, process creation, privilege assignment, service installation).
3. Correlate evidence across sources — endpoint logs, authentication logs, network connections, and file metadata — into a single timeline.
4. Build and interpret an incident timeline in UTC, accounting for clock skew and time-zone handling.
5. Map observed behaviour to MITRE ATT&CK techniques with evidence, not guesswork.
6. Determine root cause and assess severity using a documented, repeatable method.
7. Recommend proportionate containment, eradication, and recovery actions.
8. Handle evidence correctly, including chain of custody, hashing, and preservation.
9. Write a clear final incident report for both technical and executive audiences.

## 5. Key Features

- **8 complete scenarios** — phishing/credential compromise, Windows malware, suspicious PowerShell, simulated ransomware, suspicious outbound network activity, privilege escalation, suspicious cloud sign-in, and data-exfiltration indicators. Each scenario has the same 17-section structure, so scenarios are directly comparable.
- **Consistent synthetic IOCs** — the same TEST-NET IPs (`203.0.113.45`, `203.0.113.78`), domains (`evil-example.com`, `mail-evil-example.com`), and labelled-synthetic hashes recur across scenarios wherever the scenarios overlap, so correlation practice is realistic.
- **Parseable evidence** — `windows-events.jsonl`, `auth-events.jsonl`, `network-connections.csv`, `file-metadata.csv`, and `timeline.csv` all parse with standard tools (`python3`, `jq`, spreadsheet applications) and are validated on 2026-12-01 (see `TESTING.md`).
- **Timeline method** — a documented approach to event ordering, UTC normalisation, and clock-skew caveats, plus per-scenario timeline tables.
- **Free-tools-only lab setup** — Windows Event Viewer, Sysmon, PowerShell, Python, Wireshark, Autopsy, and Volatility 3. No paid tooling is required.
- **Worked example report** — a full final incident report for Scenario 01, showing the standard of reporting the other scenarios should be written to.
- **Safety-first design** — isolated-VM guidance, a no-malware-execution rule, and cleanup steps in every relevant file.

## 6. Technical Architecture

The lab has no server, no agent, and no network service. It is a static set of documents and data files, designed to be read and analysed with free tools on an isolated lab VM:

```text
Analyst (lab VM, isolated network)
  │
  ├─ Reads scenarios/*.md            (alert + narrative + questions)
  ├─ Analyses evidence/*.jsonl/.csv  (endpoint, auth, network, file data)
  ├─ Builds timelines from timelines/timeline-analysis.md
  ├─ Correlates IOCs across files   (grep / python / PowerShell)
  ├─ Checks behaviour in lab-setup/ tools (Event Viewer, Wireshark, Autopsy, Volatility 3)
  └─ Writes findings as an incident report (template: investigation-reports/)
```

Evidence flows in one direction — from the synthetic data files to the analyst's notes and report. Nothing in the lab phones home, executes code, or modifies the host. The only "execution" is the analyst running read-only parsers (`python3`, `jq`, `Get-Content`) over the evidence files.

Design principles:

- **Read-only analysis:** evidence files are treated as read-only originals; analysts work on copies and record hashes before and after.
- **Deterministic IOCs:** a small, fixed IOC set is reused across scenarios so correlation is checkable.
- **UTC everywhere:** every timestamp is UTC (suffix `Z`), and the timeline method documents how to handle clock skew.
- **Framework-aligned:** workflow follows NIST SP 800-61 Rev. 3; forensic handling follows NIST SP 800-86; behaviour mapping uses MITRE ATT&CK.

## 7. Tech Stack

| Component | Technology / Tool | Purpose |
| --- | --- | --- |
| Documentation | Markdown, Mermaid | Scenarios, reports, diagrams |
| Evidence format | JSON Lines (`.jsonl`), CSV | Parseable synthetic logs |
| Analysis language | Python 3.12 (standard library only) | Validation and log parsing |
| Timeline tool | Python 3.12 (standard library only) | `tools/timeline_builder.py` merges all evidence files into one sorted timeline |
| Analysis shell | PowerShell 5.1 / 7 | Windows log and event analysis |
| Endpoint telemetry | Windows Event Viewer, Sysmon | Event IDs 4624/4625/4672/4688/4698/4720/7045; Sysmon 1/3/11 |
| Network analysis | Wireshark | Packet capture and display-filter analysis |
| Disk forensics | Autopsy (open source) | File-system and timeline analysis |
| Memory forensics | Volatility 3 (open source) | Memory-image analysis concepts |
| Version control | Git (optional) | Tracking analyst notes and reports |

No database, web framework, or cloud service is required. Python is used only with its standard library (`json`, `csv`) for validation — no third-party packages are needed.

## 8. Repo Structure

```text
Incident-Response-and-DFIR-Lab/
├── README.md                          # This file (18 sections)
├── LICENSE                            # MIT License, copyright 2026 Mizanur Rahman
├── SOURCES.md                         # Sources: title / publisher / URL / section / access date / claim supported
├── CHANGELOG.md                       # Version history (1.0.0 — 2026-12-01)
├── SECURITY.md                        # Security policy and synthetic-data statement
├── TESTING.md                         # Honest test status and re-test instructions
├── scenarios/
│   ├── 01-phishing-credential-compromise.md
│   ├── 02-malware-windows-endpoint.md
│   ├── 03-suspicious-powershell.md
│   ├── 04-simulated-ransomware.md
│   ├── 05-suspicious-outbound-network.md
│   ├── 06-privilege-escalation.md
│   ├── 07-suspicious-cloud-signin.md
│   └── 08-data-exfiltration-indicators.md
├── evidence/
│   ├── windows-events.jsonl           # Synthetic Windows Security / Sysmon-style events
│   ├── auth-events.jsonl              # Synthetic authentication events
│   ├── network-connections.csv        # Synthetic network connections
│   ├── file-metadata.csv              # Synthetic file metadata (paths, sizes, MAC times)
│   └── timeline.csv                   # Master synthetic timeline (chronological, UTC)
├── tools/
│   ├── timeline_builder.py            # Merge all evidence files into one sorted timeline
│   └── check_structure.py             # Verify the 17 sections in every scenario
├── tests/
│   └── test_timeline_builder.py       # pytest suite for the timeline builder
├── requirements-dev.txt               # pytest (dev only)
├── datasets/
│   ├── README.md                        # What lives in datasets/ and why
│   └── dns-queries.csv                  # Synthetic DNS queries (8 rows) matching the network evidence
├── timelines/
│   └── timeline-analysis.md           # Timeline method + per-scenario timeline tables
├── lab-setup/
│   ├── lab-setup.md                   # Free-tools-only setup, isolated VM, cleanup
│   └── tools.md                       # Tool inventory: purpose, license, cost
├── investigation-reports/
│   └── IR-2026-11-30-001-phishing-credential-compromise.md
└── docs/
    └── images/
        ├── timeline.png  # §12d merged-timeline chart, plotted from timeline_builder.py output
        └── tests.png     # timeline_builder.py + pytest output (real run)
```

> Note on `datasets/`: the evidence files live in `evidence/` and are the canonical datasets for this release. `datasets/` holds extended synthetic datasets that supplement them — in v1.0.0, `dns-queries.csv` (8 synthetic DNS records matching the network evidence). Future extended datasets will be added here (see Roadmap). No file is duplicated between the two folders.

## 9. Installation

There is nothing to install to read the lab. To use it:

1. **Copy the folder** to your lab machine (or clone the portfolio repository containing it).
2. **Use an isolated VM** for any hands-on tool exercises — see `lab-setup/lab-setup.md` before installing tools. Do not run lab exercises on a production host.
3. **Verify the evidence files parse** (optional but recommended — this is the first exercise):

   ```bash
   cd Incident-Response-and-DFIR-Lab
   python3 -c "import json; [json.loads(l) for l in open('evidence/windows-events.jsonl') if l.strip()]; print('windows-events.jsonl: OK')"
   python3 -c "import json; [json.loads(l) for l in open('evidence/auth-events.jsonl') if l.strip()]; print('auth-events.jsonl: OK')"
   python3 -c "import csv; print('network:', len(list(csv.DictReader(open('evidence/network-connections.csv')))), 'rows')"
   python3 -c "import csv; print('files:', len(list(csv.DictReader(open('evidence/file-metadata.csv')))), 'rows')"
   python3 -c "import csv; print('timeline:', len(list(csv.DictReader(open('evidence/timeline.csv')))), 'rows')"
   ```

4. **Install the free analysis tools** only if you want the hands-on tool exercises: follow `lab-setup/lab-setup.md` (Sysmon, Wireshark, Autopsy, Volatility 3, Python 3). All are free / open source.
5. **Start with Scenario 01**, then work through the scenarios in order — they share IOCs, so later scenarios reward what you learned in earlier ones.

Requirements: a text editor or Markdown reader, Python 3.8+ (for validation), and optionally a Windows 10/11 VM for the tool exercises. No internet access is required to read the lab; internet is needed only to download the free tools listed in `lab-setup/tools.md`.

## 10. Configuration

There is no application configuration file — the lab is documentation and data, not software. The configurable items are the analyst's own lab choices, documented in `lab-setup/lab-setup.md`:

| Setting | Default in this lab | Where to change it |
| --- | --- | --- |
| Time zone for analysis | UTC (`Z` suffix on all timestamps) | Keep UTC; convert only when presenting to a local audience, and state the offset used |
| Sysmon configuration | SwiftOnSecurity public config (recommended starting point) | `lab-setup/lab-setup.md` |
| Evidence working copies | Work on copies; keep originals read-only and hashed | Analyst's own working folder |
| Case numbering | `IR-YYYY-MM-DD-NNN` (example: `IR-2026-11-30-001`) | `investigation-reports/` |
| Severity scale | Low / Medium / High / Critical, per NIST SP 800-61 Rev. 3 prioritisation guidance | Scenario severity-assessment sections |

No credentials, API keys, or secrets are used anywhere in this lab. If you add your own lab accounts, keep them inside the isolated VM and never reuse a real password.

## 11. Usage Examples

### Example 1 — Triage Scenario 01 (phishing / credential compromise)

1. Read `scenarios/01-phishing-credential-compromise.md` — start with "Initial security alert" and "Investigation objectives".
2. Search the evidence for the sender domain and the affected user:

   ```bash
   grep -i "mail-evil-example.com" evidence/*.jsonl evidence/*.csv
   grep -i "j.doe" evidence/auth-events.jsonl
   ```

3. List the failed-then-successful logon pattern for the affected account:

   ```bash
   python3 -c "
   import json
   for line in open('evidence/auth-events.jsonl'):
       e = json.loads(line)
       if e.get('user') == 'j.doe':
           print(e['timestamp'], e['event'], e.get('source_ip'), e.get('result'))
   "
   ```

4. Write your findings against the scenario's severity-assessment and containment sections, then compare with the worked report in `investigation-reports/IR-2026-11-30-001-phishing-credential-compromise.md`.

### Example 2 — Correlate a suspicious IP across all evidence

```bash
grep -r "203.0.113.45" evidence/ scenarios/ timelines/
```

Expected: the IP appears in the phishing scenario (Scenario 01), the outbound-network scenario (Scenario 05), the exfiltration scenario (Scenario 08), and the network-connections and timeline evidence files. That cross-scenario recurrence is deliberate — it is the same synthetic actor infrastructure reused across the campaign.

### Example 3 — Build a timeline from the evidence

```bash
python3 -c "
import csv
for row in csv.DictReader(open('evidence/timeline.csv')):
    print(row['timestamp_utc'], '|', row['host'], '|', row['event'])
"
```

Then read `timelines/timeline-analysis.md` for the method (event ordering, UTC normalisation, clock-skew caveats) and check your ordering against the per-scenario tables.

### Example 4 — Check a file hash (synthetic) in the file metadata

```bash
grep -i "invoice" evidence/file-metadata.csv
```

The hash column is labelled synthetic. In a real investigation you would submit a real hash to your threat-intelligence source; here, the point of the exercise is to practise the workflow — record the hash, note its source, and do not treat a synthetic value as a real indicator.

## 12. Screenshots / Diagrams

There are no screenshots of a live incident in this lab — the evidence is synthetic text data, and no live system was investigated. The diagrams below are Mermaid flowcharts describing the workflow and the evidence-handling process.

### 12a. Incident Response Workflow (NIST SP 800-61 Rev. 3)

```mermaid
flowchart TD
    A[Preparation<br/>Policies, tools, training,<br/>lab VM, contacts] --> B[Detection & Analysis<br/>Alert triage, scoping,<br/>evidence collection]
    B --> C{True positive?}
    C -->|No — false positive / benign| Z[Close with notes<br/>Tune detection]
    C -->|Yes — incident confirmed| D[Containment<br/>Short-term: isolate host,<br/>disable account, block IOC]
    D --> E[Eradication<br/>Remove persistence,<br/>reset credentials,<br/>patch root cause]
    E --> F[Recovery<br/>Restore from clean backup,<br/>monitor, return to service]
    F --> G[Post-Incident Activity<br/>Lessons learned,<br/>report, improve controls]
    G --> A
```

### 12b. Evidence Handling and Chain of Custody (NIST SP 800-86)

```mermaid
flowchart LR
    A[Identify<br/>sources] --> B[Preserve<br/>Isolate, do not alter<br/>originals]
    B --> C[Collect<br/>Forensic image /<br/>log export]
    C --> D[Hash<br/>SHA-256 of original<br/>and working copy]
    D --> E[Document<br/>Chain of custody:<br/>who, what, when, where]
    E --> F[Analyse<br/>Working copy only]
    F --> G[Report<br/>Findings traceable<br/>to hashed evidence]
    G --> H[Retain / Dispose<br/>Per policy,<br/>secure deletion]
```

Chain-of-custody rules applied in this lab: record the collector, date/time (UTC), source system, evidence description, and hash for every item; work only on copies; log every transfer; and never analyse the original. The synthetic evidence files in `evidence/` are the "originals" for training purposes — hash them before you start, work on copies, and re-hash at the end.

### 12c. Evidence to Timeline (what `tools/timeline_builder.py` does)

A step-by-step demonstration script (setup, Scenario 01 timeline, full 102-event campaign timeline, test suite, IOC cross-check): [docs/demonstrations/dfir-investigation-demo.md](docs/demonstrations/dfir-investigation-demo.md).

```mermaid
flowchart TD
    A[Alert<br/>scenarios/*.md §3] --> B[Collect evidence<br/>evidence/*.jsonl + *.csv, datasets/dns-queries.csv]
    B --> C[Build timeline<br/>tools/timeline_builder.py — merge, normalise to UTC, sort]
    C --> D[Correlate<br/>Same IOCs across sources, same moment in several files]
    D --> E[Map to ATT&CK<br/>Scenario §11 — only techniques the evidence supports]
    E --> F[Root cause + severity<br/>Scenario §12-13]
    F --> G[Contain & recover<br/>Scenario §14-15]
    G --> H[Write the report<br/>investigation-reports/]
```

The builder prints one line per event, sorted by time, with the source
file cited — so the same moment seen in the endpoint log, the auth log,
and the network log shows up three times, which is how corroboration
looks in a real timeline.

### 12d. Merged timeline, plotted (102 events)

![Merged incident timeline — 102 events by host and source file](docs/images/timeline.png)

*Plotted from the real output of `tools/timeline_builder.py` (run
2026-12-01): 102 events merged from `evidence/timeline.csv` (43),
`windows-events.jsonl` (20), `auth-events.jsonl` (13),
`network-connections.csv` (12), `datasets/dns-queries.csv` (8) and
`evidence/file-metadata.csv` (6), 2026-11-30 08:02–20:30 UTC. Each dot is
one event; colour is the source file it came from. Note that `timeline.csv`
alone holds 43 events — the 102 total is the merged timeline across all
six evidence files, which is what the builder prints.*

### 12e. Validation output (real run)

![timeline_builder.py output and pytest 6 passed](docs/images/tests.png)

*`python tools/timeline_builder.py | tail -5` (102 events) and
`python -m pytest tests/ -q` (6 passed), run 2026-12-01.*

## 13. Testing Instructions

See `TESTING.md` for the full statement, including the honest distinction between what was tested and what is documentation only.

Quick re-test (from the project root, 2026-12-01 verification):

```bash
python3 -c "import json; [json.loads(l) for l in open('evidence/windows-events.jsonl') if l.strip()]; print('windows-events.jsonl: OK')"
python3 -c "import json; [json.loads(l) for l in open('evidence/auth-events.jsonl') if l.strip()]; print('auth-events.jsonl: OK')"
python3 -c "import csv; rows=list(csv.DictReader(open('evidence/network-connections.csv'))); print(f'network-connections.csv: OK ({len(rows)} rows)')"
python3 -c "import csv; rows=list(csv.DictReader(open('evidence/file-metadata.csv'))); print(f'file-metadata.csv: OK ({len(rows)} rows)')"
python3 -c "import csv; rows=list(csv.DictReader(open('evidence/timeline.csv'))); print(f'timeline.csv: OK ({len(rows)} rows)')"
```

Expected result: every check prints OK. If any check fails, the evidence file is corrupt or has been edited — re-copy it from the repository and report the failure.

**Timeline builder.** `tools/timeline_builder.py` merges every evidence
file into one chronological timeline (102 events for this lab). Filter to
one scenario, or get a Markdown table with `--markdown`:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python tools/timeline_builder.py --scenario 01
.venv/bin/python tools/timeline_builder.py --scenario 01 --markdown
.venv/bin/python -m pytest tests/ -q
# 6 passed
```

Last run (2026-12-01): full timeline `102 events`, Scenario 01 `13 events`,
pytest `6 passed`.

**Continuous Integration.** Every push and pull request runs
`.github/workflows/ci.yml`: `tools/check_structure.py` verifies all 8
scenarios still have the 17 required sections, in order, and the workflow
then parses every evidence file (both JSONL files, all three CSVs, plus
`datasets/dns-queries.csv`) to catch corrupt or mistyped data. Run the
structure check locally with:

```bash
python tools/check_structure.py
```

To test IOC consistency, search for each IOC across `scenarios/`, `evidence/`, and `timelines/` and confirm the same values appear in each place they are supposed to (see `TESTING.md`).

**Not tested:** lab execution of Sysmon / Wireshark / Autopsy / Volatility 3 against live systems, and any end-to-end run against a live incident. Those procedures are documented only.

## 14. Security Considerations

- **Synthetic data only.** All IOCs, logs, accounts, and hashes are invented. Never use them as production blocking rules or threat intelligence — they would cause false positives and provide no protection.
- **No real malware.** No malware sample, payload, or executable code is included. Scenario 04 is a simulated exercise with log entries only.
- **Isolated lab only.** Hands-on tool exercises belong in an isolated VM with no production access (see `lab-setup/lab-setup.md` and `SECURITY.md`).
- **Evidence integrity.** Hash evidence before analysis, work on copies, and maintain chain of custody — the same discipline a real investigation requires, practised here on synthetic data.
- **No secrets in this repo.** No credentials, API keys, or personal data are included. Do not add any.
- **Privacy.** The fictional users in the scenarios are not real people. Do not map them to real employees.
- **Reporting issues.** See `SECURITY.md` for how to report a security issue in this repository.

## 15. Known Limitations

1. **Synthetic evidence, small scale.** The evidence files are hand-built samples (tens of events, not thousands). They demonstrate format, fields, and correlation — not the volume, noise, or messiness of a real SIEM export. The "Relevant Logs" blocks in each scenario describe the full log set an analyst would expect for that incident class; the evidence files contain a representative subset of those events, not every row the scenario text mentions.
2. **Lab not run against a live incident.** No scenario was executed end-to-end in a VM as part of this release, and no results from a live run are claimed. The lab-setup steps are written to be followed by the reader.
3. **No real EDR / SIEM data.** There are no raw Sysmon XML exports, no PCAP files, and no disk or memory images — only the CSV/JSONL summaries that such tools would produce. The tool exercises in `lab-setup/` describe how to generate real artefacts yourself.
4. **Single-worked-report coverage.** Only Scenario 01 has a full example final report. The other seven scenarios end with a "final incident report summary" section; writing their full reports is left as an exercise (see Roadmap).
5. **MITRE ATT&CK scope.** Mappings use only technique IDs the author is confident about. Sub-techniques and procedure-level detail beyond the synthetic evidence are not asserted.
6. **Limited automated validation.** A structure check
   (`tools/check_structure.py`), evidence parse checks, and the
   timeline-builder pytest suite (`tests/test_timeline_builder.py`)
   run in CI, but there is no test suite for the lab exercises
   themselves — scenario answers are not auto-graded.
7. **Time scope.** All synthetic events are dated 2026-11-30 (UTC). The lab does not cover multi-day or multi-month intrusions, and clock-skew handling is described as a method, not demonstrated with skewed data.
8. **Fictional organisation.** The scenarios use a fictional small company ("Northgate Logistics", ~120 staff). Industry-specific context (healthcare, finance, OT) is out of scope.

## 16. Future Roadmap

- [ ] **v1.1** — Full example final reports for Scenarios 02–08, following the Scenario 01 template.
- [x] **v1.0** — Automated validation tooling: `tools/timeline_builder.py` plus `tests/test_timeline_builder.py` (pytest) and `tools/check_structure.py`, all run in CI.
- [ ] **v1.2** — Extended synthetic datasets in `datasets/` (larger Windows event sample, a second day of auth logs, a DNS-query sample) with the same IOC set.
- [ ] **v1.2** — A worked Volatility 3 / Autopsy walkthrough using a lab-generated practice image (built by the reader following `lab-setup/`), with expected-output notes.
- [ ] **v1.3** — Detection-content exercises: Sigma-style rule sketches and KQL/Splunk-style query examples mapped to the scenario IOCs, clearly labelled as training content, not production detections.
- [ ] **v1.3** — A second fictional campaign reusing the same lab structure with a different IOC set, for repeat practice without memorised answers.
- [ ] **Future** — Instructor guide with answer keys, scoring rubrics, and timed-exercise variants.

Roadmap items are plans, not promises. Nothing listed here has been built yet.

## 17. References

Full entries — title, publisher, URL, section used, access date (2026-12-01), and the claim each supports — are in `SOURCES.md`. Summary:

- NIST SP 800-61 Rev. 3, *Computer Security Incident Handling Guide* — https://csrc.nist.gov/pubs/sp/800/61/r3/final
- NIST SP 800-86, *Guide to Integrating Forensic Techniques into Incident Response* — https://csrc.nist.gov/pubs/sp/800/86/final
- MITRE ATT&CK Enterprise Matrix — https://attack.mitre.org/matrices/enterprise/
- CISA Cybersecurity Best Practices — https://www.cisa.gov/topics/cybersecurity-best-practices
- SANS DFIR guidance and white papers — https://www.sans.org/white-papers/?focus-area=372
- Microsoft Learn — Windows security auditing and Event Log reference — https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/basic-security-audit-events
- Microsoft Sysinternals Sysmon documentation — https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- Wireshark documentation — https://www.wireshark.org/docs/
- Autopsy documentation — https://www.autopsy.com/documentation/
- Volatility 3 documentation — https://volatility3.readthedocs.io/

## 18. License

MIT License — Copyright (c) 2026 Mizanur Rahman. See `LICENSE` for the full text.

---

*Verification date: 2026-12-01. All evidence in this lab is synthetic. No live incident was investigated and no real malware was used.*

## Run it — timeline builder

`tools/timeline_builder.py` reads every evidence file
(`evidence/timeline.csv`, `windows-events.jsonl`, `auth-events.jsonl`,
`network-connections.csv`, `file-metadata.csv`, `datasets/dns-queries.csv`),
normalises each row to a timestamp, host, user, event, and scenario, and
prints them sorted by time. Standard library only — nothing to install
except pytest for the tests.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python tools/timeline_builder.py --scenario 01
```

Real output from this lab (2026-12-01) — Scenario 01, 13 events:

```text
2026-11-30T08:02:11Z | WKSTN-014 | j.doe | [timeline.csv] Phishing email delivered from mail-evil-example.com
2026-11-30T08:14:00Z | cloud | j.doe | [auth-events.jsonl] SignIn [198.51.100.23] — success
2026-11-30T08:14:30Z | WKSTN-014 | j.doe | [dns-queries.csv] DNS mail-evil-example.com (A) -> 203.0.113.45 [NOERROR]
2026-11-30T08:14:37Z | WKSTN-014 | j.doe | [timeline.csv] Clicked phishing link; visited mail-evil-example.com/verify
2026-11-30T08:14:37Z | WKSTN-014 | j.doe | [windows-events.jsonl] ProcessCreate (Event ID 4688): C:\Program Files\Google\Chrome\Application\chrome.exe
2026-11-30T08:14:37Z | WKSTN-014 | j.doe | [network-connections.csv] chrome.exe to mail-evil-example.com (203.0.113.45:443), 2400 bytes out
2026-11-30T08:15:02Z | WKSTN-014 | j.doe | [timeline.csv] Credentials entered on phishing page (synthetic)
2026-11-30T09:05:44Z | cloud | j.doe | [timeline.csv] Attacker sign-in from 203.0.113.45
2026-11-30T09:05:44Z | WKSTN-014 | j.doe | [windows-events.jsonl] LogonSuccess (Event ID 4624) [203.0.113.45]
2026-11-30T09:05:44Z | cloud | j.doe | [auth-events.jsonl] SignIn [203.0.113.45] — success
2026-11-30T09:20:19Z | cloud | j.doe | [timeline.csv] 14 outbound phishing emails sent
2026-11-30T09:20:19Z | cloud | j.doe | [auth-events.jsonl] MailboxSend [203.0.113.45] — success
2026-11-30T09:45:00Z | cloud | j.doe | [timeline.csv] Account disabled; sessions revoked; password reset forced
```

The same moment appears once per source file — the 08:14:37 click is in
the master timeline, the Windows event log, and the network log. That is
the point: one event, three independent records.

Other forms:

```bash
.venv/bin/python tools/timeline_builder.py              # all 8 scenarios, 102 events
.venv/bin/python tools/timeline_builder.py --scenario 07 --markdown   # Markdown table
.venv/bin/python -m pytest tests/ -q
# 6 passed
```
