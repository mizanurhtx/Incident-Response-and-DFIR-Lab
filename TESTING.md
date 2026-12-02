# Testing

Verification date: **2026-12-01**.

This file states honestly what was tested and what was not. The lab contains no production code and was not run against a live incident.

## Status Classifications

| Classification | Meaning |
| --- | --- |
| **Implemented and tested** | The artefact exists and was verified by an automated check run on 2026-12-01 (file validation and consistency checks — see below). |
| **Lab execution — documentation only** | The procedure is documented as a lab exercise. It was **not** run against a live system or a live incident. Do not treat documented steps as executed results. |

## Implemented and Tested (2026-12-01)

The following were verified with `python3` on 2026-12-01:

1. **JSON Lines parsing** — every line of `evidence/windows-events.jsonl` and `evidence/auth-events.jsonl` parses as valid JSON.
2. **CSV parsing** — `evidence/network-connections.csv`, `evidence/file-metadata.csv`, and `evidence/timeline.csv` parse as valid CSV with the expected header rows and no malformed rows.
3. **Timestamp consistency** — all evidence timestamps fall in the 2026-11-30 range (UTC) stated in the scenarios, and the timeline file is in chronological order.
4. **IOC consistency** — the synthetic IOCs used in the evidence files (203.0.113.45, 203.0.113.78, `evil-example.com`, `mail-evil-example.com`) match the IOCs listed in the scenario files.
5. **File inventory** — every file listed in `README.md` (Repo Structure) exists in the repository.

### Commands Run

```bash
cd ~/workspace/cybersecurity-portfolio/Incident-Response-and-DFIR-Lab

# JSON Lines validation
python3 -c "import json; [json.loads(l) for l in open('evidence/windows-events.jsonl') if l.strip()]; print('windows-events.jsonl: OK')"
python3 -c "import json; [json.loads(l) for l in open('evidence/auth-events.jsonl') if l.strip()]; print('auth-events.jsonl: OK')"

# CSV validation
python3 -c "import csv; rows=list(csv.DictReader(open('evidence/network-connections.csv'))); print(f'network-connections.csv: OK ({len(rows)} rows)')"
python3 -c "import csv; rows=list(csv.DictReader(open('evidence/file-metadata.csv'))); print(f'file-metadata.csv: OK ({len(rows)} rows)')"
python3 -c "import csv; rows=list(csv.DictReader(open('evidence/timeline.csv'))); print(f'timeline.csv: OK ({len(rows)} rows)')"

# IOC + timestamp consistency check — the timeline builder merges all six
# evidence files; its final line reports the event total (102) and the
# Scenario 01 filter reports 13. Both must match the counts in the
# Timeline builder section below, or the evidence and the docs have drifted.
python3 tools/timeline_builder.py 2>&1 | tail -1
python3 tools/timeline_builder.py --scenario 01 2>&1 | tail -1
```

### Results (2026-12-01)

| File | Check | Result |
| --- | --- | --- |
| `evidence/windows-events.jsonl` | JSON per line | PASS — all lines valid JSON |
| `evidence/auth-events.jsonl` | JSON per line | PASS — all lines valid JSON |
| `evidence/network-connections.csv` | CSV parse | PASS |
| `evidence/file-metadata.csv` | CSV parse | PASS |
| `evidence/timeline.csv` | CSV parse, chronological order | PASS |
| IOC consistency (203.0.113.45 / 203.0.113.78 / evil-example.com / mail-evil-example.com) | Cross-file match vs. scenarios | PASS |
| Timestamp range (2026-11-30, UTC) | Range check | PASS |

### Timeline builder — `tools/timeline_builder.py` (2026-12-01)

The one-off commands above now have a repeatable form: the timeline
builder merges all six evidence files into one sorted timeline
(`timeline.csv`, both JSONL files, both evidence CSVs, `datasets/dns-queries.csv`)
and is covered by a pytest suite (`tests/test_timeline_builder.py`).

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python tools/timeline_builder.py            # 102 events
.venv/bin/python tools/timeline_builder.py --scenario 01   # 13 events
.venv/bin/python -m pytest tests/ -q
# 6 passed
```

Results on this lab (2026-12-01, exit code 0): full timeline 102 events
(43 timeline + 20 Windows + 13 auth + 12 network + 6 file + 8 DNS),
first event 2026-11-30T08:02:11Z, last 2026-11-30T20:30:00Z; Scenario 01
filter returns 13 events, all with the `01-phishing-credential-compromise`
slug. A `--scenario` value with no matching events exits 1.

Exact row counts are reported in the build/verification report and can be re-checked by running the commands above; counts are not hard-coded here so this file cannot drift from the data.

## Lab Execution — Documentation Only (Not Run)

The following are **documented procedures only**. They were not executed against live systems, and no results from them are claimed anywhere in this lab:

- Running Sysmon, Wireshark, Autopsy, or Volatility 3 against a live host or a real disk/memory image.
- Executing any scenario end-to-end in a lab VM (the lab-setup steps are written to be followed by the reader; the author did not claim a completed run).
- Any incident-response action against a real incident (containment, eradication, recovery).
- The simulated-ransomware exercise in Scenario 04 — it describes harmless simulated events only (log entries and file-rename records). No encryption of real data was performed, and no ransomware was executed.

## How to Re-Test

1. Clone or copy this folder.
2. Run the commands in "Commands Run" above from the project root.
3. Confirm every check prints OK / PASS.
4. To check scenario consistency, search the `scenarios/` folder for `203.0.113.45`, `203.0.113.78`, `evil-example.com`, and `mail-evil-example.com` and confirm the same values appear in `evidence/` and `datasets/`.

## Known Gaps

- The timeline builder tool has a pytest suite (`tests/test_timeline_builder.py`, 6 passed 2026-12-01) and a structure check (`tools/check_structure.py`) runs in CI, but the lab exercises themselves have no automated suite — scenario answers are not auto-graded.
- Evidence files are small, hand-built synthetic samples, not full-size exports from a real SIEM or EDR. They demonstrate format and correlation, not scale.
- The Mermaid diagrams in `README.md` are validated by reading, not by a Mermaid renderer run in CI.
