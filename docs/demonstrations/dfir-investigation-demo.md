# DFIR Lab — Demonstration Script

A short, reproducible investigation walkthrough: build the merged timeline
for Scenario 01 (phishing / credential compromise), check it against the
other evidence files, and run the test suite. All data is synthetic.
Verified 2026-12-01 (Python 3.12.3, pytest 9.2.0).

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows PowerShell
# source .venv/bin/activate   # Linux / macOS
python -m pip install -r requirements-dev.txt
```

## 1. Build the Scenario 01 timeline

```bash
python tools/timeline_builder.py --scenario 01
```

`tools/timeline_builder.py` merges the six evidence files
(`evidence/timeline.csv`, `evidence/windows-events.jsonl`,
`evidence/auth-events.jsonl`, `evidence/network-connections.csv`,
`evidence/file-metadata.csv`, `datasets/dns-queries.csv`) into one
chronological list. Each line cites the file it came from, so the same
moment seen in two sources shows up twice — that is expected; the sources
corroborate each other.

Actual output (2026-12-01, first lines):

```text
13 events
2026-11-30T08:02:11Z | WKSTN-014 | j.doe | [timeline.csv] Phishing email delivered from mail-evil-example.com
2026-11-30T08:14:00Z | cloud | j.doe | [auth-events.jsonl] SignIn [198.51.100.23] — success
2026-11-30T08:14:30Z | WKSTN-014 | j.doe | [dns-queries.csv] DNS mail-evil-example.com (A) -> 203.0.113.45 [NOERROR]
2026-11-30T08:14:37Z | WKSTN-014 | j.doe | [timeline.csv] Clicked phishing link; visited mail-evil-example.com/verify
2026-11-30T08:14:37Z | WKSTN-014 | j.doe | [windows-events.jsonl] ProcessCreate (Event ID 4688): C:\Program Files\Google\Chrome\Application\chrome.exe
2026-11-30T08:14:37Z | WKSTN-014 | j.doe | [network-connections.csv] chrome.exe to mail-evil-example.com (203.0.113.45:443), 2400 bytes out
```

The story the timeline tells: phishing email → link clicked → Chrome
process → outbound connection to the same actor domain, then a cloud
sign-in from an unfamiliar IP (198.51.100.23). The full 13-event timeline
is the basis of the worked example report for Scenario 01
(`investigation-reports/`).

A Markdown table version is available with `--markdown`:

```bash
python tools/timeline_builder.py --scenario 01 --markdown
```

## 2. Build the full campaign timeline

```bash
python tools/timeline_builder.py
```

Actual output (2026-12-01): **102 events** merged across all six
evidence files (43 + 20 + 13 + 12 + 8 + 6). The scenarios share IOCs —
`203.0.113.45` / `mail-evil-example.com` recur in Scenarios 01, 05, and
08 — which is deliberate: the same synthetic actor infrastructure reused
across the campaign.

## 3. Run the test suite

```bash
python -m pytest -q
```

Actual output (2026-12-01):

```text
6 passed in 0.08s
```

The tests cover the timeline builder's merging, sorting, and scenario
filtering. The exact command is also what CI runs
(`.github/workflows/ci.yml`).

## 4. Cross-check one IOC by hand

Pick the actor IP from the timeline (`203.0.113.45`) and grep the evidence:

```bash
grep -r "203.0.113.45" evidence/ datasets/
```

Expected: hits in the phishing scenario (Scenario 01), the
outbound-network scenario (Scenario 05), the exfiltration scenario
(Scenario 08), and the network-connections and timeline evidence files.
See README §Example 1 for the full triage walkthrough.

## Limitations

- Only Scenario 01 has a full worked investigation report; Scenarios
  02–08 have scenario briefs and evidence but no completed final report
  yet (see ROADMAP.md in the central repo).
- Evidence is synthetic and hand-built, not captured from a live system.
  Timestamps are fixed to 2026-11-30; there is no live endpoint, SIEM, or
  EDR behind the lab.
