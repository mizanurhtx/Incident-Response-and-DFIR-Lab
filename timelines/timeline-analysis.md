# Timeline Analysis

**Verification date:** 2026-12-01. All events in this file are synthetic (2026-11-30, UTC). No live incident was investigated.

## 1. Why Timelines Matter

An incident timeline turns a pile of logs into a story: what happened first, what caused what, and how long the attacker had. In this lab, the timeline is the primary correlation tool — the same IOC (for example 203.0.113.45) appears in several scenarios, and only the timeline shows whether those appearances are one campaign or coincidence.

## 2. Timeline Method

1. **Collect from every source.** Endpoint (Windows Security, Sysmon), identity provider (sign-in logs), email gateway, proxy/firewall, DLP, and file-audit logs. No single source is complete — Scenario 01 needs four sources to prove its chain.
2. **Normalise to UTC.** Every timestamp in this lab ends in `Z` (UTC). When you work a real incident, convert every source to UTC first and record the original time zone and offset for each source. Never mix local times from different hosts in one timeline.
3. **Sort chronologically, then check causality.** A child process cannot start before its parent; a sign-in cannot precede the phishing click that captured the credential. If the sort violates causality, a timestamp is wrong — investigate, do not re-sort by hand to hide it.
4. **Record precision and gaps.** Note each source's timestamp precision (seconds here) and mark gaps explicitly (for example, 'no log coverage 09:21–09:44 UTC — proxy retention gap, synthetic'). A gap is a finding, not an empty row.
5. **Anchor on decisive events.** Delivery, first execution, first C2, first persistence, containment. Anchors let a reader follow the incident without reading every row.
6. **Corroborate, don't duplicate.** Two sources recording the same event (for example Sysmon 1 and Windows 4688 for one process creation) corroborate each other — record both, and note that they are one event, not two.
7. **Hash and preserve.** The timeline is an analysis product built from hashed evidence. Record the hash of each source file the timeline was built from, so the timeline can be re-derived.

## 3. Clock Skew Caveats

- **Hosts drift.** In a real environment, workstation clocks drift by seconds to minutes unless NTP is enforced. An event that appears 'before' its cause by a few seconds may be clock skew, not time travel. In this lab all timestamps are synthetic and self-consistent, so no skew is present — but the method still requires you to check.
- **How to check:** compare each host's clock against a reference (domain controller, NTP server) at collection time and record the offset. Apply the offset as a documented correction; never silently edit timestamps.
- **Cloud vs. endpoint:** identity-provider and SaaS timestamps are server-side and usually reliable; endpoint timestamps depend on the host clock. When cloud and endpoint disagree, trust the cloud timestamp and flag the endpoint offset.
- **Time zones:** a host set to local time (America/Chicago in the author's case, UTC−6) will log events six hours behind UTC. Convert explicitly and state the offset. All lab timestamps are already UTC.
- **Log-source latency:** SIEM ingestion can delay an event's *recorded* time vs. its *occurrence* time. Use the event's own timestamp, not the ingestion timestamp, for ordering.

## 4. Master Timeline

The master timeline is `evidence/timeline.csv` (43 rows, 2026-11-30, UTC, chronological). It covers all eight scenarios in one file so cross-scenario IOC recurrence can be checked in a single sort. Each row names its scenario in the `scenario` column.

```bash
python3 -c "
import csv
for row in csv.DictReader(open('evidence/timeline.csv')):
    print(row['timestamp_utc'], '|', row['host'], '|', row['event'])
"
```

## 5. Per-Scenario Timeline Tables

### Scenario 01 — Phishing / Credential Compromise (IR-2026-11-30-001)

| Time (UTC) | Event |
|---|---|
| 08:02 | Phishing email delivered to j.doe |
| 08:14 | j.doe clicks link, visits `mail-evil-example.com/verify` |
| 08:15 | Credentials entered on phishing page (synthetic) |
| 09:05 | Attacker sign-in as j.doe from 203.0.113.45 |
| 09:20 | 14 outbound phishing emails sent from j.doe's mailbox |
| 09:45 | Account disabled, sessions revoked, password reset forced |
| 10:15 | Malicious domain blocked; outbound mail purged |

### Scenario 02 — Malware on a Windows Endpoint (IR-2026-11-30-002)

| Time (UTC) | Event |
|---|---|
| 10:32 | Download of `Invoice-Update.exe` from `evil-example.com` |
| 10:38 | File created in Downloads |
| 10:39 | Process executed; scheduled task `MicrosoftUpdateCheck` created |
| 10:40 | Outbound connection to 203.0.113.78:443; EDR alert |
| 10:42 | Host auto-isolated |
| 11:05 | EDR full scan: no additional binaries (synthetic) |

### Scenario 03 — Suspicious PowerShell (IR-2026-11-30-003)

| Time (UTC) | Event |
|---|---|
| 13:05 | Macro document delivered by email |
| 13:12 | User opens the document in Word |
| 13:13 | Word spawns PowerShell with encoded command, Bypass policy |
| 13:14 | PowerShell connects to 203.0.113.45:443 |
| 13:15 | SIEM alert fires |
| 13:20 | PowerShell terminated by EDR; host flagged |
| 13:45 | Host isolated for review (synthetic) |

### Scenario 04 — Simulated Ransomware (IR-2026-11-30-004)

> Simulated exercise only — no real ransomware, no encryption of real data.

| Time (UTC) | Event |
|---|---|
| 14:52 | Bulk-rename activity begins (simulated) |
| 15:00 | SIEM mass-modification alert (simulated) |
| 15:01 | Ransom-note files appear in 6 folders (simulated) |
| 15:02 | Outbound connection to 203.0.113.78:443 (simulated) |
| 15:07 | FILESRV-02 isolated |
| 15:30 | Backup verification started; last clean backup 2026-11-29 22:00 UTC |

### Scenario 05 — Suspicious Outbound Network Activity (IR-2026-11-30-005)

| Time (UTC) | Event |
|---|---|
| 15:44 | DNS query for `evil-example.com` → 203.0.113.45 |
| 15:45 | First outbound connection (beaconing begins) |
| 15:45–16:20 | 48 connections at ~45-second intervals |
| 16:20 | SIEM alert fires |
| 16:35 | Owning process identified on host (synthetic) |
| 17:00 | Host isolated for investigation (synthetic) |

### Scenario 06 — Privilege Escalation (IR-2026-11-30-006)

| Time (UTC) | Event |
|---|---|
| 18:02 | k.lee logs on to WKSTN-063 (interactive) |
| 18:08 | Suspicious process spawns (synthetic) |
| 18:10 | Special privileges assigned to k.lee (4672) |
| 18:11 | Local admin account `svc_backup2` created (4720) |
| 18:12 | Service `BackupHelper` installed (7045) |
| 18:15 | SIEM correlated alert |
| 18:30 | Host isolated; `svc_backup2` disabled (synthetic) |

### Scenario 07 — Suspicious Cloud Sign-In (IR-2026-11-30-007)

| Time (UTC) | Event |
|---|---|
| 18:40 | Legitimate sign-in from office IP 198.51.100.23 |
| 18:58–19:04 | 12 failed sign-ins from 203.0.113.78 |
| 19:05 | Successful sign-in from 203.0.113.78; MFA not challenged |
| 19:08 | HR shared mailbox accessed |
| 19:11 | File list downloaded (names only) |
| 19:30 | Account disabled, sessions revoked |

### Scenario 08 — Data Exfiltration Indicators (IR-2026-11-30-008)

| Time (UTC) | Event |
|---|---|
| 19:32 | Bulk read of 120 files from Finance shares |
| 19:35 | Staging archive `Q4-Data.zip` created (470 MB) |
| 19:40 | Upload to 203.0.113.45 begins |
| 20:15 | Upload completes (480 MB); DLP alert fires |
| 20:30 | Host isolated |
| 20:45 | File review started: archive contents listed by name (synthetic) |

## 6. Cross-Scenario IOC Timeline

The shared synthetic IOCs recur across the day, which is the campaign signal the lab is designed to teach:

| IOC | First seen (UTC) | Scenarios |
|---|---|---|
| 203.0.113.45 | 09:05 (Scenario 01 attacker sign-in) | 01, 03, 05, 08 |
| 203.0.113.78 | 10:40 (Scenario 02 C2) | 02, 04, 07 |
| evil-example.com | 10:32 (Scenario 02 download) | 01, 02, 03, 04, 05, 07, 08 |
| mail-evil-example.com | 08:02 | 01 |

## 7. Worked Exercise

1. Load `evidence/timeline.csv` and filter to Scenario 05. What is the interval between the first and second beacon connections? (Answer from the data: 45 seconds.)
2. Find the earliest event involving 203.0.113.78 in the master timeline. Which scenario is it, and what does that imply about the campaign order?
3. Scenario 04's timeline is marked 'simulated' on every row. Why does the method require that marking? (Answer: so a simulated event is never mistaken for a real one in a later investigation or report.)
