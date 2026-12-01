# Scenario 04 — Simulated Ransomware

**Incident ID:** IR-2026-11-30-004  
**Date (UTC):** 2026-11-30  
**Evidence status:** All evidence in this scenario is synthetic and created for training. No live incident was investigated.  
**Author:** Mizanur Rahman · Verification date: 2026-12-01

> **IMPORTANT — SIMULATED EXERCISE ONLY:** This scenario uses **harmless simulated events only**. There is **no real ransomware**, no ransomware was executed, and **no real data was encrypted**. 'Encrypted' files are synthetic records in `evidence/file-metadata.csv` marked with the exercise extension `.locked-simulated`. Do not treat this scenario as a record of a real attack.

## 1. Background

At 15:00 UTC on 2026-11-30, the SOC received multiple alerts from a file server (FILESRV-02, fictional): a rapid burst of file-rename and file-modification events, a new ransom-note file appearing in shared folders, and a spike in outbound connections. The pattern matches ransomware behaviour — mass file modification plus a ransom note. This is a **simulated exercise only**: the events exist as synthetic log entries and file-metadata records. **No real ransomware is involved, no ransomware was executed, and no real data was encrypted.** The exercise teaches recognition, scoping, and response without any destructive action.

## 2. Business Context

Northgate Logistics (~120 staff, fictional). FILESRV-02 hosts shared department folders, including Finance and Operations working files. A real ransomware event here would halt invoicing and dispatch — which is why the simulated exercise uses this server: the stakes make the response decisions realistic. In the synthetic exercise, the 'encrypted' files are records in `evidence/file-metadata.csv` with renamed extensions (`.locked-simulated`); the underlying lab files are ordinary text/CSV files and were never encrypted.

## 3. Initial Security Alert

**SIEM alerts — 15:00–15:04 UTC:** (1) 'Mass file modification — 240 files renamed/modified on FILESRV-02 in 4 minutes'; (2) 'Ransom note file created — `README_RESTORE_FILES.txt` (synthetic name) in 6 shared folders'; (3) 'Unusual outbound connection — FILESRV-02 → 203.0.113.78:443.' Severity: Critical (synthetic). The file server was isolated from the network at 15:07 UTC in the synthetic timeline. The ransom-note text in the exercise is a short synthetic paragraph demanding payment in cryptocurrency; it is not reproduced in full here and no payment is to be made in any circumstance.

## 4. Synthetic Evidence

Synthetic evidence is in `evidence/file-metadata.csv` (records for files renamed with the `.locked-simulated` extension, plus the ransom-note record), `evidence/windows-events.jsonl` (file-modification and 4688 events on FILESRV-02), `evidence/network-connections.csv` (FILESRV-02 → 203.0.113.78:443), and `evidence/timeline.csv` (14:50–16:00 UTC rows). **All 'encrypted' files are synthetic records only.** The lab contains no encrypted data, no ransomware binary, and no decryption tool. The ransom note is a synthetic text record.

## 5. Relevant Logs

```
2026-11-30T14:52:10Z  FILESRV-02: first bulk-rename events begin (synthetic, simulated)
2026-11-30T15:00:00Z  SIEM: mass file modification alert (240 files / 4 min, synthetic)
2026-11-30T15:01:22Z  FileCreate: README_RESTORE_FILES.txt in 6 shared folders (synthetic)
2026-11-30T15:02:40Z  Sysmon 3: FILESRV-02 -> 203.0.113.78:443 (TCP, synthetic)
2026-11-30T15:04:00Z  SIEM: outbound-connection alert for FILESRV-02
2026-11-30T15:07:00Z  FILESRV-02 isolated from network (synthetic response action)
2026-11-30T15:30:00Z  Backup verification started (synthetic): last clean backup 2026-11-29 22:00 UTC
```
All timestamps UTC. All events are simulated log entries, not records of a real attack.

## 6. Indicators of Compromise

| Indicator | Type | Value | Note |
|---|---|---|---|
| 203.0.113.78 | IP | `203.0.113.78` | TEST-NET-3; synthetic outbound destination |
| evil-example.com | Domain | `evil-example.com` | Fictional related domain |
| README_RESTORE_FILES.txt | Filename | Synthetic ransom-note filename | Appears in 6 shared folders (synthetic) |
| .locked-simulated | File extension | Synthetic renamed extension | Marks 'affected' files in the exercise only |
| SHA-256 (synthetic) | Hash | `f0e1d2c3b4a5968778695a4b3c2d1e0f0e1d2c3b4a5968778695a4b3c2d1e0f0` | Invented hex string, labelled synthetic — not a hash of a real file |

The extension `.locked-simulated` is an exercise marker. No real file in the lab carries it as an actual extension.

## 7. Investigation Objectives

1. Recognise the ransomware pattern (mass modification + ransom note + outbound contact) and declare a Critical incident.
2. Scope the impact: which shares, how many files, which hosts, and whether the activity spread.
3. Determine the entry point from the available synthetic evidence (initial access is *not* established in this exercise — see Root Cause Analysis).
4. Verify backup integrity and decide the recovery path without paying any ransom.
5. Practise the containment and communication decisions a real ransomware event requires.

## 8. Timeline

| Time (UTC) | Event |
|---|---|
| 14:52 | Bulk-rename activity begins (simulated) |
| 15:00 | SIEM mass-modification alert |
| 15:01 | Ransom-note files appear in 6 folders (simulated) |
| 15:02 | Outbound connection to 203.0.113.78:443 (simulated) |
| 15:07 | FILESRV-02 isolated |
| 15:30 | Backup verification started; last clean backup 2026-11-29 22:00 UTC |
| 16:00 | Scope confirmed: FILESRV-02 only in the synthetic evidence |

See `timelines/timeline-analysis.md` and `evidence/timeline.csv`.

## 9. Analyst Observations

- The pattern, not any single event, is the diagnosis: mass renames alone could be a script error; mass renames *plus* a ransom note *plus* an unusual outbound connection is ransomware behaviour.
- Isolation at 15:07 (7 minutes after the first alert) is the decisive action. Every minute of delay in a real event extends the encryption blast radius.
- The backup timestamp matters more than the alert timestamp: recovery depends on the last *clean* backup, and 'clean' must be verified (backups can be targeted).
- The entry point is not established in this synthetic exercise. A good analyst records that gap explicitly instead of guessing an entry vector.
- The ransom note is evidence, not an instruction: preserve it, photograph/record it, and do not follow its payment instructions.

## 10. Evidence Correlation

File-modification burst (SIEM/file logs) + ransom-note creation (file records) + outbound connection (network log) on the same server within ~10 minutes form the ransomware pattern. The file-metadata records tie the renamed files to the `.locked-simulated` marker and to the same timeframe. The network connection ties FILESRV-02 to 203.0.113.78, the same synthetic IOC seen in Scenario 02 — suggesting, within the fictional campaign, a shared infrastructure. The backup record (2026-11-29 22:00 UTC) is the recovery anchor and must be correlated against the start of malicious activity (14:52 UTC) to confirm the backup predates it.

## 11. MITRE ATT&CK Mapping

| Technique | ID | Evidence (simulated) |
|---|---|---|
| Data Encrypted for Impact | T1486 | Mass file rename/modification + ransom note (simulated) |
| Command and Control: Web Protocols | T1071.001 | FILESRV-02 → 203.0.113.78:443 (simulated) |
| Inhibit System Recovery | T1490 | Claimed as a *check*, not an observation: verify backups/shadow copies were not targeted |

Initial-access and persistence techniques are **not** mapped: the synthetic exercise does not establish how the server was first accessed. Do not map a technique without evidence for it.

## 12. Root Cause Analysis

**Immediate cause (simulated):** a ransomware-pattern process modified files on FILESRV-02 and left ransom notes.
**Not established:** the initial-access vector. The synthetic evidence does not show phishing, RDP brute force, or an exploited vulnerability for this server, and this report does not invent one. In a real investigation, establishing initial access would be a priority open question.
**Contributing factors (exercise):** shared-folder write access from a compromised account or host is the assumed path (to be verified); backup verification had not been rehearsed recently in the fictional organisation.
**Systemic cause:** the exercise highlights the need for tested, isolated backups and for mass-modification detection on file servers — the controls that decide whether a ransomware event is a recovery exercise or a business crisis.

## 13. Severity Assessment

**Severity: Critical (simulated).** A file server hosting Finance and Operations working files showed ransomware-pattern activity. In a real event this would be a business-halting incident. In this exercise the severity reflects the *pattern and the asset*, not real damage — no real data was encrypted. Impact in the exercise: FILESRV-02's shared folders (240 files, synthetic). Urgency: immediate isolation and backup verification.

## 14. Containment Recommendations

1. Isolate FILESRV-02 immediately (done 15:07 UTC in the synthetic timeline). Do not shut it down before preserving volatile evidence if procedure requires it — follow the organisation's forensic procedure.
2. Block 203.0.113.78 and `evil-example.com` at all enforcement points.
3. Disable the affected service accounts and reset credentials that had write access to the shares.
4. Search all hosts and servers for the ransom-note filename, the `.locked-simulated` marker (exercise), and the IOCs; isolate any additional hits.
5. Preserve logs, the ransom note, and a forensic image under chain of custody. Do **not** pay any ransom. Engage law-enforcement / CISA reporting channels per organisational policy in a real event.

## 15. Recovery Recommendations

1. Verify the last clean backup (2026-11-29 22:00 UTC, synthetic) is intact, untampered, and restorable — test-restore before committing.
2. Rebuild FILESRV-02 from known-good media; do not restore the affected system state.
3. Restore data from the verified clean backup only; scan restored files.
4. Re-verify backups fleet-wide and confirm backup isolation (offline / immutable copies) before returning the server to service.
5. Monitor for re-infection for 30 days; confirm the entry point is closed before reconnecting (open question until initial access is established).

## 16. Lessons Learned

- Mass file modification on a file server deserves a Critical alert and an immediate isolation playbook — minutes matter.
- Backups are only a recovery plan if they are isolated, tested, and verified clean. An untested backup is a hope, not a plan.
- Never pay a ransom as a first step: payment does not guarantee recovery and funds further crime (CISA guidance).
- Record what is *not* known (here: initial access) as prominently as what is known. A gap in the report is better than an invented entry vector.
- Practising ransomware response with harmless simulated events is the right way to prepare — the decisions are real even when the encryption is not.

## 17. Final Incident Report Summary

**SIMULATED EXERCISE — no real ransomware, no encryption of real data.** On 2026-11-30, file server FILESRV-02 (fictional) showed ransomware-pattern activity in synthetic logs: 240 files renamed/modified in 4 minutes, ransom notes (`README_RESTORE_FILES.txt`) in 6 folders, and an outbound connection to 203.0.113.78. The server was isolated at 15:07 UTC. MITRE mapping: T1486 (simulated) and T1071.001 (simulated). Severity: Critical (simulated). Recovery path: verified clean backup from 2026-11-29 22:00 UTC after a rebuild — no ransom payment. Open question: initial-access vector was not established in the synthetic evidence and must not be assumed.
