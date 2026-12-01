# Scenario 08 — Data Exfiltration Indicators

**Incident ID:** IR-2026-11-30-008  
**Date (UTC):** 2026-11-30  
**Evidence status:** All evidence in this scenario is synthetic and created for training. No live incident was investigated.  
**Author:** Mizanur Rahman · Verification date: 2026-12-01

## 1. Background

At 20:15 UTC on 2026-11-30, the data-loss-prevention (DLP) / SIEM system flagged a large outbound transfer from workstation WKSTN-071 (fictional, Finance) to 203.0.113.45: 480 MB uploaded to `evil-example.com` over 35 minutes, in the evening, outside the user's normal hours, with the data staged in a single archive file first. The pattern — staging, compression, then a large upload to a new external destination — is a data-exfiltration pattern. This scenario practises exfiltration analysis: staging detection, volume analysis, and the difference between 'data left' and 'data was sensitive'.

## 2. Business Context

Northgate Logistics (~120 staff, fictional). WKSTN-071 belongs to a Finance analyst with access to supplier pricing, payroll summaries, and customer contract files. A 480 MB upload from Finance to an unknown external destination is a potential data-breach event with regulatory and commercial consequences. The fictional organisation's DLP policy flags uploads over 100 MB to new destinations; this transfer exceeded that threshold nearly fivefold. Business impact in the synthetic scenario: a large volume left the network; the sensitivity of the staged data is recorded as 'unconfirmed pending file review' — the scenario does not claim the data was sensitive without evidence.

## 3. Initial Security Alert

**DLP / SIEM alerts — 20:15 UTC:** (1) 'Large outbound transfer — WKSTN-071 → 203.0.113.45, 480 MB in 35 minutes, destination first seen'; (2) 'Staging detected — archive `Q4-Data.zip` (synthetic, 470 MB) created in `C:\Users\f.chen\Documents\` at 19:35 UTC, containing files from Finance shares'; (3) 'Off-hours activity — Finance user f.chen active 19:30–20:15 UTC, outside normal hours.' Severity: High, raised to Critical pending the sensitivity review. The host was isolated at 20:30 UTC in the synthetic timeline.

## 4. Synthetic Evidence

Synthetic evidence is in `evidence/network-connections.csv` (WKSTN-071 → 203.0.113.45 transfer records with byte counts), `evidence/file-metadata.csv` (the `Q4-Data.zip` staging record, including its synthetic hash and size), `evidence/windows-events.jsonl` (file-access and archive-creation events for WKSTN-071), and `evidence/timeline.csv` (19:30–20:45 UTC rows). The archive's contents are described by filename pattern only (Finance share files); no file contents are included in the lab.

## 5. Relevant Logs

```
2026-11-30T19:32:11Z  File audit (synthetic): f.chen accesses 120 files in Finance shares (read, bulk)
2026-11-30T19:35:48Z  FileCreate: C:\Users\f.chen\Documents\Q4-Data.zip, 470 MB (synthetic)
2026-11-30T19:40:02Z  Sysmon 3 / firewall: WKSTN-071 -> 203.0.113.45:443, upload begins
2026-11-30T19:40-20:15Z  Transfer continues: 480 MB total out, small inbound acks (synthetic)
2026-11-30T20:15:00Z  DLP/SIEM alert fires (volume + new destination + off-hours)
2026-11-30T20:30:00Z  Host WKSTN-071 isolated; transfer halted (synthetic)
```
All timestamps UTC. Byte counts and file counts are synthetic.

## 6. Indicators of Compromise

| Indicator | Type | Value | Note |
|---|---|---|---|
| 203.0.113.45 | IP | `203.0.113.45` | TEST-NET-3; synthetic exfiltration destination |
| evil-example.com | Domain | `evil-example.com` | Fictional upload destination |
| Q4-Data.zip | Filename | `C:\Users\f.chen\Documents\Q4-Data.zip` | Synthetic staging archive, 470 MB |
| SHA-256 (synthetic) | Hash | `9a8b7c6d5e4f3021324354657687989a8b7c6d5e4f3021324354657687980a1` | Invented hex string, labelled synthetic — not a hash of a real file |

The archive hash is synthetic. Do not submit it to a threat-intelligence service as a real indicator.

## 7. Investigation Objectives

1. Confirm that data left the network: volume, destination, timeframe, and method.
2. Identify what was staged and uploaded — file names, sources, and sensitivity (pending file review).
3. Determine whether the transfer was an insider action, a compromised account, or an automated process.
4. Establish the full scope: one host, one user, or wider staging activity.
5. Recommend containment, recovery, and data-protection actions, including breach assessment.

## 8. Timeline

| Time (UTC) | Event |
|---|---|
| 19:32 | Bulk read of 120 files from Finance shares |
| 19:35 | Staging archive `Q4-Data.zip` created (470 MB) |
| 19:40 | Upload to 203.0.113.45 begins |
| 20:15 | Upload completes (480 MB); DLP alert fires |
| 20:30 | Host isolated |
| 20:45 | File review started: archive contents listed by name (synthetic) |

See `timelines/timeline-analysis.md` and `evidence/timeline.csv`.

## 9. Analyst Observations

- Staging is the tell: reading 120 files, compressing them into one archive, then uploading the archive is a deliberate sequence, not normal Finance work. Normal work opens files one at a time and saves to known systems.
- The upload (480 MB) is slightly larger than the archive (470 MB) — consistent with protocol overhead and a small number of additional files, not a contradiction. Analysts should expect small differences between staging size and transfer size.
- Off-hours timing plus a first-seen destination plus a large volume is a three-signal combination. Any one alone could be benign (a late worker, a new supplier, a big report); together they justify isolation.
- Whether the user acted deliberately, was coerced, or was compromised cannot be determined from the network and file evidence alone. The scenario records all three hypotheses and does not pick one without further evidence (interview, account review, endpoint forensics).
- The sensitivity question is open: the file *names* suggest Finance data, but names are not content. The impact assessment must wait for the file review.

## 10. Evidence Correlation

Bulk file reads (file audit) → archive creation (file metadata) → upload to a new destination (network log) → DLP alert, on one host and user within 45 minutes. The file-metadata record ties the archive to its size and synthetic hash; the network records tie the transfer to 203.0.113.45 and to the same timeframe. The destination IP recurs in Scenarios 01, 03, and 05 — within the fictional campaign, this exfiltration is plausibly the payoff stage of the same intrusion, but that link is a hypothesis to test (check whether f.chen's account or host appears in the earlier scenarios' evidence), not a proven fact.

## 11. MITRE ATT&CK Mapping

| Technique | ID | Evidence |
|---|---|---|
| Archive Collected Data | T1560.001 | Files compressed into `Q4-Data.zip` (staging) |
| Exfiltration Over Web Service | T1567.002 | Upload to `evil-example.com` (web destination) |
| Exfiltration Over Alternative Protocol | T1048 | Listed as an *alternative* only if the protocol is confirmed as non-web; the synthetic evidence shows HTTPS (443), so T1567.002 is the primary mapping |
| Automated Collection | T1119 | Bulk read of 120 files (collection pattern) |

T1048 is not claimed as the primary technique: the evidence shows a web upload (T1567.002). Both are discussed so the analyst learns to choose the mapping that matches the observed protocol.

## 12. Root Cause Analysis

**Immediate cause:** 480 MB of data staged in an archive and uploaded from WKSTN-071 to 203.0.113.45.
**Not established:** who or what performed the transfer — insider action, compromised account, or automated process. The synthetic evidence does not resolve this, and the report records the three hypotheses as open.
**Contributing causes:** (1) the Finance user could read 120 files across shares and write a 470 MB archive to Documents without a control firing; (2) DLP alerted on volume but did not block the transfer; (3) off-hours access to Finance shares was not restricted.
**Systemic cause:** data-movement controls were detective (alert after the fact) rather than preventive (block or step-up authentication for large uploads to new destinations).

## 13. Severity Assessment

**Severity: Critical (pending sensitivity review).** A 480 MB upload to an unknown external destination from a Finance workstation is a potential data breach. The Critical rating reflects the volume, the destination, and the Finance data in scope. If the file review shows the data was non-sensitive or already public, severity would be downgraded; if it shows payroll or customer-contract data, breach-notification and regulatory steps apply. The rating is therefore provisional and explicitly tied to the pending review.

## 14. Containment Recommendations

1. Isolate WKSTN-071 (done 20:30 UTC in the synthetic timeline) and block 203.0.113.45 / `evil-example.com` at all enforcement points.
2. Disable the f.chen account pending investigation; revoke sessions; preserve the account's audit history.
3. Preserve the staging archive record, file-audit logs, network logs, and a forensic image under chain of custody. Do **not** delete the archive before the file review is complete.
4. Search the fleet for staging archives, bulk reads, and connections to 203.0.113.45 over the last 30 days.
5. Notify the data-protection owner and leadership immediately; begin the breach-assessment process in parallel with the technical investigation.

## 15. Recovery Recommendations

1. Complete the file review: list archive contents by name, classify sensitivity, and determine what left the network.
2. If sensitive data is confirmed, follow the organisation's breach-response and notification procedure and seek legal counsel; do not improvise notification.
3. Reimage WKSTN-071 from known-good media; restore user data from clean backups only.
4. Reset credentials for f.chen and review the account for persistence or mailbox rules.
5. Implement preventive DLP: block large uploads to new/untrusted destinations, require step-up authentication for bulk Finance-share reads, and restrict off-hours access to sensitive shares.
6. Monitor the blocked IOCs and the Finance shares for 30 days.

## 16. Lessons Learned

- Staging detection (bulk read → archive → upload) is a higher-fidelity signal than volume alone. Build detections for the sequence.
- DLP that alerts but does not block is a witness, not a control. For sensitive shares, prevention is worth the friction.
- 'Data left the network' and 'sensitive data was breached' are two different findings. Do not conflate them; the file review is what connects them.
- Attribution (insider vs. compromised account vs. automation) requires evidence beyond the transfer itself. Keep hypotheses open until the evidence closes them.
- Cross-scenario IOC recurrence (203.0.113.45 in Scenarios 01, 03, 05, 08) suggests a campaign. Exfiltration may be the payoff stage of an intrusion that began with phishing — check the earlier scenarios' evidence for the same user or host.

## 17. Final Incident Report Summary

On 2026-11-30, workstation WKSTN-071 (fictional, Finance user f.chen) staged 120 Finance-share files into a 470 MB archive (`Q4-Data.zip`, synthetic) at 19:35 UTC and uploaded 480 MB to 203.0.113.45 (`evil-example.com`) between 19:40 and 20:15 UTC. DLP alerted at 20:15; the host was isolated at 20:30. MITRE mapping: T1560.001 (staging), T1567.002 (web exfiltration), T1119 (bulk collection). Severity: Critical, provisional pending the file-sensitivity review. Whether the transfer was an insider action, a compromised account, or an automated process is **not established** in the synthetic evidence and is recorded as an open question with three hypotheses. Containment: isolation, IOC blocking, account disablement. Recovery depends on the file review and the breach-assessment process. No file contents are included in the lab; only filenames, sizes, and synthetic hashes are recorded.
