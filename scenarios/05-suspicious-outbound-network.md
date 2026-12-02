# Scenario 05 — Suspicious Outbound Network Activity

**Incident ID:** IR-2026-11-30-005  
**Date (UTC):** 2026-11-30  
**Evidence status:** All evidence in this scenario is synthetic and created for training. No live incident was investigated.  
**Author:** Mizanur Rahman · Verification date: 2026-12-01

## 1. Background

At 16:20 UTC on 2026-11-30, the firewall/SIEM flagged repeated outbound connections from workstation WKSTN-058 (fictional, Operations) to 203.0.113.45 on port 443, outside business hours and to a destination the host had never contacted before. The connections were small, regular, and persistent — a beaconing pattern. No malware alert fired on the host itself, so the network is the primary evidence source. This scenario practises network-centric investigation: beaconing analysis, DNS context, and deciding when network evidence alone justifies host isolation.

## 2. Business Context

Northgate Logistics (~120 staff, fictional). WKSTN-058 is an Operations workstation used for dispatch scheduling; it holds no customer payment data but has access to the internal scheduling system. The host's normal traffic is to the company's SaaS scheduling tool, email, and a small set of supplier sites. A new, persistent, off-hours destination is therefore anomalous for this host even though port 443 is normal. Business impact in the synthetic scenario is limited to one host and no confirmed data loss.

## 3. Initial Security Alert

**SIEM / firewall alert — 16:20 UTC:** 'Suspicious outbound — WKSTN-058 → 203.0.113.45:443, 48 connections in 35 minutes, regular ~45-second interval, first seen 15:45 UTC. Destination never seen before for this host or (in the synthetic sample) the organisation. DNS: `evil-example.com` resolved immediately before the first connection.' Severity: Medium at alert time, raised to High after the beaconing regularity was confirmed. No EDR malware alert was raised for WKSTN-058.

## 4. Synthetic Evidence

Synthetic evidence is in `evidence/network-connections.csv` (the WKSTN-058 → 203.0.113.45 connection records, with timestamps, ports, and byte counts), `evidence/windows-events.jsonl` (Sysmon 3 network events for WKSTN-058), and `evidence/timeline.csv` (15:44–17:00 UTC rows). A small DNS-query summary is included in the Relevant Logs section below. All byte counts and intervals are synthetic and chosen to show a regular beaconing pattern.

## 5. Relevant Logs

```
2026-11-30T15:44:52Z  DNS (synthetic): WKSTN-058 queries evil-example.com -> 203.0.113.45
2026-11-30T15:45:10Z  Firewall: WKSTN-058 -> 203.0.113.45:443, 1,240 bytes out / 860 bytes in
2026-11-30T15:45:55Z  Firewall: WKSTN-058 -> 203.0.113.45:443, 1,180 bytes out / 910 bytes in
2026-11-30T15:46:40Z  Firewall: WKSTN-058 -> 203.0.113.45:443, 1,210 bytes out / 880 bytes in
... regular ~45-second interval continues (48 connections by 16:20 UTC, synthetic)
2026-11-30T16:20:00Z  SIEM alert fires (new destination + beaconing regularity)
2026-11-30T16:35:00Z  EDR: process owning the connections recorded as `background-service.exe` in the synthetic evidence (placeholder name — treat as unverified until host investigation)
```
All timestamps UTC. Full connection records are in `evidence/network-connections.csv`.

## 6. Indicators of Compromise

| Indicator | Type | Value | Note |
|---|---|---|---|
| 203.0.113.45 | IP | `203.0.113.45` | TEST-NET-3; synthetic beacon destination |
| evil-example.com | Domain | `evil-example.com` | Fictional domain resolved before beaconing |
| 443/TCP, ~45-second interval, small fixed-size payloads | Behaviour | Beaconing pattern | The pattern is the indicator |

No file hash is claimed: no binary was identified in the synthetic network evidence. The evidence names the process `background-service.exe` as a synthetic placeholder only — do not treat it as a verified process name, and do not invent a hash.

## 7. Investigation Objectives

1. Confirm whether the outbound pattern is beaconing (malicious C2) or a legitimate polling service.
2. Identify the process and user owning the connections on WKSTN-058.
3. Establish when the beaconing started and what preceded it (DNS, download, logon).
4. Assess whether data was sent: volumes, direction, and content (content is not available in the synthetic evidence — record that limit).
5. Recommend containment and monitoring.

## 8. Timeline

| Time (UTC) | Event |
|---|---|
| 15:44 | DNS query for `evil-example.com` → 203.0.113.45 |
| 15:45 | First outbound connection (beaconing begins) |
| 15:45–16:20 | 48 connections at ~45-second intervals |
| 16:20 | SIEM alert fires |
| 16:35 | Owning process identified on host (synthetic) |
| 17:00 | Host isolated for investigation (synthetic) |

See `timelines/timeline-analysis.md` and `evidence/timeline.csv`.

## 9. Analyst Observations

- Regularity is the signal: ~45-second intervals with similar byte counts are characteristic of beaconing, while legitimate polling (email, chat, SaaS sync) usually has variable intervals, larger payloads, and known destinations.
- The destination was 'first seen' for this host and the organisation — new-destination detection is what caught this, not a signature.
- Port 443 alone means nothing: the traffic is TLS-shaped but the destination reputation and pattern are the discriminators.
- The absence of an EDR malware alert does not clear the host. Network evidence can be the first and only signal for fileless or living-off-the-land activity.
- Byte counts are small and roughly symmetric, which is consistent with beaconing/check-in rather than bulk exfiltration — but the synthetic evidence has no payload content, so that assessment is about volume, not content.

## 10. Evidence Correlation

DNS (query for `evil-example.com`) → first connection to the resolved IP → regular connections → SIEM alert, all on WKSTN-058. The network-connections CSV and the Sysmon 3 events agree on destination, port, and timeframe. The same IP (203.0.113.45) appears in Scenario 01 (phishing sign-in) and Scenario 03 (PowerShell), which — within the fictional campaign — suggests shared infrastructure and raises the priority of this host: it may be a later stage of the same campaign rather than an isolated event. Correlation does not prove a causal link; it justifies checking the host for the earlier scenarios' artefacts.

## 11. MITRE ATT&CK Mapping

| Technique | ID | Evidence |
|---|---|---|
| Command and Control: Web Protocols | T1071.001 | Beaconing to 203.0.113.45:443 |
| Application Layer Protocol: DNS | T1071.004 | DNS query for `evil-example.com` preceding the connections |

T1048 (exfiltration) is **not** claimed: the synthetic evidence shows small check-in-sized transfers, not exfiltration. T1105 / T1204 are not claimed: no download or execution is shown in this scenario's evidence.

## 12. Root Cause Analysis

**Immediate cause:** an unidentified process on WKSTN-058 began beaconing to 203.0.113.45.
**Not established:** how the beaconing process arrived on the host. The synthetic evidence does not show a download, execution, or persistence event for WKSTN-058, and this report does not invent one. The host investigation (process identification at 16:35 UTC, synthetic) is the next step.
**Contributing factor:** no allowlist or new-destination alerting existed for this host's outbound traffic before the SIEM beaconing rule fired — detection relied on the pattern rule, not on destination control.
**Systemic cause:** outbound network control for workstations was detective (alerting) rather than preventive (allowlisting/proxy enforcement).

## 13. Severity Assessment

**Severity: High.** Persistent beaconing to a known synthetic campaign IP from an Operations workstation, with the owning process not yet fully characterised in the synthetic evidence. Impact: one host, no confirmed data loss. Urgency: high — beaconing can precede tasking, lateral movement, or exfiltration. Severity would rise if the host investigation finds persistence, credential access, or larger transfers.

## 14. Containment Recommendations

1. Isolate WKSTN-058 (done 17:00 UTC in the synthetic timeline) and block 203.0.113.45 / `evil-example.com` at firewall, proxy, and DNS.
2. Preserve firewall, DNS, and Sysmon logs for the host with hashes, under chain of custody.
3. Identify the owning process and its persistence mechanism on the host before any cleaning (host investigation).
4. Search all hosts for connections to 203.0.113.45 and for DNS queries for `evil-example.com` over the last 30 days.
5. Reset the credentials of the user on WKSTN-058 if the host investigation shows credential access (not yet established).

## 15. Recovery Recommendations

1. Reimage WKSTN-058 if the host investigation confirms compromise; otherwise return it to service with enhanced monitoring and a documented rationale.
2. Restore any affected scheduling data from clean backups only if tampering is found (none observed in the synthetic evidence).
3. Add a new-destination / first-seen alert for Operations workstations and review the beaconing detection rule's tuning.
4. Monitor the blocked IOCs for 30 days.
5. Document the final process identification and update this scenario's record — an incident report must not leave the owning process as 'unidentified' in a real investigation.

## 16. Lessons Learned

- Beaconing is a pattern finding: interval regularity plus a new destination plus small fixed payloads, not a single connection.
- Network evidence can lead an investigation when the endpoint is quiet. SOC analysts need firewall/DNS fluency, not just EDR fluency.
- 'First seen' destination data is high-value detection content; keep at least 30 days of it.
- An investigation that ends with an unidentified process is unfinished. Record the gap and the next step.
- The same IOC recurring across scenarios (01, 03, 05) is a campaign signal — cross-scenario correlation should be a routine step.

## 17. Final Incident Report Summary

On 2026-11-30, workstation WKSTN-058 (fictional) began beaconing to 203.0.113.45:443 at ~45-second intervals from 15:45 UTC, after a DNS query for `evil-example.com`. The SIEM alerted at 16:20 UTC after 48 connections. No EDR malware alert fired. The pattern (regularity, new destination, small payloads) indicates command-and-control check-in (MITRE T1071.001, T1071.004). The host was isolated at 17:00 UTC and the IOCs blocked. No data exfiltration was observed in the synthetic evidence (small check-in volumes only; no payload content available). Open question: the owning process and the initial-access vector were not fully established in the synthetic evidence and are recorded as gaps, not assumptions.
