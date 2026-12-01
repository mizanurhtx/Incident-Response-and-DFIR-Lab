# Scenario 03 — Suspicious PowerShell

**Incident ID:** IR-2026-11-30-003  
**Date (UTC):** 2026-11-30  
**Evidence status:** All evidence in this scenario is synthetic and created for training. No live incident was investigated.  
**Author:** Mizanur Rahman · Verification date: 2026-12-01

## 1. Background

At 13:15 UTC on 2026-11-30, the SIEM flagged an obfuscated PowerShell command on host WKSTN-041 (fictional, IT support). The command used encoded-command and download-string patterns, launched from a Word macro context, and attempted to reach `evil-example.com`. PowerShell is a legitimate administration tool, so the investigation question is not 'was PowerShell used' but 'was *this* PowerShell use legitimate'. This scenario practises distinguishing administrative PowerShell from malicious PowerShell using command-line, parent-process, and network evidence.

## 2. Business Context

Northgate Logistics (~120 staff, fictional). WKSTN-041 belongs to an IT support technician who legitimately uses PowerShell daily — which makes blanket blocking impractical and context essential. The host has local-admin rights for support work, raising the stakes: malicious PowerShell here could lead to credential access or lateral movement. The scenario is deliberately ambiguous at the alert stage; the analyst must resolve it with evidence, not with the alert alone.

## 3. Initial Security Alert

**SIEM alert — 13:15 UTC:** 'Suspicious PowerShell — encoded command (`-EncodedCommand`) with `DownloadString` and `IEX`, parent process `WINWORD.EXE`, user m.rahman-lab, host WKSTN-041. Command line (synthetic, truncated): `powershell.exe -EncodedCommand <base64 — synthetic> -ExecutionPolicy Bypass`.' Severity: High. A supporting alert noted an outbound connection attempt from powershell.exe to 203.0.113.45:443 within the same minute. No legitimate change ticket referenced this activity.

## 4. Synthetic Evidence

Synthetic evidence is in `evidence/windows-events.jsonl` (4688 process creation with the PowerShell command line, Sysmon 1 entries for WKSTN-041, parent WINWORD.EXE), `evidence/network-connections.csv` (powershell.exe → 203.0.113.45:443), and `evidence/timeline.csv` (13:05–13:45 UTC rows). The base64 string in the alert is synthetic and not decodable to a real payload — it is a placeholder-shaped token, and the scenario states this explicitly so no analyst wastes time decoding it or mistakes it for a real payload.

## 5. Relevant Logs

```
2026-11-30T13:05:22Z  Email: document 'Q4-Support-Notes.docm' (synthetic) delivered to m.rahman-lab
2026-11-30T13:12:48Z  Sysmon 1: WINWORD.EXE opens Q4-Support-Notes.docm (macro-enabled, synthetic)
2026-11-30T13:13:31Z  Windows 4688 / Sysmon 1: powershell.exe spawned by WINWORD.EXE, user m.rahman-lab
2026-11-30T13:13:31Z  Command line (synthetic): powershell.exe -EncodedCommand <base64-synthetic> -ExecutionPolicy Bypass
2026-11-30T13:14:02Z  Sysmon 3: powershell.exe -> 203.0.113.45:443 (TCP)
2026-11-30T13:15:00Z  SIEM alert fires (PowerShell + parent + network, correlated)
2026-11-30T13:20:10Z  EDR: powershell.exe terminated; host flagged for review (synthetic)
```
All timestamps UTC. The encoded command is synthetic and is not a real payload.

## 6. Indicators of Compromise

| Indicator | Type | Value | Note |
|---|---|---|---|
| 203.0.113.45 | IP | `203.0.113.45` | TEST-NET-3; synthetic destination of the PowerShell connection |
| evil-example.com | Domain | `evil-example.com` | Fictional domain resolved in the same minute (synthetic DNS record) |
| Q4-Support-Notes.docm | Filename | Macro-enabled document (synthetic) | Delivery vector |
| powershell.exe -EncodedCommand + IEX + DownloadString | Behaviour | Obfuscated PowerShell pattern | The pattern, not a hash, is the indicator |

No file hash is claimed for the document: the scenario's evidence records the filename and behaviour only. Do not invent a hash for it.

## 7. Investigation Objectives

1. Determine whether the PowerShell activity was legitimate administration or malicious.
2. Identify the parent process and delivery vector (macro document).
3. Establish what the PowerShell session did: network destination, and any persistence or credential access (none observed in synthetic evidence).
4. Scope the impact: one host, one user, or wider.
5. Recommend containment and PowerShell hardening that preserves legitimate admin use.

## 8. Timeline

| Time (UTC) | Event |
|---|---|
| 13:05 | Macro document delivered by email |
| 13:12 | User opens the document in Word |
| 13:13 | Word spawns PowerShell with encoded command, Bypass policy |
| 13:14 | PowerShell connects to 203.0.113.45:443 |
| 13:15 | SIEM alert fires |
| 13:20 | PowerShell terminated by EDR; host flagged |
| 13:45 | Host isolated for review (synthetic) |

See `timelines/timeline-analysis.md` and `evidence/timeline.csv`.

## 9. Analyst Observations

- The parent process is the key discriminator: legitimate admin PowerShell is launched by the user, a terminal, or a script host — not by Word. WINWORD.EXE → powershell.exe is a classic malicious pattern.
- Three suspicious features coincide: encoded command, ExecutionPolicy Bypass, and DownloadString/IEX. Any one alone can be legitimate; together, from Word, they are not.
- The network connection within ~30 seconds of launch corroborates the download-cradle pattern.
- The user is an IT technician who uses PowerShell legitimately — so the analyst must check the technician's change tickets and normal command history rather than assuming guilt or innocence from the job title.
- No persistence or credential-access event appears in the synthetic evidence. That is a scope statement about this sample, not proof it did not happen — a real investigation would check those artefacts explicitly.

## 10. Evidence Correlation

Email delivery (macro document) → Word opening the document → Word spawning PowerShell → encoded command → outbound connection to a known synthetic IOC, all within 10 minutes on one host and user. Each link is weak alone; together they form a coherent attack chain. The command-line log (4688 with command-line auditing) is the single most valuable record — without command-line logging, this alert would be an unexplained 'powershell.exe ran' event. The network record ties the process to the same IOC (203.0.113.45) seen in Scenario 01, suggesting a shared synthetic campaign.

## 11. MITRE ATT&CK Mapping

| Technique | ID | Evidence |
|---|---|---|
| Phishing: Spearphishing Attachment | T1566.001 | Macro-enabled document delivered by email |
| PowerShell | T1059.001 | Encoded PowerShell with DownloadString / IEX |
| Obfuscated Files or Information | T1027 | Base64-encoded command (synthetic) |
| Command and Control: Web Protocols | T1071.001 | PowerShell → 203.0.113.45:443 |
| User Execution: Malicious File | T1204.002 | User opened the macro document |

T1059.001 is the core technique here. T1027 is claimed only for the encoding observed, not for any decoded payload (the payload is synthetic and not decoded).

## 12. Root Cause Analysis

**Immediate cause:** a macro-enabled document was opened and its macro launched obfuscated PowerShell.
**Contributing causes:** (1) macros were not blocked for documents from the internet on this host; (2) PowerShell command-line logging was the detection source, but no preventive control blocked Word from spawning PowerShell; (3) the document's sender was not verified before opening.
**Systemic cause:** the balance between admin flexibility (IT staff need PowerShell and macros) and prevention was tilted toward flexibility without compensating controls such as constrained language mode, AppLocker/WDAC rules, or Word child-process blocking.

## 13. Severity Assessment

**Severity: High.** Malicious-looking PowerShell ran with the user's privileges on an IT host with local-admin rights and contacted a known synthetic IOC. No persistence, credential theft, or lateral movement was observed in the synthetic evidence, which keeps this below Critical — but the privilege level of the host means the assessment must be revisited if any further artefact is found.

## 14. Containment Recommendations

1. Isolate WKSTN-041 and terminate the PowerShell process tree (done 13:20 UTC in the synthetic timeline).
2. Block 203.0.113.45 and `evil-example.com` at proxy, firewall, DNS, and EDR.
3. Preserve the document, PowerShell logs (including 4688 command lines and PowerShell Module/Operational logs), and a forensic image before cleaning.
4. Reset the credentials of m.rahman-lab and review the account for new persistence or mailbox rules.
5. Search the fleet for Word-spawned PowerShell and for the same IOCs.

## 15. Recovery Recommendations

1. Reimage WKSTN-041 from known-good media; do not clean in place for a host with this privilege level.
2. Review the technician's legitimate scripts and re-issue them through a controlled channel.
3. Enable PowerShell Script Block Logging and Module Logging fleet-wide if not already on; retain command-line data in the SIEM.
4. Monitor the blocked IOCs and any Word-child-process PowerShell for 30 days.
5. Return the host to service only after reimage verification and EDR health checks.

## 16. Lessons Learned

- Parent-process context turns an ambiguous alert into a decision: Word spawning PowerShell is the finding.
- Command-line logging (4688 with command line, Sysmon 1) is a prerequisite for PowerShell investigations — enable it before you need it.
- Legitimate admin use is not a reason to dismiss an alert; it is a reason to check tickets and baselines.
- Blocking macros from the internet and blocking Office child processes are high-value preventive controls that preserve most legitimate work.
- An encoded command that cannot be decoded from the available logs is a gap to record, not a detail to guess at.

## 17. Final Incident Report Summary

On 2026-11-30, a macro-enabled document (`Q4-Support-Notes.docm`, synthetic) opened on WKSTN-041 launched obfuscated PowerShell from Word (MITRE T1059.001, T1566.001, T1027). The PowerShell session connected to 203.0.113.45:443 within 30 seconds. The SIEM alerted at 13:15 UTC; EDR terminated the process at 13:20 and the host was isolated at 13:45. No persistence or credential access was observed in the synthetic evidence. Root cause: macros from the internet were not blocked and Office child-process execution was unrestricted on an IT host. Containment: isolation plus IOC blocking. Recovery: reimage, credential reset, and PowerShell logging/hardening. The encoded command in the evidence is synthetic and was not decoded to a real payload.
