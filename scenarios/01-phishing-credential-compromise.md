# Scenario 01 — Phishing / Credential Compromise

**Incident ID:** IR-2026-11-30-001  
**Date (UTC):** 2026-11-30  
**Evidence status:** All evidence in this scenario is synthetic and created for training. No live incident was investigated.  
**Author:** Mizanur Rahman · Verification date: 2026-12-01

## 1. Background

On the morning of 2026-11-30, the SOC received an alert from the email security gateway and the identity provider. A finance-department user, j.doe (fictional), reported a suspicious email that appeared to come from the company's IT helpdesk asking them to 'verify' their account. The user clicked the link and entered their credentials on a lookalike sign-in page. Within ~50 minutes, the account was used to sign in from an unfamiliar IP address and to send outbound mail. This scenario is the lab's entry-level phishing investigation: a single compromised credential, a clear alert trail, and a contained blast radius if handled quickly.

## 2. Business Context

The fictional organisation is Northgate Logistics, a ~120-person logistics company. Finance staff handle supplier payments and payroll data, so a compromised finance account is a higher-value target than a generic user account. The company uses Microsoft 365 for email and identity, with MFA available but not yet enforced for all users at the time of this synthetic incident — a gap the lessons-learned section addresses. Business impact in this scenario is limited to one account and a small number of outbound phishing emails; no payment fraud occurred in the synthetic timeline.

## 3. Initial Security Alert

Two alerts fired:

1. **Email gateway — 08:12 UTC:** 'Possible phishing — sender domain `mail-evil-example.com` impersonating IT helpdesk; URL reputation: malicious (synthetic verdict).' One message delivered to j.doe's inbox before the rule update.
2. **Identity provider — 09:05 UTC:** 'Impossible travel / unfamiliar sign-in — user j.doe signed in from 203.0.113.45 (TEST-NET-3, geolocation: outside the user's normal country) ~50 minutes after a sign-in from the user's normal office IP. MFA was not challenged because the sign-in presented a valid session token captured by the phishing page.'

The SOC triaged both alerts as a single incident at 09:10 UTC.

## 4. Synthetic Evidence

Synthetic evidence for this scenario is in `evidence/auth-events.jsonl` (logon events for j.doe), `evidence/windows-events.jsonl` (endpoint events on host WKSTN-014), `evidence/network-connections.csv` (connection from WKSTN-014 to 203.0.113.45), and `evidence/timeline.csv` (rows 08:02–09:45 UTC). The phishing email headers are summarised here, not reproduced as a raw .eml file: From `IT Helpdesk <helpdesk@mail-evil-example.com>`, Subject 'Action required: verify your account', link `https://mail-evil-example.com/verify` (fictional). No attachment was present; the credential capture was via the linked page. All values are synthetic.

## 5. Relevant Logs

```
2026-11-30T08:02:11Z  Email gateway: message from helpdesk@mail-evil-example.com delivered to j.doe (rule update pending)
2026-11-30T08:14:37Z  Proxy: j.doe / WKSTN-014 GET https://mail-evil-example.com/verify (HTTP 200)
2026-11-30T08:15:02Z  Proxy: POST to mail-evil-example.com/verify (form submission, credentials entered — synthetic)
2026-11-30T09:05:44Z  IdP: successful sign-in, user j.doe, source 203.0.113.45, MFA not challenged (session token)
2026-11-30T09:05:44Z  Windows Security 4624: logon type 3, WKSTN-014, user j.doe (see windows-events.jsonl)
2026-11-30T09:20:19Z  Exchange: 14 outbound messages sent from j.doe to internal and external recipients (phishing lure)
2026-11-30T09:31:00Z  EDR (synthetic): no malware detected on WKSTN-014; browser history shows the phishing URL
```
All timestamps UTC. Full structured events are in `evidence/`.

## 6. Indicators of Compromise

| Indicator | Type | Value | Note |
|---|---|---|---|
| 203.0.113.45 | IP address | `203.0.113.45` | TEST-NET-3 (RFC 5737); synthetic attacker sign-in source |
| mail-evil-example.com | Domain | `mail-evil-example.com` | Fictional phishing sender / credential-capture domain |
| evil-example.com | Domain | `evil-example.com` | Fictional related domain (same synthetic campaign) |
| https://mail-evil-example.com/verify | URL | Credential-capture page (fictional) | |
| helpdesk@mail-evil-example.com | Email address | Fictional sender | Impersonates IT helpdesk |

Hash IOCs: none — no attachment or binary was involved in this scenario, so there is no file hash to record. Do not invent one.

## 7. Investigation Objectives

1. Confirm whether j.doe's credentials were captured and used by an unauthorised party.
2. Determine the full scope: which systems the account accessed, what mail was sent, and whether any other account was affected.
3. Identify the phishing infrastructure (domain, URL) for blocking and for the lessons-learned record.
4. Establish the timeline from delivery to detection to containment.
5. Recommend containment, recovery, and preventive controls.

## 8. Timeline

| Time (UTC) | Event |
|---|---|
| 08:02 | Phishing email delivered to j.doe |
| 08:14 | j.doe clicks link, visits `mail-evil-example.com/verify` |
| 08:15 | Credentials entered on phishing page (synthetic) |
| 09:05 | Attacker sign-in as j.doe from 203.0.113.45 |
| 09:10 | SOC opens incident IR-2026-11-30-001 (alerts correlated) |
| 09:20 | 14 outbound phishing emails sent from j.doe's mailbox |
| 09:45 | Account disabled, sessions revoked, password reset forced |
| 10:15 | Malicious domain blocked at gateway/proxy; outbound phishing mail recalled/purged |

See `timelines/timeline-analysis.md` and `evidence/timeline.csv` for the master timeline.

## 9. Analyst Observations

- The phishing email was plausible: it copied the IT helpdesk's display name, used the company's logo (synthetic), and created urgency ('verify within 24 hours or your account will be locked').
- The user reported the email *after* clicking — a common pattern. The report, not the gateway, was the fastest detection path for the click itself.
- The attacker waited ~50 minutes before using the credentials, a delay that can defeat short look-back windows if the analyst only checks the hour of the alert.
- No malware was found on WKSTN-014. The compromise was credential-only, which is why endpoint alerts were quiet and the identity alert mattered most.
- The 14 outbound messages reused the same lure. Recipients who clicked would have extended the incident — checking them is a follow-up action, not a closed item.

## 10. Evidence Correlation

The email-gateway log (sender domain), the proxy log (click + form POST), the IdP log (sign-in from 203.0.113.45), and the Exchange log (outbound mail burst) form a single chain: delivery → click → credential capture → unauthorised use → propagation. No single source proves the whole chain; the correlation is the finding. The endpoint log (Windows 4624 on WKSTN-014) corroborates the user's session but does not itself show the attacker — the attacker's sign-in was cloud-side, which is why the IdP log is the primary source. The absence of malware in the EDR record is itself evidence: it rules out (for this synthetic case) an endpoint-malware explanation and keeps the investigation focused on credentials.

## 11. MITRE ATT&CK Mapping

| Technique | ID | Evidence in this scenario |
|---|---|---|
| Phishing: Spearphishing Link | T1566.002 | Email from `mail-evil-example.com` with link to credential-capture page |
| Phishing: Spearphishing Attachment | T1566.001 | Not observed — no attachment; listed for contrast, not claimed |
| Valid Accounts | T1078 | Attacker sign-in as j.doe using captured credentials |
| Steal Application Access Token | T1528 | Session token used to bypass MFA challenge (synthetic IdP record) |
| Internal Spearphishing | T1534 | 14 outbound phishing emails sent from the compromised mailbox |

Only techniques supported by the synthetic evidence are claimed. T1566.001 is explicitly not observed.

## 12. Root Cause Analysis

**Immediate cause:** j.doe entered credentials on a lookalike sign-in page after clicking a phishing link.
**Contributing causes:** (1) the email gateway rule for the impersonating domain had not yet been updated when the message was delivered; (2) MFA was not enforced for this user, so captured credentials alone were sufficient; (3) the lookalike page was convincing enough to pass a busy user's visual check.
**Systemic cause:** phishing-resistant MFA and gateway-rule freshness were not yet uniformly enforced. The root cause is not 'the user clicked' — user clicks are expected; the control failure is that a single captured password granted unauthenticated-equivalent access.

## 13. Severity Assessment

**Severity: High.** Reasoning: a finance account was compromised and used to send internal phishing mail (propagation risk), but no payment fraud, data theft, or persistence was observed in the synthetic evidence, and containment was achieved within ~40 minutes of detection. Impact: limited to one account and 14 outbound messages. Urgency: high at detection (active misuse in progress), dropping after account disablement. If any recipient had clicked and entered credentials, severity would be reassessed upward and a new incident opened per affected account.

## 14. Containment Recommendations

1. Immediately disable the compromised account, revoke all sessions/tokens, and force a password reset (done 09:45 UTC in the synthetic timeline).
2. Block `mail-evil-example.com` and `evil-example.com` at the email gateway, proxy, and DNS layer.
3. Purge/recall the 14 outbound phishing messages from recipient mailboxes; notify recipients.
4. Preserve the phishing email (headers), IdP sign-in logs, proxy logs, and mailbox audit logs with hashes, under chain of custody.
5. Do **not** delete the mailbox or reimage WKSTN-014 at this stage — preserve evidence first; reimage only after the forensic copy is taken if malware is later found (none was found here).

## 15. Recovery Recommendations

1. Re-enable the account only after the password reset, MFA enrolment (phishing-resistant where possible), and a mailbox rule/audit review for attacker-created rules (inbox rules, forwarding).
2. Review the account's sign-in history for 30 days before the incident for earlier misuse.
3. Confirm no payment or payroll changes were made from the account; reconcile with Finance.
4. Monitor the account and the blocked domains for 30 days; alert on any sign-in from 203.0.113.45 or the blocked domains.
5. Return the host to service after the EDR scan is confirmed clean (synthetic: already clean).

## 16. Lessons Learned

- MFA enforcement is the single highest-value control here: with phishing-resistant MFA, the captured password alone would not have granted access.
- Gateway rules must be updated promptly; a delivered phishing email should trigger a rule review, not just a user warning.
- User reporting worked — the user reported the email. Reinforce that reporting quickly, even after clicking, is the right behaviour; do not punish it.
- Outbound-mail burst detection (14 messages in minutes from a finance user) is a useful detection: add an alert for it.
- The investigation needed four log sources to prove the chain. Analysts should practise multi-source correlation, not single-log triage.

## 17. Final Incident Report Summary

On 2026-11-30, a finance user (j.doe, fictional) entered credentials on a phishing page impersonating the IT helpdesk (`mail-evil-example.com`). The credentials were used ~50 minutes later from 203.0.113.45 to sign in as j.doe and send 14 phishing emails. The SOC correlated email-gateway, proxy, identity-provider, and Exchange evidence, confirmed credential compromise (MITRE T1566.002, T1078, T1534), and contained the incident within ~40 minutes of detection by disabling the account, revoking sessions, blocking the domains, and purging the outbound mail. No payment fraud or malware was observed. Root cause: captured credentials plus unenforced MFA. Full report: `investigation-reports/IR-2026-11-30-001-phishing-credential-compromise.md`.
