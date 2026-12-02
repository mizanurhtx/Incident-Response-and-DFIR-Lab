# Tool Inventory

**Verification date:** 2026-12-01. All tools below are free / open source. No paid tooling is required for this lab.

| Tool | Purpose in this lab | License / Cost | Source |
|---|---|---|---|
| Windows Event Viewer | Read Windows Security and System logs; filter event IDs 4624, 4625, 4672, 4688, 4698, 4720, 7045 | Built into Windows; no extra cost | Built in (`eventvwr.msc`) |
| Sysmon (Microsoft Sysinternals) | Detailed endpoint telemetry: process creation (1), network connections (3), file creation (11) | Freeware (Microsoft Sysinternals); free | https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon |
| SwiftOnSecurity Sysmon configuration | Recommended starting-point Sysmon config (review before installing) | MIT License; free | https://github.com/SwiftOnSecurity/sysmon-config |
| PowerShell 5.1 / 7 | Log querying (`Get-WinEvent`), evidence parsing, automation | Built into Windows (5.1); PowerShell 7 is MIT-licensed, free | https://learn.microsoft.com/en-us/powershell/ |
| Python 3 | Evidence validation (`json`, `csv`), timeline building, IOC searches | PSF License; free, open source | https://www.python.org/downloads/ |
| Wireshark | Packet capture and analysis; display filters for DNS / HTTP / TLS | GPLv2; free, open source | https://www.wireshark.org/ |
| Autopsy | Disk forensics: file-system analysis, keyword search, timeline generation | Apache License 2.0; free, open source | https://www.autopsy.com/ |
| Volatility 3 | Memory forensics: `windows.pslist`, `windows.netscan`, `windows.cmdline` | Volatility Software License (open source); free | https://github.com/volatilityfoundation/volatility3 |
| VirtualBox | Lab VM hypervisor (isolated environment) | GPLv2; free, open source | https://www.virtualbox.org/ |
| VMware Workstation Player | Alternative lab VM hypervisor | Free for personal use | https://www.vmware.com/ |
| Windows 10/11 Evaluation | Lab VM operating system | Microsoft evaluation license; free 90-day evaluation | https://www.microsoft.com/en-us/evalcenter/ |

## Notes

- **No paid tool is required.** If a future exercise references a commercial EDR or SIEM, this lab will note a free alternative or mark the step as documentation-only.
- **Versions:** install the current stable release of each tool at the time you build the lab; record the version you installed in your lab notes so your results are reproducible.
- **No tool in this list executes malware or decrypts ransomware.** Autopsy and Volatility 3 analyse images you create yourself in the isolated lab; Wireshark captures lab traffic only.
- **Configuration:** Sysmon needs a configuration file to be useful — use the SwiftOnSecurity config linked above as a reviewed starting point, and read it before installing.
