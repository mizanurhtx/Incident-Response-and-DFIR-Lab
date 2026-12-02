# Lab Setup

**Verification date:** 2026-12-01. Free tools only. No malware is executed anywhere in this lab.

## 1. Purpose

This guide sets up an isolated lab for the Incident Response and DFIR Lab exercises: reading synthetic evidence, practising Windows event analysis, network analysis, disk forensics, and memory-forensics concepts with free tools. The lab is for training on synthetic data. It is not a production IR environment.

## 2. Safety Rules (Read First)

1. **Isolated VM only.** Do all hands-on exercises in a virtual machine with no access to production networks or production data.
2. **Host-only or NAT networking** for the lab VM. Do not bridge it to a corporate or home production network.
3. **No malware execution — ever.** This lab contains no malware. Do not introduce real malware samples into the lab. Scenario 04 is a simulated exercise with log entries only.
4. **Snapshot before, revert after.** Take a VM snapshot before each exercise and revert or rebuild when finished.
5. **Do not disable protection on your host machine.** Only work inside the isolated lab VM.
6. **No real credentials.** Use lab-only accounts inside the VM. Never reuse a real password.

## 3. What You Need

- A host machine with virtualisation support and at least 8 GB RAM free for the lab VM (16 GB recommended).
- VirtualBox (free, https://www.virtualbox.org/) or VMware Workstation Player (free for personal use, https://www.vmware.com/).
- A Windows 10/11 evaluation VM image (Microsoft Evaluation Center, free 90-day evaluation, https://www.microsoft.com/en-us/evalcenter/) or an existing licensed Windows VM.
- Python 3.8+ (free, https://www.python.org/downloads/) — standard library only; no third-party packages are needed for this lab.
- About 60 GB free disk for the VM and tools.

## 4. VM Setup (Step by Step)

1. Install VirtualBox or VMware Workstation Player on your host.
2. Create a new VM: 4 vCPU, 8 GB RAM, 60 GB virtual disk, Windows 10/11 64-bit.
3. Install Windows from the evaluation ISO. Create a local lab-only account (for example `lab-analyst`) with a lab-only password. Do not join a production domain.
4. Set networking to **Host-only** (most isolated) or **NAT** (allows tool downloads). Record which one you chose.
5. Install Windows updates inside the VM, then take a snapshot named `clean-base`.
6. Copy this lab folder (`Incident-Response-and-DFIR-Lab/`) into the VM (shared folder, USB, or download). Verify the evidence files parse (see step 9).
7. Take a second snapshot named `lab-ready`.

## 5. Tool Installation (Free Tools Only)

### 5.1 Windows Event Viewer (built in)

No installation needed. Open Event Viewer (`eventvwr.msc`) → Windows Logs → Security / System. Practise filtering for the event IDs used in this lab: 4624, 4625, 4672, 4688, 4698, 4720, 7045. Enable command-line auditing for process creation (used by Scenario 03): Group Policy → Computer Configuration → Administrative Templates → System → Audit Process Creation → 'Include command line in process creation events' → Enabled. See Microsoft Learn (SOURCES.md, entry 6).

### 5.2 Sysmon (free, Microsoft Sysinternals)

1. Download Sysmon from https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon.
2. Download a public configuration as a starting point — the SwiftOnSecurity Sysmon configuration (https://github.com/SwiftOnSecurity/sysmon-config) is widely used for training. Review it before installing; do not install a configuration you have not read.
3. Install: open an elevated PowerShell prompt and run `sysmon64.exe -accepteula -i sysmonconfig-export.xml` (adjust the config filename to the one you downloaded).
4. Verify: open Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational. You should see Event ID 1 (ProcessCreate) entries.
5. Uninstall when finished: `sysmon64.exe -u`.

### 5.3 PowerShell (built in)

Windows PowerShell 5.1 is built in; PowerShell 7 is a free download from https://learn.microsoft.com/en-us/powershell/. Useful lab commands:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4672,4688} -MaxEvents 20
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,3,11} -MaxEvents 20
```

Enable PowerShell Script Block Logging and Module Logging for the Scenario 03 exercises (Group Policy → Administrative Templates → Windows Components → Windows PowerShell → 'Turn on PowerShell Script Block Logging' → Enabled). See Microsoft Learn.

### 5.4 Python 3 (free)

1. Download from https://www.python.org/downloads/ and install with 'Add python.exe to PATH' checked.
2. Verify: `python --version` and run the validation commands in `TESTING.md` against the lab's `evidence/` folder.

### 5.5 Wireshark (free, open source)

1. Download from https://www.wireshark.org/download.html and install (Npcap is bundled; accept the defaults for a lab VM).
2. Practise with display filters relevant to this lab: `ip.addr == 203.0.113.45`, `dns.qry.name contains "evil-example.com"`, `tcp.port == 443`. Capture only on the lab VM's interface and only lab traffic.
3. Do not capture on a production network. See the Wireshark User's Guide (SOURCES.md, entry 8).

### 5.6 Autopsy (free, open source)

1. Download from https://www.autopsy.com/download/ and install.
2. Practise by creating a case, adding a data source (a practice disk image you create yourself — for example, a small VHD with test files — not a production disk), and running ingest modules (hash lookup, keyword search, timeline).
3. See the Autopsy documentation (SOURCES.md, entry 9). No disk image is included in this lab.

### 5.7 Volatility 3 (free, open source)

1. Download from https://github.com/volatilityfoundation/volatility3 (releases) or install via `pip install volatility3`. Python 3.8+ is required.
2. Practise the plugin concepts used in this lab's scenarios: `windows.pslist` (process list), `windows.netscan` (network connections), `windows.cmdline` (process command lines).
3. You need a memory image to analyse — create one from your own lab VM with a memory-acquisition tool in the isolated lab (for example, following the Volatility 3 documentation's guidance). Never acquire memory from a production host for training. See the Volatility 3 documentation (SOURCES.md, entry 10).
4. No memory image is included in this lab.

## 6. Order of Volatility (What to Collect First)

Per NIST SP 800-86, collect the most volatile evidence first: memory and running-process state, then network connections, then disk images, then logs and archives. In practice for this lab's exercises: (1) note running processes and network connections, (2) capture memory if your exercise calls for it, (3) take a forensic disk image, (4) export logs. Work on copies; hash originals before and after.

## 7. Working Through the Scenarios

1. Start with Scenario 01 and work in order — the scenarios share IOCs.
2. For each scenario: read the alert, form a hypothesis, search the evidence files (`grep`, `python3`, PowerShell), build or check the timeline, map ATT&CK techniques, then write your findings before reading the scenario's own analysis sections.
3. Compare your report with the worked example in `investigation-reports/` (Scenario 01).
4. Record your hashes: before analysing any evidence file, record its SHA-256; re-hash when finished to prove you did not alter the original.

## 8. Cleanup Steps

1. Close all tools and delete any practice disk/memory images you created inside the lab VM.
2. Delete the working copies of evidence; keep the original lab folder untouched (re-copy from the repository if in doubt).
3. Uninstall Sysmon (`sysmon64.exe -u`) if you do not need it again.
4. Revert the VM to the `clean-base` snapshot, or delete the VM entirely if the exercise is complete.
5. Confirm no lab file, credential, or IOC was copied to a production system. The synthetic IOCs (203.0.113.45, 203.0.113.78, evil-example.com, mail-evil-example.com) must never be added to a production blocklist or detection rule.

## 9. Verification Checklist

- [ ] VM is isolated (host-only or NAT) and snapshotted.
- [ ] `python3` validation commands from `TESTING.md` all print OK.
- [ ] Event Viewer shows Security and Sysmon logs.
- [ ] Sysmon Operational log shows Event ID 1 entries.
- [ ] Wireshark opens and can list the lab VM interface.
- [ ] Autopsy and Volatility 3 launch without error.
- [ ] No real malware, real credential, or production data is present in the lab VM.
