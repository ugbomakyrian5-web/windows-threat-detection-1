# 🔍 SOC Investigation: Windows Threat Detection 1 – RDP Breach, Phishing & USB Malware

[![Platform](https://img.shields.io/badge/Platform-TryHackMe-black?style=flat&logo=tryhackme)](https://tryhackme.com)
[![Path](https://img.shields.io/badge/Path-SOC%20Level%201-blue?style=flat)](https://tryhackme.com/path/outline/soclevel1)
[![Topic](https://img.shields.io/badge/Topic-Windows%20Initial%20Access%20Detection-007ACC?style=flat)]()
[![Difficulty](https://img.shields.io/badge/Difficulty-Medium-orange?style=flat)]()
[![Status](https://img.shields.io/badge/Status-Completed-success?style=flat)]()
[![Tools](https://img.shields.io/badge/Tools-Event%20Viewer%20%7C%20Sysmon%20%7C%20Windows%20Security%20Logs-blue?style=flat)]()

Three concurrent Windows Initial Access investigations covering the most common real-world attack vectors — RDP brute-force, phishing attachments (binary, LNK, and double-extension), and infected USB propagation. Each scenario was investigated using Windows Security logs and Sysmon telemetry, with full attack chain reconstruction and MITRE ATT&CK mapping.

**Attack vectors investigated:**
> RDP Brute-Force → Phishing: .COM Binary, LNK Shortcut, Double-Extension → USB Worm Propagation

---

## 📌 Investigation Summary

| Field | Detail |
|-------|--------|
| **Incident 1** | RDP brute-force — Administrator account compromised |
| **Attacker IP** | 203.205.34.107 |
| **Attacker Hostname** | DESKTOP-QNBC4UU |
| **Incident 2** | Phishing attachments — 3 delivery methods analysed |
| **Phishing Case 1** | `.COM` binary masquerading as `www.skype.com` — flag: `THM{misleading_extension}` |
| **Phishing Case 2** | LNK shortcut downloading next-stage malware from `http://wp16.hqywlqpa.thm:8000/cgi-bin/f` |
| **Phishing Case 3** | Double-extension malware `best-cat.jpg.exe` — C2 domain: `rjj[.]store` |
| **Incident 3** | USB worm — launched from `E:\`, dropped `winupdate.exe`, propagated to `F:\` |
| **Evidence Sources** | Windows Security EVTX, Sysmon EVTX (Phishing + USB) |
| **Outcome** | All three attack chains fully reconstructed — IOCs extracted, detection rules produced |

---

## 🎯 Key Findings

| # | Finding | Evidence Source |
|---|---------|----------------|
| 1 | RDP breach from `203.205.34.107` — attacker hostname: `DESKTOP-QNBC4UU` | Event ID 4624 (Logon Type 10) |
| 2 | `.COM` binary disguised as Skype link — flag `THM{misleading_extension}` confirmed | Direct execution |
| 3 | LNK shortcut Target field containing PowerShell download from `wp16.hqywlqpa.thm:8000` | LNK Properties + Notepad |
| 4 | `best-cat.jpg.exe` unarchived to `C:\Users\Administrator\Pictures\` | Sysmon Event ID 11 |
| 5 | Malware executed as PID `5484` — `best-cat.jpg.exe` launched via Explorer | Sysmon Event ID 1 |
| 6 | C2 DNS query to `rjj[.]store` from PID 5484 | Sysmon Event ID 22 |
| 7 | USB malware launched from `E:\Open Sandisk 4GB USB.exe` | Sysmon Event ID 1 |
| 8 | Malware dropped `C:\Users\Public\Documents\winupdate.exe` to disk | Sysmon Event ID 11 |
| 9 | Worm propagated to second USB — `F:\Open Data Traveler 32 GB USB.exe` | Sysmon Event ID 11 |

---

## 🔎 Investigation Walkthrough

### Case 1 — RDP Brute-Force & Breach

**Log File**: `RDP-Security.evtx`
**Event IDs**: 4625 (Failed Logon) + 4624 (Successful Logon)
**Total Events**: 1,567

The RDP-Security log contained 1,567 events — the overwhelming majority being Event ID 4625 failed logon attempts, consistent with an automated botnet brute-forcing the Administrator account. After exhausting common credentials, the botnet successfully authenticated.

Filtering Event ID 4624 for Logon Type 10 (RDP) isolated the successful breach:

- **Attacker IP**: `203.205.34.107`
- **Compromised Account**: Administrator
- **Logon Type**: 10 (Interactive RDP)

The preceding Logon Type 3 event revealed the attacker's real workstation name — `DESKTOP-QNBC4UU` — providing a hostname IOC for threat intelligence enrichment and future blocking.

**Key indicator**: 1,500+ Event ID 4625 failures followed by a single 4624 Logon Type 10 from an external IP — the definitive RDP brute-force signature.

#### 📸 Screenshot 1 — Event ID 4624: Attacker IP `203.205.34.107` Confirms RDP Breach
<img width="1366" height="728" alt="RDP Breach IP" src="https://github.com/ugbomakyrian5-web/windows-threat-detection-1/blob/main/screenshots/1_rdp_breach_attacker_ip.png" />

*Event ID 4624 — IpAddress: 203.205.34.107 — successful RDP logon to Administrator confirmed*

#### 📸 Screenshot 2 — Event ID 4624: Attacker Workstation `DESKTOP-QNBC4UU` Identified
<img width="1366" height="728" alt="Attacker Hostname" src="https://github.com/ugbomakyrian5-web/windows-threat-detection-1/blob/main/screenshots/2_rdp_attacker_hostname.png" />

*Preceding Logon Type 3 event — WorkstationName: DESKTOP-QNBC4UU — real attacker hostname extracted for IOC enrichment*

---

### Case 2 — Phishing Attachments: Three Delivery Methods

#### Case 2a — Binary Attachment: `.COM` File Masquerading as Skype Link

**File**: `www.skype.com` (Phishing Case 1)
**Actual Type**: Windows `.COM` executable
**Flag**: `THM{misleading_extension}`

The file `www.skype.com` was presented to the user as a web link — exploiting Windows' habit of hiding known extensions. In reality it was a `.COM` binary. On execution, the malware printed a fake loading sequence before revealing itself:
Opening web browser for you...
Loading www.skype.com page...
Rendering HTML and CSS for you...
Just kidding, I am just a malware...
THM{misleading_extension}
**Key insight**: `.COM` files are fully executable on Windows. Combined with a convincing name and hidden extensions, users have no visual indication this is malware — not a website link.

#### 📸 Screenshot 3 — `.COM` Binary Executed — Flag `THM{misleading_extension}` Revealed
<img width="1366" height="728" alt="COM Binary Phishing" src="https://github.com/ugbomakyrian5-web/windows-threat-detection-1/blob/main/screenshots/3_com_binary_flag.png" />

*www.skype.com executed — fake browser loading sequence followed by malware self-identification and flag*

---

#### Case 2b — LNK Shortcut: PowerShell Payload Hidden in Shortcut Target

**File**: `Official Website.lnk` (Phishing Case 2)
**Target Field**: PowerShell download command
**Download URL**: `http://wp16.hqywlqpa[.]thm:8000/cgi-bin/f`

Inspecting the LNK file's Shortcut Properties revealed the Target field contained a full PowerShell download command rather than a legitimate URL. The comment field read "Hurry up!" — a social engineering urgency lure. The Notepad window confirmed the full payload including the malicious download URL.

**Key insight**: LNK files can contain any command in the Target field with any icon. Users see a familiar shortcut icon — the malicious command is completely hidden until Properties are inspected.

#### 📸 Screenshot 4 — LNK Target Field: PowerShell Download from `wp16.hqywlqpa.thm:8000`
<img width="1366" height="728" alt="LNK Phishing Payload" src="https://github.com/ugbomakyrian5-web/windows-threat-detection-1/blob/main/screenshots/4_lnk_powershell_payload.png" />

*LNK Properties — Target field contains PowerShell download command — URL: http://wp16.hqywlqpa.thm:8000/cgi-bin/f confirmed in Notepad*

---

#### Case 2c — Double-Extension Malware: `best-cat.jpg.exe`

**Log File**: `Phishing-Sysmon.evtx`
**Downloaded Archive**: `C:\Users\Administrator\Downloads\top-cats.zip`
**Unarchived To**: `C:\Users\Administrator\Pictures\`
**Malware**: `best-cat.jpg.exe`
**Process ID**: `5484`
**C2 Domain**: `rjj[.]store`

Sysmon analysis traced the full attack chain. The user downloaded `top-cats.zip` via browser, unarchived it to the Pictures folder — a deliberate choice to avoid the more scrutinised Downloads directory — and double-clicked `best-cat.jpg.exe`, believing it to be an image file.

Sysmon Event ID 11 confirmed the file was written to `C:\Users\Administrator\Pictures\best-cat.jpg.exe` by Explorer (PID 2788). Event ID 1 confirmed execution as PID 5484. Event ID 22 captured the DNS query to `rjj[.]store` seconds after execution — confirming C2 callback.

**Key indicator**: File creation in an unexpected directory (`\Pictures\`) followed immediately by process creation with the same filename — then DNS query to a suspicious `.store` domain from that PID.

#### 📸 Screenshot 5 — Sysmon Event ID 11: `best-cat.jpg.exe` Unarchived to `\Pictures\`
<img width="1366" height="728" alt="Double Extension Unarchive" src="https://github.com/ugbomakyrian5-web/windows-threat-detection-1/blob/main/screenshots/5_sysmon_double_extension_unarchive.png" />

*Sysmon Event ID 11 — Image: Explorer.EXE, TargetFilename: C:\Users\Administrator\Pictures\best-cat.jpg.exe — confirms unarchive location*

#### 📸 Screenshot 6 — Sysmon Event ID 1: `best-cat.jpg.exe` Executed — PID 5484
<img width="1366" height="728" alt="Malware Execution PID 5484" src="https://github.com/ugbomakyrian5-web/windows-threat-detection-1/blob/main/screenshots/6_sysmon_malware_execution_pid5484.png" />

*Sysmon Event ID 1 — ProcessId: 5484, Image: C:\Users\Administrator\Pictures\best-cat.jpg.exe — malware execution confirmed*

#### 📸 Screenshot 7 — Sysmon Event ID 22: C2 DNS Query to `rjj[.]store` from PID 5484
<img width="1366" height="728" alt="C2 DNS Query" src="https://github.com/ugbomakyrian5-web/windows-threat-detection-1/blob/main/screenshots/7_sysmon_c2_dns_rjj_store.png" />

*Sysmon Event ID 22 — ProcessId: 5484, QueryName: rjj.store — C2 callback confirmed seconds after malware execution*

---

### Case 3 — USB Worm: Infection, Payload Drop & Propagation

**Log File**: `USB-Sysmon.evtx`
**Infected USB**: `E:\` (Sandisk 4GB)
**Launched File**: `E:\Open Sandisk 4GB USB.exe`
**Payload Dropped**: `C:\Users\Public\Documents\winupdate.exe`
**Propagated To**: `F:\Open Data Traveler 32 GB USB.exe`

The user launched `Open Sandisk 4GB USB.exe` from the `E:\` drive — a social engineering filename designed to appear as a legitimate USB utility. Sysmon Event ID 1 confirmed execution with `CurrentDirectory: E:\`, the definitive indicator of USB-originated execution.

The malware immediately dropped `winupdate.exe` to `C:\Users\Public\Documents\` — a staging directory chosen for its write permissions and low scrutiny. Sysmon Event ID 11 captured this file creation, with the Image field confirming `E:\Open Sandisk 4GB USB.exe` as the parent process.

Within the same second (19:34:06 UTC), Sysmon Event ID 11 captured the worm writing itself to a second connected USB — `F:\Open Data Traveler 32 GB USB.exe` — confirming active propagation to additional removable media.

**Key indicator**: Process execution where Image path begins with a non-C: drive letter — combined with immediate file drops to `\Public\` and writes to additional drive letters — confirms USB worm behaviour.

#### 📸 Screenshot 8 — Sysmon Event ID 1: USB Malware Launched from `E:\`
<img width="1366" height="728" alt="USB Malware Launch" src="https://github.com/ugbomakyrian5-web/windows-threat-detection-1/blob/main/screenshots/8_sysmon_usb_malware_launch.png" />

*Sysmon Event ID 1 — CommandLine: E:\Open Sandisk 4GB USB.exe, CurrentDirectory: E:\ — USB-originated execution confirmed*

#### 📸 Screenshot 9 — Sysmon Event ID 11: `winupdate.exe` Dropped to `C:\Users\Public\Documents\`
<img width="1366" height="728" alt="Payload Drop winupdate" src="https://github.com/ugbomakyrian5-web/windows-threat-detection-1/blob/main/screenshots/9_sysmon_winupdate_drop.png" />

*Sysmon Event ID 11 — Image: E:\Open Sandisk 4GB USB.exe, TargetFilename: C:\Users\Public\Documents\winupdate.exe — payload staged to disk*

#### 📸 Screenshot 10 — Sysmon Event ID 11: Worm Propagates to `F:\` — Second USB Infected
<img width="1366" height="728" alt="USB Worm Propagation" src="https://github.com/ugbomakyrian5-web/windows-threat-detection-1/blob/main/screenshots/10_sysmon_usb_propagation_f_drive.png" />

*Sysmon Event ID 11 — Image: E:\Open Sandisk 4GB USB.exe, TargetFilename: F:\Open Data Traveler 32 GB USB.exe — worm propagation to second USB confirmed*

---

## 🧭 MITRE ATT&CK Mapping

| Tactic | Technique | ID | Observed |
|--------|-----------|----|----------|
| Initial Access | External Remote Services | T1133 | RDP exposed — brute-forced from 203.205.34.107 |
| Credential Access | Brute Force | T1110 | 1,500+ Event ID 4625 failures before successful login |
| Initial Access | Phishing: Spearphishing Attachment | T1566.001 | .COM binary, LNK shortcut, double-extension malware |
| Defense Evasion | Masquerading | T1036 | `www.skype.com` (.COM), `best-cat.jpg.exe`, LNK icon spoofing |
| Execution | User Execution: Malicious File | T1204.002 | User launched all three phishing files |
| Command & Control | Application Layer Protocol | T1071 | C2 DNS query to `rjj[.]store` — Sysmon Event ID 22 |
| Initial Access | Replication Through Removable Media | T1091 | USB worm propagated to F:\ drive |
| Persistence | Boot or Logon Autostart | T1547 | `winupdate.exe` dropped to Public\Documents for persistence |

---

## 🛡 Containment & Hardening Recommendations

### RDP Hardening
- **Restrict RDP to trusted IP ranges** via firewall — never expose directly to the internet
- **Enforce account lockout** after 5 failed attempts — defeats brute force at source
- **Implement MFA for RDP** — single-factor authentication is insufficient
- **Enable Network Level Authentication (NLA)** — adds an authentication layer before session establishment

### Phishing Defence
- **Show file extensions** across all endpoints — `View > File name extensions` in File Explorer
- **Block execution in Downloads and temp directories** via AppLocker or WDAC
- **Disable LNK execution** from email attachments at the mail gateway
- **Deploy email attachment sandboxing** — detonate archives before delivery

### USB Controls
- **Disable AutoRun/AutoPlay** via Group Policy across all endpoints
- **Restrict USB execution** — block process creation where Image path begins with non-C: drive letters
- **Deploy endpoint DLP** — alert on executable writes to removable media
- **Implement device control policies** — whitelist approved USB devices only

### SIEM Detection Rules
RDP brute force detection
Alert: >20 Event ID 4625 from single external IP within 60 seconds

Successful RDP after brute force
Alert: Event ID 4624 Logon Type 10 within 5 minutes of 20+ 4625 from same IP

Phishing binary execution
Alert: Sysmon Event ID 1 — Image path contains \Downloads\ or \Pictures\ + .exe/.com/.scr extension

Double-extension execution
Alert: Sysmon Event ID 1 — Image filename contains two extensions (e.g. .jpg.exe, .pdf.exe)

LNK execution with suspicious target
Alert: Sysmon Event ID 1 — ParentImage: explorer.exe + CommandLine contains powershell + http

C2 DNS query
Alert: Sysmon Event ID 22 — QueryName matches *.store, *.click, *.top, *.xyz

USB execution
Alert: Sysmon Event ID 1 — CurrentDirectory starts with [D-Z]:\ (non-system drive)

USB propagation
Alert: Sysmon Event ID 11 — TargetFilename starts with [D-Z]:\ AND Image starts with [D-Z]:\
---

## 📌 Investigator Notes

> Three different attack vectors. Three different log sources. Three different detection approaches.
>
> **RDP**: Security logs alone were sufficient — the volume of 4625 failures followed by a single Logon Type 10 success is unmistakable.
>
> **Phishing**: Sysmon was essential. The browser download (Event ID 11) → unarchive (Event ID 11) → execution (Event ID 1) → C2 callback (Event ID 22) chain is only visible with Sysmon enabled. Default Windows logging would have missed most of it.
>
> **USB**: The drive letter in the Image path is the single most reliable indicator. `E:\malware.exe` executing and immediately writing to `F:\malware.exe` tells the full story in two events.
>
> The lesson across all three: **the attack vector determines which log source matters most.**

---

## 📌 Key Detection Indicators Reference

| Indicator | Attack Vector | Detection |
|-----------|--------------|-----------|
| 1,500+ Event ID 4625 from single IP | RDP Brute Force | Security Log |
| Event ID 4624 Logon Type 10 post-4625 flood | RDP Breach | Security Log |
| WorkstationName in preceding Logon Type 3 | Attacker Hostname | Security Log |
| .COM / .SCR / .CPL file execution | Phishing Binary | Sysmon Event ID 1 |
| LNK Target containing PowerShell + HTTP | LNK Phishing | LNK Properties |
| Double-extension filename (.jpg.exe) | Phishing Archive | Sysmon Event ID 11 + 1 |
| DNS query to suspicious TLD post-execution | C2 Callback | Sysmon Event ID 22 |
| Process Image starting with non-C: drive | USB Execution | Sysmon Event ID 1 |
| File write to second drive letter | USB Propagation | Sysmon Event ID 11 |

---

## 📌 Skills Demonstrated

- Windows Security Event Log analysis — RDP brute-force and breach detection
- Sysmon log investigation across three attack scenarios
- Phishing attachment analysis — binary, LNK shortcut, and double-extension techniques
- LNK payload extraction via Shortcut Properties inspection
- USB worm behaviour analysis — execution, payload drop, and propagation detection
- C2 infrastructure identification via Sysmon DNS query logs
- MITRE ATT&CK mapping across multiple Initial Access vectors
- Structured, SOC-grade incident documentation

---

**Completed**: May 2026

Full portfolio of SOC investigations available at [github.com/ugbomakyrian5-web](https://github.com/ugbomakyrian5-web)

Feel free to fork, star, or reach out. Open to feedback and collaboration!

MIT License – see the [LICENSE](LICENSE) file for details.
