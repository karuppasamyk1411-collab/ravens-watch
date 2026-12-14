# Wazuh Agent — Installation Guide for Users

**Wazuh server:** `192.168.56.50` · **Version:** 4.14.10
**Dashboard:** https://192.168.56.50 · **Agent intake:** port `1514` · **Enrolment:** port `1515`

This guide is for **end users who need to install the Wazuh agent on a machine** and
confirm it is reporting. It does not cover the server itself — that is an administrator
task.

---

## 0. Before you start

You need:

| Item | Value |
|---|---|
| Server address | `192.168.56.50` |
| Local administrator rights | **Yes** — required to install a service |
| Network access to | port **1514** (events) and **1515** (enrolment) outbound |
| Agent version | must be **4.14.10** to match the server |

**Check connectivity before installing.** On Windows (PowerShell):

```powershell
Test-NetConnection 192.168.56.50 -Port 1514
Test-NetConnection 192.168.56.50 -Port 1515
```

Both must return `TcpTestSucceeded : True`. On Linux:

```bash
nc -zv 192.168.56.50 1514
nc -zv 192.168.56.50 1515
```

> If either fails, stop here — the agent will install but never report. Ask your
> network/security team to allow those ports.

---

## 1. Register the agent on the server

A Wazuh agent needs an identity before it can connect. There are two ways; **auto-enrol**
is simpler and is enabled on this server.

### Option A — auto-enrol (recommended)

Nothing to do on the server. The agent creates its own identity on first start (see
step 3). This works because the server has enrolment (`authd`) enabled without a shared
password.

### Option B — admin adds you first (use if Option A is refused)

Ask your Wazuh administrator to run, on `192.168.56.50`:

```bash
sudo /var/ossec/bin/manage_agents
# press A (add), enter the agent name (e.g. my-laptop), confirm
# note the Agent ID and the key that is printed
```

Then use the key in step 3, Option B.

Current agents on this server:

```
000  wazuh-server   (the server itself)
001  kingslanding   192.168.56.10
002  winterfell     192.168.56.11
003  meereen        192.168.56.12
004  castelblack    192.168.56.22
005  braavos        192.168.56.23
```

---

## 2. Install the agent software

### 2.1 Windows

1. Download the matching MSI: **wazuh-agent-4.14.10-1.msi**
2. Right-click → **Run as administrator**
3. Accept the licence, choose the install folder (default
   `C:\Program Files (x86)\ossec-agent`), click **Install**
4. **Do not start the service yet** — the agent has no server address configured.

Confirm it installed:

```powershell
Get-Item 'C:\Program Files (x86)\ossec-agent\wazuh-agent.exe' | Select-Object VersionInfo
```

Expected version: **v4.14.10**.

### 2.2 Linux (Ubuntu / Debian)

```bash
# Repo key via signed-by. `apt-key` is deprecated and is gone on newer
# Debian/Ubuntu releases, where these commands fail outright.
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | \
  sudo gpg --dearmor -o /usr/share/keyrings/wazuh-archive-keyring.gpg
sudo chmod 644 /usr/share/keyrings/wazuh-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh-archive-keyring.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | \
  sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update
sudo apt-get install -y wazuh-agent=4.14.10-1
sudo systemctl daemon-reload
```

---

## 3. Point the agent at the server

Edit the agent config. **Windows:**

```
C:\Program Files (x86)\ossec-agent\ossec.conf
```

**Linux:** `/var/ossec/etc/ossec.conf`

Find the `<client>` block near the top and set the server address:

```xml
<client>
  <server>
    <address>192.168.56.50</address>
    <port>1514</port>
    <protocol>tcp</protocol>
  </server>
</client>
```

Save the file. Then register the agent.

### Option A — auto-enrol

**Windows** (as administrator):

```powershell
cd 'C:\Program Files (x86)\ossec-agent'
.\agent-auth.exe -m 192.168.56.50
```

**Linux:**

```bash
sudo /var/ossec/bin/agent-auth -m 192.168.56.50
```

Expected output: `INFO: Valid key received`. This writes
`client.keys` automatically.

### Option B — install a key given to you by the administrator

On the server, export your key:

```bash
sudo /var/ossec/bin/manage_agents    # press E (extract), choose your agent ID
```

Then on the agent:

```powershell
# Windows
cd 'C:\Program Files (x86)\ossec-agent'
.\manage_agents.exe -i        # paste the key when prompted
```

```bash
# Linux
sudo /var/ossec/bin/manage_agents -i
```

---

## 4. Start the agent

**Windows:**

```powershell
Start-Service WazuhSvc
Get-Service WazuhSvc
```

Expected: `Status : Running`.

**Linux:**

```bash
sudo systemctl enable --now wazuh-agent
systemctl is-active wazuh-agent
```

---

## 5. Confirm it is working

### 5.1 On the agent

You should see these lines in the agent log — Windows
`C:\Program Files (x86)\ossec-agent\ossec.log`, Linux `/var/ossec/logs/ossec.log`:

```
INFO: (4102): Connected to the server ([192.168.56.50]:1514/tcp).
INFO: Agent is now online.
```

That `4102` line is the success marker.

### 5.2 On the server (or ask your admin)

```bash
sudo /var/ossec/bin/agent_control -l
```

Your agent's name should appear with **`Active`** — not `Disconnected`.

### 5.3 In the dashboard

1. Open **https://192.168.56.50** (accept the certificate warning — it is self-signed)
2. Log in with the credentials your administrator gave you
3. **Agents management → Agents** — your agent should be listed as `Active`
4. **Security events / Discover** — filter by your agent name:

```
agent.name : "your-agent-name"
```

Events should appear within a minute or two of normal activity on the machine.

---

## 6. Troubleshooting

| Symptom | Meaning | Fix |
|---|---|---|
| `4101: Waiting for server reply (not started)` | TCP connects, but the handshake never completes. **4101 can indicate a key mismatch** — e.g. the agent was removed on the server side and still holds the old key — as well as a manager-side outage | Check agent registration status on the manager: `/var/ossec/bin/manage_agents -l`, and ask your admin to confirm `wazuh-remoted` and `wazuh-analysisd` are running |
| `Unable to connect to any server` | Port 1514 blocked or wrong address | Re-run the connectivity test in section 0 |
| `Connected` but no events in the dashboard | Agent online but nothing is being read | Check the log for `Could not EvtFormatMessage()` errors — this means Windows event messages cannot be rendered on that host |
| Agent shows `Disconnected` on the server | Heartbeat lost | Restart the service: `Restart-Service WazuhSvc` |
| Enrolment fails with an error | Port 1515 blocked, or agent name already used | Ask your admin; the name must be unique |
| Everything was working, now silent | Clock skew breaks agent **enrolment** (port 1515). Normal agent traffic (1514) is **not** TLS | `w32tm /resync` on Windows, `sudo timedatectl set-ntp true` on Linux |

### Getting the version right

A version mismatch is a common cause of silent failure. Check both sides:

```powershell
(Get-Item 'C:\Program Files (x86)\ossec-agent\wazuh-agent.exe').VersionInfo.FileVersion
```

```bash
dpkg -l | grep wazuh-agent
```

Both must show **4.14.10**.

---

## 7. What the agent collects

Be aware of what your machine will send. These Windows event channels are configured:

```
Application
Security
System
Microsoft-Windows-Sysmon/Operational
Microsoft-Windows-PowerShell/Operational
Microsoft-Windows-Windows Defender/Operational
Directory Service            (domain controllers only)
```

**Sysmon** is installed separately and provides process, network, registry and file
events (EIDs 1,2,3,5,6,7,8,9,10,11,12,13,15,17,18,19,20,21,22,23).

Install it with the configuration shipped in this repository —
`deploy/windows/sysmon-goad.xml` — not an upstream default:

```powershell
.\Sysmon64.exe -accepteula -i sysmon-goad.xml
Sysmon64.exe -c
```

The last command prints which event types are actually active. (This guide previously
did not name a config file, so users were liable to install an upstream default and
silently lose whole event classes.)

The agent also reports:
- File integrity changes (syscheck)
- Installed software and vulnerabilities (syscollector)
- Security configuration assessment results (SCA)

If any of that is not appropriate for the machine you are installing on, **stop and ask
your administrator before proceeding**.

---

## 8. Uninstalling

**Windows:**

```powershell
Stop-Service WazuhSvc
# Settings → Apps → Wazuh Agent → Uninstall
# or: msiexec /x wazuh-agent-4.14.10-1.msi
```

**Linux:**

```bash
sudo systemctl disable --now wazuh-agent
sudo apt-get remove --purge wazuh-agent
```

Then ask your administrator to remove the enrolment on the server:

```bash
sudo /var/ossec/bin/manage_agents    # press R (remove), choose the agent ID
```

> Removing only the software leaves a stale entry on the server that will show as
> `Disconnected` forever.

---

## 9. House rules

1. **Do not edit `ossec.conf` after installation** without telling your administrator —
   changes can stop the agent reporting silently.
2. **Do not stop the service** to "make things quieter". If the agent is generating noise,
   report it; a rule may need tuning.
3. **Do not copy `client.keys`** to another machine. Each host needs its own identity.
4. **Do report false positives** — include the agent name, the alert time (UTC) and the
   rule ID from the dashboard. That is what makes tuning possible.
5. If you are decommissioning a machine, **uninstall and tell your admin** so the agent
   entry can be removed.

---

## 10. Quick reference

```
Server           192.168.56.50
Dashboard        https://192.168.56.50
Agent events     1514/tcp
Agent enrolment  1515/tcp
Version          4.14.10 (must match server)

Windows install  wazuh-agent-4.14.10-1.msi  (Run as administrator)
Windows config   C:\Program Files (x86)\ossec-agent\ossec.conf
Windows log      C:\Program Files (x86)\ossec-agent\ossec.log
Windows service  WazuhSvc

Linux install    apt-get install wazuh-agent=4.14.10-1
Linux config     /var/ossec/etc/ossec.conf
Linux log        /var/ossec/logs/ossec.log
Linux service    wazuh-agent

Success marker   "4102: Connected to the server"
Verify on server sudo /var/ossec/bin/agent_control -l
```
