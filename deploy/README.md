# Agent Deployment

Unattended Wazuh agent deployment for the GOAD lab, in both installer flavours.
Built for Wazuh 4.14.x against a manager at `192.168.56.50`.

Both installers do the same four things:

1. Install the Wazuh agent
2. Enroll it against the configured manager
3. Write the log-collection configuration for that OS
4. Verify enrollment and report the result

Neither installer is a general-purpose tool. The manager address is hardcoded to
the lab default and must be overridden for any other deployment.

## Windows — `windows/`

| File | Role |
| --- | --- |
| `wazuh-autodeploy.iss` | Inno Setup script; wizard collects manager IP, agent name, optional password |
| `wazuh-deploy.ps1` | The actual deployment logic, bundled into the installer |
| `sysmon-goad.xml` | Sysmon configuration, detection-oriented rather than log-everything |

Build:

```
iscc wazuh-autodeploy.iss
```

Output lands in `windows\dist\wazuh-autodeploy-setup.exe`. Requires Inno Setup 6.

The installer needs **Sysmon 15.22 or newer**, because `sysmon-goad.xml` declares
`schemaversion="4.91"`. Sysmon refuses to load a config whose schema version is
newer than the binary supports. If you are on an older Sysmon, change the
`schemaversion` attribute in `sysmon-goad.xml` to the highest value your binary
accepts — `sysmon64.exe -?` reports the supported range.

Silent install:

```
wazuh-autodeploy-setup.exe /VERYSILENT /SUPPRESSMSGBOXES ^
  /ManagerHost 192.168.56.50 /AgentName HOSTNAME /NoPassword
```

`/NoPassword` is required instead of passing an empty password. `powershell.exe`
strips empty quoted arguments, so `-Password ""` fails parameter binding. The
`.iss` emits `-NoPassword` for exactly this reason.

## Linux — `linux/`

| File | Role |
| --- | --- |
| `build-deb.sh` | Assembles the package tree and runs `dpkg-deb --build` |
| `postinst` | Installs the agent from the manager's local pool, falling back to the public repo |
| `prerm` | Stops the agent before removal, leaves its keys and logs intact |
| `deploy.sh` | Standalone deployment logic; the postinst calls it |
| `agent.conf` | Centralised agent policy, deployed to the manager's shared directory |

Build on the Wazuh server:

```
bash build-deb.sh
```

Produces `wazuh-autodeploy_1.0_amd64.deb`. Install:

```
sudo dpkg -i wazuh-autodeploy_1.0_amd64.deb
```

Configuration lives in `/etc/wazuh-autodeploy/autodeploy.conf` and is marked as a
conffile, so local edits survive upgrades. After changing it:

```
sudo dpkg-reconfigure wazuh-autodeploy
```

### Offline installs

The postinst prefers `http://<manager>/pool/wazuh-agent_<version>-1_amd64.deb`
and only falls back to `packages.wazuh.com` when the pool is unreachable. To make
an install work with no internet at all, put the matching agent `.deb` in the
pool directory on the manager. The pool packages are served by nginx; see
`docs/INSTALL-GUIDE.md`.

## Enrollment

Enrollment is permissive by default, matching a manager running
`use_password=no`. Both installers detect the actual mode and warn rather than
fail when the manager ignores the password.

To require a password, set `ENROLL_PASSWORD` in `autodeploy.conf` for Linux, or
enter one in the Windows wizard, **and** set `use_password=yes` on the manager.
Supplying a password to a permissive manager is harmless; expecting a password
from a strict manager without supplying one will fail at enrollment.

## Things that will bite you

**Install path.** The agent MSI installs to `C:\Program Files (x86)\ossec-agent`
even on 64-bit Windows. Scripts that assume `$env:ProgramFiles` will report
"ossec.conf missing" after a successful install.

**Duplicate channels.** Wazuh's own `ossec.conf` template already ships
`Security`, `System` and `Application`. Appending a channel block produces
duplicates, and with two Security entries carrying different `<query>` values,
the vendor's query silently wins. `windows/fix-channels.ps1` removes the vendor
entries and writes exactly seven channels in a fixed order.

**Never exclude 5140 or 5145** from the Security query. Rules `100101`–`100106`
and `100131` key on them. Only `5156` is safe to drop.

**`agent-auth` does not exist in Wazuh 4.x.** Enrollment is driven by the
`WAZUH_MANAGER`, `WAZUH_REGISTRATION_PORT` and `WAZUH_REGISTRATION_PASSWORD`
environment variables read by the agent package's own postinst.

**`dpkg` deadlock.** A postinst that calls `dpkg -i` runs inside dpkg's own
transaction and deadlocks. The postinst here defers the work through
`systemd-run --unit=wazuh-autodeploy --collect`, so it executes after dpkg
releases its locks.
