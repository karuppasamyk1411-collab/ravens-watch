# GOAD Lab — Rebuild, Access & Downloads Guide

Compiled 2026-12-30 from the live Vagrantfiles (`E:\GOAD\workspace\c7e3ee-goad-vmware\provider\Vagrantfile`,
`E:\Wazuh\Vagrantfile`), `instance.json`, the GOAD repo and the `wazuh-eval` docs.

Related repo docs: `docs/INSTALL-GUIDE.md` (Wazuh server), `docs/INSTALL-GUIDE-USER.md` (agent),
`docs/USAGE-AND-CONFIGURATION.md`, `docs/ENGAGEMENT-DOCUMENTATION.md` (§1 environment),
`docs/TECHNICAL-WRITEUP.md` (§1.2 lab).

---

## 1. Lab topology

Addresses below are placeholders — map them to your lab network (`<lab-subnet>`, GOAD default
`192.168.56.0/24`).

| Vagrant VM name | Hostname | Address | Role | Box | Box version | vCPU / RAM |
|---|---|---|---|---|---|---|
| `GOAD-DC01` | KINGSLANDING | `<dc01-ip>` | DC01 — `sevenkingdoms.local` (Enterprise Root CA) | `StefanScherer/windows_2019` | 2021.05.15 | 1 / 2000 MB |
| `GOAD-DC02` | WINTERFELL | `<dc02-ip>` | DC02 — `north.sevenkingdoms.local` | `StefanScherer/windows_2019` | 2021.05.15 | 1 / 2000 MB |
| `GOAD-DC03` | MEEREEN | `<dc03-ip>` | DC03 — `essos.local` | `StefanScherer/windows_2016` | 2017.12.14 | 1 / 2000 MB |
| `GOAD-SRV02` | CASTELBLACK | `<srv02-ip>` | Member server — `north.sevenkingdoms.local` | `StefanScherer/windows_2019` | 2021.05.15 | 2 / 3500 MB |
| `GOAD-SRV03` | BRAAVOS | `<srv03-ip>` | Member server — `essos.local` | `StefanScherer/windows_2016` | 2019.02.14 | 2 / 2500 MB |
| `PROVISIONING` | — | `<attacker-ip>` | GOAD/Ansible provisioning VM (Ubuntu 22.04) — ssh host port 2210 | `bento/ubuntu-22.04` | 202401.31.0 | 2 / 2000 MB |
| `default` (E:\Wazuh) | `wazuh-server` | `<wazuh-host>` | Wazuh 4.14.10 all-in-one manager+indexer | `bento/ubuntu-22.04` | 202401.31.0 | 4 / **10240 MB** |

Other hosts:
- **Attacker** — Ubuntu 22.04 at `<attacker-ip>`; impacket 0.13.1, Certipy-AD, bloodhound-python,
  kerbrute, CrackMapExec, Mimikatz. (Note: GOAD's `PROVISIONING` VM is also assigned `<attacker-ip>`.)
- Domains: `sevenkingdoms.local` (NetBIOS `SEVENKINGDOMS`), `north.sevenkingdoms.local`, `essos.local`.

---

## 2. Host prerequisites

- **VMware Workstation** (Vagrant provider `vmware_desktop`, `force_vmware_license = "workstation"`).
- **Vagrant** (`C:\Program Files\Vagrant\bin\vagrant.exe`) + the `vagrant-vmware-desktop` plugin.
- **GOAD v3** repo at `E:\GOAD` (`git clone https://github.com/Orange-Cyberdefense/GOAD.git`).
- **Disk**: about 250 GB on `E:` — 6 GOAD VMs ≈ 173 GB, Wazuh VM ≈ 125 GB, Vagrant box cache ≈ 49 GB.
  Set `VAGRANT_HOME=E:\VagrantHome` to keep the box cache there.
- Virtual network on `<lab-subnet>` (GOAD `ip_range` = `192.168.56`).

---

## 3. Rebuild step by step

### 3.1 GOAD (5 Windows VMs + provisioner)

```powershell
# GOAD repo already at E:\GOAD ; from the GOAD docs (providers/vmware.md):
cd E:\GOAD
./goad.sh -t install -l GOAD -p vmware
# (interactive console: ./goad.sh  → install GOAD -p vmware)
```

GOAD creates the workspace `E:\GOAD\workspace\<id>-goad-vmware\` containing:
- `instance.json` — `"lab": "GOAD"`, `"provider": "vmware"`, `"provisioner": "vm"`, `"ip_range": "192.168.56"`
- `inventory` — ansible inventory (dc01/dc02/srv02/dc03/srv03)
- `provider\Vagrantfile` — defines the 6 VMs in the table above
- `provider\.vagrant` — vagrant state

Boxes in the `Vagrantfile` (already cached in `E:\VagrantHome\boxes`):
`StefanScherer/windows_2019 2021.05.15`, `StefanScherer/windows_2016 2017.12.14`,
`StefanScherer/windows_2016 2019.02.14`, `bento/ubuntu-22.04 202401.31.0`.

```powershell
cd E:\GOAD\workspace\c7e3ee-goad-vmware\provider
vagrant status            # list of 6 machines
```

### 3.2 Wazuh server VM (`E:\Wazuh`)

`E:\Wazuh\Vagrantfile`:

```ruby
Vagrant.configure("2") do |config|
  config.vm.box = "bento/ubuntu-22.04"
  config.vm.box_version = "202401.31.0"
  config.vm.hostname = "wazuh-server"

  config.vm.provider "vmware_desktop" do |v|
    v.force_vmware_license = "workstation"
    v.vmx["memsize"] = "10240"
    v.vmx["numvcpus"] = "4"
  end

  config.vm.network :private_network, ip: "<wazuh-host>"
  config.vm.synced_folder ".", "/vagrant", disabled: true
  config.vm.boot_timeout = 600
end
```

```powershell
cd E:\Wazuh
vagrant up
vagrant ssh
```

Why 10 GB: Wazuh `analysisd` allocates 40 % of physical RAM to the rule tree
(32 bytes/node) — see `docs/INSTALL-GUIDE.md` §1.

### 3.3 Wazuh 4.14.10 all-in-one

Follow `docs/INSTALL-GUIDE.md` (Wazuh 4.14.10 on Ubuntu 22.04). Key service facts:
- Dashboard: `https://<wazuh-host>` (`/app/wz-home`, Discover at `/app/data-explorer/discover`)
- Agent intake **1514/tcp**, enrolment **1515/tcp**, Wazuh API **55000/tcp**
- Dashboard/indexer/API passwords are **not** in docs — set/rotate them per
  `docs/ENGAGEMENT-DOCUMENTATION.md` §1.2.

### 3.4 Custom rules + Sysmon config

- Copy `rules/*.xml` (197 custom rules in 13 files) to `/var/ossec/etc/rules/` on the manager
  (`wazuh-analysisd -t` must pass before restarting `wazuh-manager`).
- Optional advanced set: `deploy/rules/local_rules_advanced.xml` (100631–100646).
- Windows agents: install Wazuh agent 4.14.10 + Sysmon with `deploy/windows/sysmon-goad.xml`
  (see `deploy/README.md`, `docs/INSTALL-GUIDE-USER.md`).

### 3.5 Attacker host

Ubuntu 22.04 at `<attacker-ip>`: impacket 0.13.1, Certipy-AD, bloodhound-python, kerbrute,
CrackMapExec, Mimikatz. No Wazuh agent on the attacker host.

### 3.6 Verify

```powershell
cd E:\GOAD\workspace\c7e3ee-goad-vmware\provider ; vagrant status       # 5 GOAD machines + PROVISIONING
cd E:\Wazuh ; vagrant status                                          # default (wazuh-server)
vagrant winrm GOAD-DC01                                               # Windows shell
vagrant ssh                                                           # Wazuh VM shell (from E:\Wazuh)
```

In the dashboard: agents active (5 Windows), alerts flowing, rules loaded.

---

## 4. Access cheat-sheet

| Target | How |
|---|---|
| Vagrant VMs (GOAD) | `cd E:\GOAD\workspace\c7e3ee-goad-vmware\provider` → `vagrant status / up / halt / destroy <NAME>` |
| Wazuh VM | `cd E:\Wazuh` → `vagrant up / ssh` ; or `ssh vagrant@<wazuh-host>` |
| Windows hosts | `vagrant winrm GOAD-DC01` (from the provider dir) or WinRM with the GOAD `inventory` (5985/5986) |
| Dashboard | `https://<wazuh-host>` — login via the indexer internal user DB (set in §1.2.1 of ENGAGEMENT-DOCUMENTATION) |
| Wazuh API | `https://<wazuh-host>:55000` (`wazuh` / `wazuh-wui` users, see §1.2.2) |
| Domain accounts | GOAD publishes its default lab credentials — see the GOAD documentation; not copied here |
| Files | GOAD: `E:\GOAD`; workspace: `E:\GOAD\workspace\c7e3ee-goad-vmware`; Wazuh VM: `E:\Wazuh`; boxes: `E:\VagrantHome\boxes`; repo: `C:\Users\karuppasamy k\wazuh-eval` |

---

## 5. What was removed (2026-12-30) and what remains

- **Destroyed** (via `vagrant destroy -f` in `E:\GOAD\workspace\c7e3ee-goad-vmware\provider`):
  `GOAD-DC01`, `GOAD-DC02`, `GOAD-DC03`, `GOAD-SRV02`, `GOAD-SRV03`, `PROVISIONING` — frees **~173 GB**
  on `E:` (E: had 5 GB free before → ~178 GB after).
- **Kept**:
  - Wazuh VM — `E:\Wazuh` (~124.5 GB) — `cd E:\Wazuh; vagrant up` brings the SIEM back.
  - Vagrant box cache — `E:\VagrantHome\boxes` (~49.4 GB) — no re-download needed on rebuild.
  - GOAD source repo — `E:\GOAD` (workspace metadata, scripts).
  - `wazuh-eval` repo (rules, deploy scripts, docs, evidence).

**Rebuild cost after this cleanup:** run `./goad.sh -t install -l GOAD -p vmware` (boxes cached) and
`vagrant up` the Wazuh VM — the docs, rules and evidence live in the repo.

---

## 6. Downloads folder layout

After the 2026-12-30 tidy:

```text
Downloads/
  GOAD-Lab-Rebuild-Guide.md        ← this file
  GOAD-Project/                    ← decks, guides, simulation, reports, Wazuh UI guide, tes.txt
  CV-Career/                       ← CVs, job tracker, shortlist, right-to-work, plans, sign.jpg
  Sentinel-Notes/                  ← sentinel.docx + Sentinel lab PDFs
  Notes/                           ← text notes + Linux log analysis + postman collection + challenge notes
  Installers/                      ← Spotify installer
  Private/                         ← github-recovery-codes.txt (do not share / screenshot)
  (untouched: movie files/folders, Red Dead Redemption 2 [FitGirl Repack], Compressed/, Video/,
   Documents/, hidden .parts partial downloads, desktop.ini; SOC L1 job tracker.xlsx stayed at
   top level because it was open in Excel and locked)
```

Rule of thumb: **GOAD-Project** for anything tied to the detection-engineering engagement/repo;
**CV-Career** for job-search files; **Sentinel-Notes** for Microsoft Sentinel coursework;
**Notes** for scratch/challenge notes; **Installers** for downloaded `.exe` installers.
