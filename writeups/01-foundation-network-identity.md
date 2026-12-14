# Build Log: Foundation, Network, Identity, and First Detections

**Dates:** December 12–14, 2026
**Status:** Complete. The lab is running, isolated, joined to a domain, and sending endpoint telemetry to the SIEM.

This writeup covers the first build sprint: preparing the hardware, installing Proxmox, building an isolated lab network behind OPNsense, deploying Wazuh, standing up Active Directory, and getting Sysmon telemetry from Windows endpoints into the SIEM. It also records the problems I hit and how I fixed them, because troubleshooting is most of the real work.

---

## What was built

| Component | Details |
|---|---|
| Hypervisor | Proxmox VE on a dedicated NVMe SSD; 4 TB HDD as `hdd` storage for ISOs and backups |
| Lab network | `vmbr1`, a Linux bridge with **no physical port**, so it is isolated by design |
| Firewall | OPNsense VM with WAN on the home network (`vmbr0`) and LAN on the lab (`vmbr1`, `10.10.10.0/24`); DHCP for lab clients |
| SIEM | Wazuh all-in-one (indexer, server, dashboard) on Ubuntu Server 24.04 at `10.10.10.10` |
| Domain | `lab.local`; Windows Server domain controller `DC01` at `10.10.10.5` (AD DS + DNS) |
| Endpoint | Windows 11 Enterprise workstation `WS01`, joined to the domain, used by standard user `LAB\jsmith` |
| Telemetry | Sysmon (community config) and the Wazuh agent on DC01 and WS01; Sysmon's Operational log collected through the Wazuh `default` group's `agent.conf` |

## Security design decisions

- **Lab cannot reach the home network.** The OPNsense LAN rule `Block lab -> home network` (LAN net → alias `HOME_NET` = home subnet) sits above the default allow rule, with logging on. Verified: a ping from the lab to the home router fails with 100% loss, while internet access still works.
- **Admin access only from one host.** WAN rules allow only my admin PC to reach the OPNsense GUI (HTTPS) and the lab subnet. Every other device on the home network is denied by default.
- **Least privilege.** The workstation user is a standard domain user, not a local admin. Admin work uses a separate account.
- **Logs are protected.** A standard user cannot read the Sysmon event log ("Access is denied"). Security telemetry should not be readable or editable by ordinary users or by malware running as them.

## Problems and fixes

| Problem | Cause | Fix |
|---|---|---|
| Wiping the old 4 TB drive failed: `/dev/sda3 has a holder` | Proxmox auto-activated the old Ubuntu install's LVM volume group | Deactivated only the old VG (`vgchange -an`), then `wipefs` |
| `apt update` failed with 401 Unauthorized | The enterprise (paid) repositories were still enabled | Disabled the pve-enterprise and ceph enterprise repos and used no-subscription |
| ISO "Download from URL" failed with 301 | Proxmox's downloader doesn't follow redirects | Used `wget` in the shell, which follows redirects |
| VM wouldn't start: `bridge 'vmbr1' does not exist` | The bridge was never created/applied | Created `vmbr1` and clicked **Apply Configuration** |
| Locked out of the OPNsense GUI after applying rules | Applying changes reloads `pf` and turned the firewall back on before a WAN allow rule existed | Temporarily `pfctl -d` from the console, added the WAN rule, unchecked *Block private networks* |
| GUI still unreachable with a correct rule | The firewall log showed **"state violation"** drops on one reused source port: the browser kept a TCP connection opened while `pf` was off, so the stateful firewall had no state entry for it | Closed the browser to force a new connection, which matched the pass rule. A good lesson in how a stateful firewall's state table works |
| Lab → home block rule didn't take effect at first | Alias/rule changes weren't fully applied | Re-applied the alias and rules, then re-tested |
| Windows installer saw no disk | No VirtIO SCSI driver in the Windows installer | Loaded `vioscsi` from the virtio-win ISO |

## First detections and triage

Right after Sysmon and the agent were installed, Wazuh raised alerts on WS01, including a **level 9 "PowerShell process created an executable file in Windows root folder"** and several **"Discovery activity executed"** and **SecEdit launched by 32-bit PowerShell** alerts.

Triage approach: expand each alert and check `image`, `parentImage`, `commandLine` and `targetFilename`, then match the timestamps to my own change activity. These lined up with authorized setup work: the Sysmon install copying `Sysmon64.exe` into `C:\Windows`, and the Wazuh agent's own configuration assessment running from 32-bit PowerShell. **Classification: benign / false positive from authorized changes.** The takeaway is that new monitoring always needs a baselining and tuning period before alerts mean much.

## Next steps

- Generate known-bad activity on purpose (failed logons → Event 4625, new account → Event 4720) and confirm detection
- Add Splunk (Free) for search and dashboards, fed by Wazuh alerts, Windows/Sysmon logs and OPNsense syslog
- Map detections to MITRE ATT&CK; add Kali for controlled attack simulations
