# Build log 12: Proving the backup can restore

**Date:** January 1, 2027  
**Goal:** Address the audit's disaster-recovery finding (H5): establish recoverable VM backups, recurring backup execution, failure notifications, and host-configuration recovery material.

**Short version:** I restored a six-day-old WS01 backup into a separate, disconnected VM, checked Windows and historical security logs, then removed the test VM without affecting the original. I configured a daily job and manually ran that exact job successfully for all six permanent VMs. I also created and verified an encrypted host-configuration archive. Both the host package and the six-VM recovery bundle now have checksum-verified encrypted copies on a separate physical Windows PC. Unattended execution and offline/off-site protection remain outstanding.

## Starting point

- Single Proxmox VE 9.3.1 host; VM disks on `local-lvm`, backups on the separate HDD storage `hdd`.
- Six compressed VM archives dated December 26, 2026, totaling about 77.3 GiB; all on the same physical host.
- No recurring backup jobs: `pvesh get /cluster/backup --output-format yaml` returned an empty list.
- A backup archive existing on disk is not proof that a workload can be recovered.

## Isolated WS01 restore

WS01 (VM 103) was stopped before the test and remained stopped throughout. I restored its existing December 26 archive into unused VM ID 105 on `local-lvm`, with unique virtual hardware identifiers. Restoration took **3m 8.177s** (archive restoration only, not full recovery time).

Before booting the copy:

- Renamed it `ws01-restore-test` and disabled automatic boot.
- Set the boot order to the restored system disk.
- Set its network adapter to `link_down=1` and confirmed the offline configuration.
- Verified its system, EFI and TPM disks were owned by VM 105.

A domain-joined clone can retain its original hostname, credentials and monitoring agent identities. A disconnected virtual NIC avoids duplicate domain identity and telemetry conflicts. Do not reconnect such a test clone to the production lab.

| Check | Observed result |
|---|---|
| Windows boots and accepts local/cached sign-in | Passed |
| OS | Windows 11 Enterprise Evaluation, version 10.0.26300 |
| Hostname | WS01 |
| Domain membership configuration | `lab.local`, PartOfDomain=True (stored configuration) |
| Ethernet | Disconnected, 0 bps |
| Monitoring services | SplunkForwarder, sysmon64 and WazuhSvc running, automatic startup |
| Historical Windows System log | Events from December 13, 2026 |
| Historical Sysmon Operational log | Events from December 18, 2026 (IDs 1 and 22) |

A non-elevated Sysmon log query was denied. Repeating it in elevated PowerShell succeeded; no log permissions were changed.

Read-only guest checks:

```powershell
hostname
Get-CimInstance Win32_ComputerSystem | Select-Object Name,Domain,PartOfDomain
Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,LastBootUpTime
Get-NetAdapter | Format-Table Name,Status,LinkSpeed
Get-Service | Where-Object {$_.Name -match 'wazuh|sysmon|splunk'} | Format-Table Name,Status,StartType
Get-WinEvent -LogName System -Oldest -MaxEvents 3 | Select-Object TimeCreated,Id,ProviderName
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -Oldest -MaxEvents 3 | Select-Object TimeCreated,Id,ProviderName
```

Afterward I gracefully shut down the test guest, checked both VM IDs and storage ownership, and deleted only VM 105. The output confirmed removal of its three volumes. VM 103 and its original backup archive were still present.

**Scope:** live AD authentication, restored agent connectivity, and data forwarding were intentionally not tested. Windows boot, local service startup, and historical security records passed. This is one VM's restore evidence, not a restore test of all six workloads.

## Recurring VM backups

The host clock was synchronized, using America/New_York. I created a native Proxmox backup job with explicit guest selection:

```bash
pvesh create /cluster/backup \
  --id homelab-daily \
  --node pve \
  --vmid '100,101,102,103,104,106' \
  --storage hdd \
  --schedule '03:00' \
  --mode snapshot \
  --compress zstd \
  --prune-backups 'keep-daily=7,keep-weekly=4,keep-monthly=3' \
  --enabled 1 \
  --comment 'Daily homelab disaster recovery backups'

pvesh get /cluster/backup --output-format yaml
systemctl is-active pvescheduler
```

Explicit selection avoids automatically including temporary test VMs; add newly commissioned permanent guests deliberately. Retention performs real archive pruning, so preserve known-good or important pre-change archives separately if needed. At current archive sizes, capacity is adequate; archive growth and free space still need monitoring.

The configured next run was January 2 at 03:00 EST, and the scheduler was active. Daily scheduling targets roughly a 24-hour recovery-point interval after successful jobs, not a guarantee of data loss or uptime.

### Manual run of the configured job

Triggered the actual job with **Datacenter → Backup → Run now**. The task ran from 12:19:32 to 12:34:15 local time, returning **OK**.

| VM ID | Guest | New compressed archive (GiB) |
|---:|---|---:|
| 100 | OPNsense | 0.57 |
| 101 | Wazuh | 10.56 |
| 102 | DC01 | 13.00 |
| 103 | WS01 | 33.32 |
| 104 | Splunk | 10.54 |
| 106 | Kali | 11.29 |
| | **Total (unrounded sum)** | **79.28** |

All six new January 1 archives were listed on the HDD, along with the six December 26 archives. HDD utilization rose from 3.21% to 5.37%. VM statuses were unchanged: WS01 stopped and the other five guests running. No additional VM restarts were observed in the before/after status lists.

This is successful manually triggered archive creation, not proof that the unattended schedule has run or that all applications are recoverable. Application consistency (especially AD and SIEM data), backup disk coverage, and fresh restore drills need separate verification.

## Backup failure notification

Created a separate Discord webhook target `discord-backups` in the native Proxmox notifications interface, leaving the Wazuh integration and default Proxmox matcher unchanged. The first direct test returned HTTP 400 because the Content-Type header was missing. Adding `Content-Type: application/json` resolved it. Discord received a test notification with an informational severity.

Template (the actual token is stored as a protected secret, never in Git):

```text
POST https://discord.com/api/webhooks/{{ secrets.token }}
Content-Type: application/json
```

```json
{
  "username": "Proxmox Backup Alerts",
  "content": "**Proxmox notification**\n{{ escape title }}\nSeverity: {{ escape severity }}",
  "allowed_mentions": {"parse": []}
}
```

The compact payload avoids sending full backup logs or enabling Discord mentions. Created a matcher with both backup event type and error severity required:

```bash
pvesh create /cluster/notifications/matchers \
  --name backup-failures \
  --target discord-backups \
  --expression '{"all-of":[{"match":{"type":"field","field":"type","values":["vzdump"]}},{"match":{"type":"severity","severities":["error"]}}]}' \
  --comment 'Send failed backup notifications to Discord'

pvesh set /cluster/backup/homelab-daily \
  --notification-mode notification-system

pvesh get /cluster/notifications/matchers --output-format yaml
pvesh get /cluster/backup/homelab-daily --output-format yaml
```

Verified the saved matcher, target selection and job notification mode. Endpoint delivery is proven by the direct test; a genuine error traversing the matcher has not been observed. No intentional backup failure was induced. A missed job or a powered-off host may not generate an error, so an independent freshness check is still needed.

## Encrypted host-configuration archive

VM archives are not the same as a host recovery package. The custom offload hook, network configuration, storage definitions, credentials and cluster filesystem configuration matter when rebuilding the hypervisor.

I confirmed the HDD mount, the Proxmox configuration database and the hook path using read-only commands. The host already had GPG, tar and Python with SQLite. The manual backup procedure:

1. Refused to run unless the expected HDD mount and temporary filesystem existed. Created a root-only folder `/mnt/pve/hdd/host-backups` and set a restrictive umask.
2. Used a private staging directory under `/run` and Python's SQLite online backup API, opening `/var/lib/pve-cluster/config.db` read-only. The copied database passed `PRAGMA integrity_check`.
3. Collected host `/etc` (excluding the live `/etc/pve` mount captured through the database), `/var/lib/vz/snippets`, `/var/ossec/etc`, `/usr/local/bin`, `/usr/local/sbin`, Proxmox versions and installed packages.
4. Streamed the compressed tar directly to GPG symmetric AES-256 encryption with an interactive passphrase and no symmetric key cache. No plaintext tar archive was written to persistent storage. The archive was staged as a partial file.
5. Decrypted the archive and checked its tar member list for the database, network interfaces, fstab, offload hook, Wazuh configuration and package/version lists. Promoted it only after those checks, generated SHA-256 and checked it. Temporary files were removed on exit.

Result: a root-readable **847 KiB** encrypted archive with a verified SHA-256 sidecar. GPG reported AES256.CFB encrypted data and one passphrase. Every specified member check passed. This is verified archive creation/readability, not an actual host rebuild or a full disk image. The SQLite backup is consistent on its own, but the wider host files were collected live, not an atomic system snapshot.

Keep the passphrase in an independent secure password manager. Never publish the archive, an unencrypted copy, secrets, or configuration dump in this repository. Create an updated encrypted archive after material changes; no unattended host-config backup was installed in this session.

## Independent recovery copy

The encrypted host archive and its checksum were transferred over SSH/SCP to the physical Windows administrative PC, in a local user-profile recovery directory. PowerShell `Get-FileHash -Algorithm SHA256` matched the source checksum.

The destination had sufficient available capacity. To make encryption independent of the destination's disk settings, the ordinary `.vma.zst` archives were not copied in plaintext. I packaged the six January 1 archives into a separate AES-256 encrypted tar bundle on the Proxmox HDD:

- Explicitly selected only the six archives from the successful manual backup run, calculated individual SHA-256 hashes and included their manifest inside the encrypted tar. Avoided recompressing already-compressed VM archives.
- The first export failed when the GPG passphrase prompt timed out after the lengthy checksum stage. The partial export was cleaned up, and all 12 existing VM backup filenames and sizes remained present. Retried with a locally entered and confirmed hidden passphrase before the long operations, a small encryption/decryption probe, and GPG loopback mode reading the passphrase from a file descriptor. The passphrase was held temporarily in process memory, not deliberately persisted or supplied as a command-line value.
- The second export passed the probe and full bundle decryption/tar member checks for all six VM archives and the checksum manifest. The encrypted bundle was roughly 79.3 GiB; a separate SHA-256 sidecar was generated.
- SCP transferred the encrypted bundle to the same Windows recovery directory in 12m 02s, reporting 112.5 MB/s. The checksum sidecar was also transferred. Windows calculated the archive hash independently and comparison returned `True`.

Both encrypted packages now have a verified byte-identical copy on a different physical computer. This mitigates loss of the Proxmox server or its disks, but both computers remain at the same site and the Windows copy is online. The copied bundle has not been independently extracted and used to restore a VM; the per-VM checksum manifest is intended for such a future protected recovery environment. Keep the archive encrypted on the Windows disk, retain the passphrases securely and separately, and refresh the copy periodically and after major changes. The original Proxmox-managed VM archives are not part of export cleanup.

## Remaining work

- [x] Inventory VM backups and storage.
- [x] Verify isolated WS01 restore including historical telemetry.
- [x] Remove temporary guest safely.
- [x] Schedule VM backups and successfully run the configured job manually.
- [x] Test Discord delivery and verify backup-error routing configuration.
- [x] Create and verify encrypted host-configuration archive.
- [ ] Verify the first **unattended** scheduled backup, then monitor periodic execution, free space and backup freshness from an independent system.
- [x] Establish and checksum-verify encrypted copies of the host configuration and a complete six-VM backup set on a separate physical computer.
- [ ] Establish an offline/off-site copy and a recurring independent-copy refresh process; confirm recovery-key availability and test recovery from that copy.
- [ ] Verify failure-event routing safely and test application-consistent recovery of other guests, especially DC01, Wazuh and Splunk.
- [ ] Practice complete host recovery on spare or isolated hardware; automate encrypted configuration backups using an independently held decryption key when appropriate.

**H5 status: partially remediated.** Recoverability of the tested older workstation backup, current manual job completion, host-archive readability, and independent encrypted copy integrity are demonstrated. Physical-host loss risk is materially reduced, but the two computers share a site and the independent copy is online and manual. No full-workload RTO, demonstrated unattended RPO, or actual restore from the independent copy is claimed.

## References

- [Proxmox VE backup and restore](https://pve.proxmox.com/pve-docs/chapter-vzdump.html)
- [Proxmox VE cluster filesystem and recovery](https://pve.proxmox.com/pve-docs/chapter-pmxcfs.html)
- [Proxmox notifications](https://pve.proxmox.com/pve-docs/chapter-notifications.html)
- [Python SQLite backup API](https://docs.python.org/3/library/sqlite3.html#sqlite3.Connection.backup)
