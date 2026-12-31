# Build log 6: Network IDS on the lab bridge, feeding both SIEMs

**Dates:** December 21–22, 2026
**Goal:** Close the east-west visibility gap from [build log 5](05-recon-scan-detection-gap.md). Put a network IDS where it can see traffic *inside* the lab, then get its alerts into Wazuh and Splunk without weakening the network design.

**ATT&CK mapping:**
- T1046 Network Service Discovery (partially tested, see Results)

## Design

- **Suricata runs on the Proxmox host**, capturing with AF-PACKET on the lab bridge `vmbr1`. Every frame between lab VMs crosses that bridge, so the sensor sees east-west traffic that OPNsense never routes.
- **Rules:** Emerging Threats Open via `suricata-update`, **53,734 rules**.
- **Variables:** `HOME_NET` = `10.10.10.0/24`, `EXTERNAL_NET` = `any`.
- **Output:** the standard `eve.json` plus a second EVE output, `alerts.json`, containing **alerts only**. The SIEMs get the signal without the flow and DNS volume.
- **The hypervisor stays outside the lab.** The host is not given an address on `vmbr1`. Instead it reaches the SIEMs the same way any outside system would: through OPNsense, with least-privilege rules (see below).

```mermaid
flowchart LR
    vms[Lab VMs on vmbr1] -- captured by AF-PACKET --> suri[Suricata on Proxmox host]
    suri --> alerts[alerts.json]
    alerts --> wa[Wazuh agent 'pve']
    alerts --> uf[Splunk UF]
    wa -- "1514/1515 via OPNsense" --> wazuh[Wazuh 10.10.10.10]
    uf -- "9997 via OPNsense" --> splunk[Splunk 10.10.10.20]
```

## Day 1 (Dec 21): getting Suricata to see anything

Four problems, each found by checking a specific piece of evidence rather than guessing.

| # | Symptom | Evidence | Cause | Fix |
|---|---|---|---|---|
| 1 | Suricata crash-looped on start | `journalctl -u suricata` | The default config still listed `interface: eth0`. Proxmox names the NIC `nic0`; there is no `eth0` | Deleted the stray interface entry, leaving only `vmbr1` |
| 2 | Standard test (`curl testmynids.org`) produced no alert | The response was a parking page | The test domain no longer serves its test content | Switched to an in-lab test: nmap against Splunk's web port |
| 3 | A hand-made curl with an "nmap" User-Agent produced no alert | Rule 2009358 text: the match uses `startswith` on the exact nmap UA string | The typed UA didn't start with the exact bytes the rule expects | Ran real nmap (`nmap --script http-title -p 8000 10.10.10.20`). **2009358** and **2024364** fired |
| 4 | Hundreds of "SURICATA AF-PACKET / IPv4 truncated packet" alerts | `fast.log` | Bridge offloads (GRO/GSO/TSO) merge packets into frames larger than the capture expects | `ethtool -K vmbr1 gro off gso off tso off lro off`, persisted with a `post-up` line in `/etc/network/interfaces` |

**Lesson from #3:** a failed detection test can be a failed *test*. Reading the rule showed what it actually matches, and the real tool triggered it on the first try.

## Day 2 (Dec 22): alerts into both SIEMs

### Capacity check first

`free -h` on the host: **26 GB used, 5.1 GB available, 1.5 GB in swap** out of 32 GB. Running Suricata plus two SIEM agents on top of that needed headroom, so the plan was to keep WS01 shut down during the session, and Kali was set to **2 GB RAM**. (Correction, Dec 23: that change was never applied, because Kali wasn't fully shut down. It kept running at 4 GB.) Memory is the lab's real constraint, not CPU.

### Routing the host to the SIEMs through the firewall

- Host route: `10.10.10.0/24 via 192.168.50.233` (OPNsense WAN), with a `post-up` line planned under `vmbr0` (still to be confirmed after a reboot).
- First port test: all three ports timed out. OPNsense **Live View** showed `192.168.50.144 → 10.10.10.10:1514/1515` and `→ 10.10.10.20:9997` blocked by **Default deny**. The firewall was working as designed.
- Fix: two port aliases and two narrow WAN pass rules.

| Alias | Ports | Purpose |
|---|---|---|
| `WAZUH_AGENT_PORTS` | 1514, 1515 | Wazuh agent events and enrollment |
| `SPLUNK_FWD_PORT` | 9997 | Splunk Universal Forwarder |

| Source | Destination | Port |
|---|---|---|
| 192.168.50.144 (Proxmox host) | 10.10.10.10 | `WAZUH_AGENT_PORTS` |
| 192.168.50.144 (Proxmox host) | 10.10.10.20 | `SPLUNK_FWD_PORT` |

Retest: all three ports open, from that one host to those exact services only.

### Wazuh agent on the host

- Install hit two small problems: the documented command uses `sudo` (not installed on Proxmox; already root), and `dpkg` stopped on a missing dependency (`lsb-release`). `apt-get -f install` resolved it.
- Agent `pve` reads `alerts.json` as a JSON `<localfile>`.
- Wazuh's built-in Suricata decoder labels the alerts as **rule 86601**.

### The feedback loop

Seconds after the agent started, Wazuh showed **178 truncated-packet alerts in about a minute**, and the count was climbing.

**Cause:** the agent's own traffic to Wazuh crosses `vmbr1` (host → OPNsense → Wazuh). Suricata saw those packets, flagged them as truncated, and the agent shipped *those* alerts to Wazuh, which generated more traffic. **The monitoring was monitoring itself.**

**Investigation:** the bridge offloads were still off (`ethtool -k vmbr1`), so the oversized frames were coming from somewhere else. Decoding the raw packet bytes in each alert identified the senders one at a time:

| Raw bytes | Meaning |
|---|---|
| `45 00` / `27 8E` | IPv4, total length **10,126 bytes** (far over the 1,500 MTU) |
| `80` | TTL 128: Windows |
| `0A 0A 0A 05` | Source **10.10.10.5 (DC01)** |

| Step | Source of oversized frames | Fix | Truncated alerts |
|---|---|---|---|
| Start | Agent traffic plus every VM | — | Hundreds per minute |
| 1 | VM tap interfaces (`tap100i1`, `tap101i0`, `tap102i0`, `tap104i0`, `tap106i0`) | `ethtool -K` on each tap | 2 per minute |
| 2 | DC01 (TTL 128, 10,126-byte packet) | `Disable-NetAdapterLso` inside Windows | Still 2 per minute, new source |
| 3 | Wazuh VM (TTL 64, source `0A 0A 0A 0A`, 9,255 bytes) | `ethtool -K ens18 tso off gso off gro off` inside the VM, same on Splunk | **0 in 2 minutes** |

**Key point:** offloading can happen at three layers (the bridge, the host side of each VM's virtual NIC, and the guest's own driver). Fixing one layer only moved the problem to the next.

### Making it survive reboots

Configured, but **not yet tested with a reboot**. The service was confirmed running on the Wazuh VM; the Splunk VM still needs the same check.

| Where | Mechanism |
|---|---|
| Bridge `vmbr1` | `post-up ethtool …` in `/etc/network/interfaces` |
| VM tap interfaces (recreated at every VM start) | Proxmox hookscript `local:snippets/offload-off.sh`, run at `post-start`, attached to every VM |
| Wazuh and Splunk VMs (Linux) | systemd one-shot `offload-off.service`, enabled at boot |
| DC01 (Windows) | `Disable-NetAdapterLso` setting persists in the driver |
| WS01 | **Pending**: run `Disable-NetAdapterLso` at next boot |

### Splunk Universal Forwarder on the host

- New index `suricata`; input `[monitor:///var/log/suricata/alerts.json]` with `sourcetype = _json` for automatic field extraction.
- Forwarder runs as the unprivileged `splunkfwd` user under systemd, **not as root**. It gets read access to the alert file only, through ACLs, including a default ACL so a rotated `alerts.json` stays readable.
- Result: **776 historical alerts** indexed.

## Results: the build log 5 gap, revisited

**This is not a like-for-like retest.** Build log 5 ran host discovery, a SYN/version scan and a UDP scan against DC01. The test here was one nmap web script (`http-title`) against Splunk on port 8000, which matches on nmap's User-Agent. It proves the pipeline works end to end. It does not prove that a plain SYN scan would be detected.

| Sensor | Build log 5 (Dec 19) | Now |
|---|---|---|
| OPNsense | Nothing (east-west traffic never routed) | Unchanged; expected until VLAN segmentation |
| Suricata | Not deployed | **ET SCAN 2009358 and 2024364** on nmap from Kali |
| Wazuh | No alert | **Rule 86601** alerts from agent `pve` |
| Splunk | 1 Sysmon event | **`index=suricata`** shows the same nmap script alerts, by signature, source and destination |

## First triage: what else Suricata found

```
index=suricata | stats count by alert.signature, src_ip, dest_ip
```

| Alert | Source → Destination | Count | Verdict |
|---|---|---|---|
| ET SCAN Nmap Scripting Engine User-Agent | Kali → Splunk | 9 | True positive (my tests) |
| ET SCAN Possible Nmap User-Agent | Kali → Splunk | 9 | True positive (my tests) |
| ET WEB_SPECIFIC_APPS Splunk Info Disclosure (CVE-2018-11409) | Admin PC → Splunk | 20 | **False positive**: normal Splunk web UI browsing hits the REST path the rule watches |
| ET INFO RDP Response To External Host | DC01 → Admin PC | 8 | Expected: my RDP sessions. "External" only because `HOME_NET` is the lab subnet |
| ET INFO Microsoft Connection Test | DC01 → internet | 1 | Benign: Windows connectivity check |
| SURICATA STREAM reassembly overlap | Admin PC → Splunk | 1 | Low; no action |
| **ET HUNTING Dotted Quad Host MZ Response** + **ET INFO Packed Executable Download** | **89.106.20.204 → DC01** | 1 each | **Investigated (below)** |

### Investigation: DC01 downloaded an executable from a bare IP

**Network evidence (Suricata, via Splunk):**
- URL: `/d/msdownload/update/software/defu/2026/12/am_delta_patch_1.467.110.0_<hash>.exe?cacheHostOrigin=3.au.download.windowsupdate.com`
- User-Agent: `Microsoft-Delivery-Optimization/10.1`
- Time: 17:40 UTC (12:40 ET), right after the network change on DC01 (LSO disabled)

**Why it wasn't closed on network evidence alone:**
- The IP is not Microsoft's. whois and ASN lookup show **AS215724 (Edgevana, a hosting provider)**, with the end-user organization name unpublished.
- The URL and User-Agent are chosen by the client and are trivial to fake.

**Endpoint evidence (DC01):**
- `Get-MpComputerStatus`: signature version **1.467.110.0**.
- Defender Operational log, **Event ID 2000**: delta update 1.467.95.0 → **1.467.110.0**, run as `NT AUTHORITY\SYSTEM`.
- The version in the URL matches the version Defender itself reports installing.

**Sysmon:** `index=sysmon 89.106.20.204` returned **nothing**. Delivery Optimization runs inside `svchost.exe`, which the Sysmon configuration filters out.

**Verdict: benign.** A Defender signature delta delivered through a third-party cache node.
**Open item:** Defender installed 1.467.110.0 on Dec 21, but the download was seen on Dec 22. Most likely Delivery Optimization re-fetched or cached the file after the network change. Check with `Get-DeliveryOptimizationStatus`.

**Why this matters:** in build log 5, the endpoint saw something the network missed. Here, the network sensor saw something the endpoint missed. Neither sensor alone covers the lab.

## Findings

1. **The lab now has an east-west sensor.** An nmap script scan between two lab VMs alerts in both SIEMs. Coverage of SYN, version and UDP scans is unproven until the build log 5 scan is repeated.
2. **A sensor can monitor itself into a flood.** Shipping alerts across the network being watched created a feedback loop. Fixing it at the source (oversized frames) was preferred over suppressing the decoder alerts, because suppression would also hide real packet loss.
3. **Wazuh scores every Suricata alert at level 3.** A real scan looks the same as a connectivity check. Custom rules are needed (below).
4. **Firewall rule audit (found while adding the new rules):**
   - The rule "Admin access from my PC to lab" allows the admin PC to **every lab host on every port**. It makes the narrower per-service rules redundant, and a compromised admin PC would have unrestricted lab access.
   - The Kali SSH rule has its ports reversed (**source** port 22 instead of destination port 22), so it never matches. SSH works only because of the broad rule above.

## Follow-ups

- [x] Tighten admin access (done Dec 27, [build log 8](08-reboot-test-firewall-cleanup.md); WS01 RDP not tested yet), in this order: (1) fix the Kali SSH rule's ports, (2) add per-service rules (Wazuh 443, Splunk 8000, SSH to Wazuh/Splunk, RDP to DC01/WS01), (3) disable the broad admin rule, (4) retest each service.
- [x] Reboot test (done Dec 26, [build log 8](08-reboot-test-firewall-cleanup.md)): confirm offloads stay off, the host route returns, and both SIEMs still receive alerts.
- [x] (Done Dec 30, [build log 10](10-rescan-scan-detection.md)) Wazuh custom rule: raise `ET SCAN` Suricata alerts above level 3.
- [ ] Tune the CVE-2018-11409 false positive for the admin PC → Splunk web UI.
- [ ] Re-run the full build log 5 scan (`-sn`, `-sS -sV -O`, UDP) against DC01 and record which signatures fire.
- [ ] Disable LSO on WS01 at next boot.
- [ ] Confirm the Delivery Optimization re-download with `Get-DeliveryOptimizationStatus`.
- [ ] Review the Sysmon config's `svchost.exe` network exclusions; decide whether Delivery Optimization connections should be logged.
