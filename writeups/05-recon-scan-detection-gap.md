# Build log 5: Scanning my own lab, and what nobody saw

**Date:** December 19, 2026
**Goal:** Add an attacker machine, run the reconnaissance an intruder would run, then check which defenses noticed. Predict the outcome first and score the prediction honestly.

**ATT&CK mapping:**
- T1046 Network Service Discovery
- T1018 Remote System Discovery

## Setup

- **Kali Linux** imported from the official prebuilt QEMU image into Proxmox: 2 vCPU, 4 GB RAM, on the isolated lab bridge `vmbr1`. The default password was changed right away.
- Kali got **10.10.10.86** by DHCP. The lease didn't appear under Kea; checking showed this OPNsense version hands out leases through **Dnsmasq**, and the lease listed `kali` with a Proxmox MAC address (`BC:24:11`, "Proxmox Server Solutions GmbH"). An unexplained address got accounted for before testing, which is asset inventory in practice.

## Prediction (written before scanning)

| Tool | Prediction |
|---|---|
| OPNsense | Will see the scan |
| Wazuh | Won't alert |
| Splunk | Won't have anything |

## Scans (09:13–09:17 EST)

```bash
nmap -sn 10.10.10.0/24                     # host discovery
sudo nmap -sS -sV -O 10.10.10.5            # DC01: TCP services, versions, OS
sudo nmap -sU -p 53,123,161 10.10.10.5     # DC01: UDP services
ping -c 2 10.10.10.5; ping -c 2 10.10.10.20
```

### What the attacker learned

**Host discovery:** 6 hosts. All of them matched the known inventory, so there were no rogue devices.

| IP | Host |
|---|---|
| .1 | OPNsense |
| .5 | DC01 |
| .10 | Wazuh |
| .20 | Splunk |
| .86 | Kali (the scanner) |
| .241 | WS01 |

**DC01 (TCP):** 13 open ports, 987 filtered (dropped by Windows Firewall).
- 53 DNS, 88 Kerberos, 135 RPC, 139 NetBIOS, 389/636/3268/3269 LDAP and Global Catalog (domain `lab.local` read from LDAP), 445 SMB, 464 kpasswd, 593 RPC over HTTP, **3389 RDP**, **5985 WinRM**.
- That's an unmistakable domain controller fingerprint.
- OS guess: Windows Server 2022 (96%). nmap flagged the guess as unreliable because the firewall left no *closed* port to compare against.
- Attack surface worth noting: **RDP (3389)** and **WinRM (5985)** are both remote-administration services that attackers use to move between machines.

**DC01 (UDP):**
- 53/udp and 123/udp open.
- 161/udp (SNMP) `open|filtered`. UDP gives no answer either way, so nmap can't tell "open" from "dropped". SNMP is very likely not running.

**TTL fingerprinting:** DC01 replied with TTL **128** (Windows default), Splunk with **64** (Linux default).

## Results

| Tool | Predicted | Actual |
|---|---|---|
| **OPNsense** | Sees it | **Nothing.** The only entry for 10.10.10.86 was OPNsense's own ICMP check at 09:07, part of handing out the DHCP lease, six minutes before the scan |
| **Wazuh** | No alert | **No alert.** Only routine DC01 logon and logoff events (60106/60137) |
| **Splunk** | Nothing | **One event**: Sysmon Event ID 3 on DC01 |

The single Splunk event:

```
EventID 3 (Network connection)   RuleName: RDP
SourceIp 10.10.10.86  ->  DestinationIp 10.10.10.5 : 3389 (ms-wbt-server)
Initiated: false (inbound)        Image: C:\Windows\System32\svchost.exe
```

## Analysis

**1. The firewall can't see traffic it doesn't route.**
- Kali and DC01 sit on the same subnet, so their traffic is switched across the Proxmox bridge and never reaches OPNsense.
- The firewall sees **north-south** traffic (between networks) but not **east-west** traffic (inside one network).
- This was the wrong prediction, and the most important lesson: once an attacker is inside a flat network, the perimeter firewall is blind to them.

**2. Why exactly one probe out of about 1,000 left a trace.**
- A SYN scan never completes a TCP connection, so it leaves nothing for host logging to record.
- The `-sV` version check *does* complete connections, to read service banners.
- The Sysmon configuration (SwiftOnSecurity) only logs inbound connections on a short list of ports, and RDP is one of them. So the RDP banner grab was the only probe recorded.

**3. Splunk had it; Wazuh didn't show it.**
- Wazuh received the same Sysmon event, but no rule raised it to an alert, and the Wazuh search only covers alerts.
- Splunk indexes every event.
- This is the second time the two-SIEM setup has caught a difference like this (see [build log 3](03-hardening-account-lockout.md)).

## Finding: almost no east-west visibility

An internal attacker can map the whole lab, every host and every service on the domain controller, and leave one low-level event in one tool.

### Fix options (planned)

| Fix | What it closes | Effort |
|---|---|---|
| Segment the lab into VLANs (servers / workstations / attacker), so inter-segment traffic must cross OPNsense | Puts the firewall in the path; firewall logs become a detection source | Medium (already roadmap Phase 2) |
| Network IDS on the lab bridge (Suricata or Zeek), with logs to Splunk | Sees all east-west traffic, including SYN scans | Medium |
| Wazuh custom rule for Sysmon EID 3 inbound connections to admin ports from unexpected sources | Raises the one trace that did exist to an alert | Small |
| Windows Firewall logging of dropped packets, forwarded to Splunk | Records the 987 filtered probes on the host itself | Small, but high volume |

## Other follow-ups

- [ ] Give WS01 a static DHCP mapping. It currently has a dynamic lease, which would break IP-based searches if it changed.
- [ ] Decide whether DC01 needs WinRM (5985) reachable from the whole subnet, or only from admin hosts.
- [ ] Re-run this exact test after each fix and compare (detection regression testing).
