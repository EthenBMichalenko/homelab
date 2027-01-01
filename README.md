# Cybersecurity Homelab

A virtualized corporate network that I build, secure, monitor, attack, and document, end to end. The goal is hands-on experience across the full security lifecycle: infrastructure, identity, detection, hardening, offensive testing, and governance.

Every phase is defined in code where possible and comes with a written report in [`writeups/`](writeups/).

> **Status (Jan 1, 2027):** Core lab is up. Proxmox, isolated lab network behind OPNsense, Active Directory domain, and two SIEMs: Wazuh for real-time detection and Splunk for SPL investigation, both receiving Windows Security and Sysmon logs from a domain controller and a workstation. Suricata IDS watches all traffic inside the lab and sends its alerts to both SIEMs. OpenVAS runs vulnerability scans, with the first scan-fix-rescan cycle done on the domain controller. The lab has passed a full host reboot test, after two fixes, and admin access is limited to specific services. Both SIEMs alert when a machine stops sending logs, key Wazuh alerts go to Discord, and an outside service warns me if the whole lab goes down. Scan correlation now preserves independent source alerts while the Discord integration limits repeated notifications per source, verified end to end. An isolated WS01 backup restoration recovered Windows and historical logs; the new nightly backup job passed a manual run for all six permanent VMs, and an encrypted host-configuration archive passed verification. Checksum-verified encrypted copies of both the host configuration and all six VM backups now exist on a separate physical computer. Offline/off-site protection and unattended execution verification remain open. See the [build logs](#writeups).

---

## Architecture

The lab runs on a dedicated Proxmox host. All lab traffic stays on internal virtual networks, routed and filtered by an OPNsense firewall, so nothing in the lab touches my home network directly.

```mermaid
flowchart TB
    internet((Internet)) --- wan[Home router]
    wan --- fw[OPNsense firewall]

    subgraph host[Proxmox host]
        fw --- mgmt[Management zone<br/>10.10.10.0/24]
        fw --- corp[Corporate zone<br/>10.10.20.0/24]
        fw --- sec[Security zone<br/>10.10.30.0/24]
        fw --- atk[Attack zone<br/>10.10.99.0/24]

        corp --- dc[Domain controller<br/>Windows Server]
        corp --- ws1[Workstation 1<br/>Windows 11]
        corp --- ws2[Workstation 2<br/>Windows 11]
        sec --- siem[Wazuh SIEM]
        atk --- kali[Kali Linux]
    end
```

*The diagram above is the target design. The lab currently runs as a single isolated segment, shown below; splitting it into separate zones comes later.*

**As built (December 2026):**

```mermaid
flowchart TB
    internet((Internet)) --- wan[Home router]
    wan --- fw[OPNsense firewall<br/>WAN: home network]

    subgraph host[Proxmox host]
        fw --- lab[Lab network vmbr1<br/>10.10.10.0/24, isolated bridge]
        lab --- dc[DC01: Windows Server 2025<br/>AD DS + DNS, 10.10.10.5]
        lab --- ws[WS01: Windows 11<br/>domain-joined]
        lab --- siem[Wazuh SIEM<br/>10.10.10.10]
        lab --- splunk[Splunk Enterprise<br/>10.10.10.20]
        lab --- kali[Kali Linux attacker<br/>10.10.10.86]
        ids[Suricata IDS on host<br/>watches vmbr1] -.-> lab
    end
```

- The lab can reach the internet but is blocked from the home network by a logged firewall rule.
- Only one admin PC on the home network can reach the firewall GUI and the lab, and only on the ports each service needs.
- The Proxmox host has no address on the lab network. Suricata's alerts reach the SIEMs through OPNsense, allowed only to the agent and forwarder ports.

## Hardware

| Component | Spec |
|---|---|
| CPU | AMD Threadripper 1950X (16 cores / 32 threads) |
| Motherboard | ASUS PRIME X399-A |
| RAM | 32 GB DDR4, quad-channel |
| VM storage | NVMe SSD |
| Bulk storage | 4 TB HDD (ISOs, backups) |
| Hypervisor | Proxmox VE |

## Roadmap

- [x] **Phase 0: Plan.** Lab design, network diagram, repository setup
- [ ] **Phase 1: Foundation.** Proxmox host ✅ · isolated VM restore test and recurring backups ✅ · independent encrypted recovery copy ✅ · offline/off-site protection and unattended backup verification *(to do)* · infrastructure as code with Terraform and Ansible *(to do)*
- [ ] **Phase 2: Network.** OPNsense firewall with an isolated lab segment ✅ · Suricata IDS on the lab bridge ✅ · segmented zones *(to do)*
- [ ] **Phase 3: Identity.** Active Directory domain and a Windows 11 client ✅ · Group Policy, Entra ID with MFA *(to do)*
- [ ] **Phase 4: Detection.** Wazuh SIEM with Sysmon on Windows ✅ · Splunk with Universal Forwarders ✅ · Suricata alerts in both SIEMs ✅ · Microsoft Defender alerts from DC01 in both SIEMs ✅ · Silent-host alerts in both SIEMs ✅ · Custom network scan detection, tested with a live scan ✅ · Per-source scan notification deduplication with regression testing ✅ · Linux and firewall logs *(to do)*
- [ ] **Phase 5: Hardening.** Account lockout policy ✅ · Vulnerability scans, patching and TLS fix on DC01 ✅ · CIS Benchmarks and the remaining hosts *(to do)*
- [ ] **Phase 6: Attack.** Kali recon scan and detection test ✅ · Atomic Red Team simulations mapped to MITRE ATT&CK, with a detection coverage report *(to do)*
- [ ] **Phase 7: Governance.** [Vulnerability exceptions](policies/vulnerability-exceptions.md) ✅ · Security policies, risk assessment, incident response plan, tabletop exercise
- [ ] **Phase 8: Extras.** A cloud security component and a Python security tool

## Repository layout

```
homelab/
├── README.md          Project overview (this file)
├── diagrams/          Network and architecture diagrams
├── infrastructure/    Terraform and Ansible code
├── detections/        Versioned detection rules
├── monitoring/        Notification integrations and tests
├── writeups/          Build logs and test evidence
└── policies/          Phase 7 governance documents
```

## Writeups

| Phase | Report |
|---|---|
| 1–4. Foundation, network, identity, first detections | [Build log, Dec 12–14, 2026](writeups/01-foundation-network-identity.md) |
| 4. Detection | [First detection test: failed logons and account creation, Dec 14, 2026](writeups/02-detection-test-auth-failures.md) |
| 5. Hardening | [First fix: account lockout policy, with before/after retest, Dec 15, 2026](writeups/03-hardening-account-lockout.md) |
| 4. Detection | [Splunk as a second SIEM: forwarders, SPL checks of earlier tests, Dec 16–17, 2026](writeups/04-splunk-second-siem.md) |
| 6. Attack | [Scanning my own lab: what nobody saw (east-west visibility gap), Dec 19, 2026](writeups/05-recon-scan-detection-gap.md) |
| 2, 4. Network, detection | [Suricata IDS on the lab bridge, feeding both SIEMs; feedback-loop fix and first triage, Dec 21–22, 2026](writeups/06-suricata-network-ids.md) |
| 4, 5. Detection, hardening | [The vulnerability scan that missed 11 months of patches: OpenVAS vs. Wazuh, Dec 23–25, 2026](writeups/07-vulnerability-scan-false-negative.md) |
| 1, 2, 4. Foundation, network, detection | [The reboot test, a clock five hours fast, and a tighter firewall, Dec 26–27, 2026](writeups/08-reboot-test-firewall-cleanup.md) |
| 4. Detection | [Alerting on silence: catching machines that stop sending logs, Dec 28–30, 2026](writeups/09-silent-host-alerts.md) |
| 4, 5. Detection, hardening | [The rescan, and catching my own scanner, Dec 30–31, 2026](writeups/10-rescan-scan-detection.md) |
| 4. Detection | [One scanner should not silence another: scan alert regression testing, Jan 1, 2027](writeups/11-scan-alert-regression.md) |
| 1, 7. Foundation, governance | [Proving the backup can restore: disaster recovery validation, Jan 1, 2027](writeups/12-disaster-recovery.md) |

## Skills demonstrated

Virtualization (Proxmox) · Backup and disaster recovery · Infrastructure as code (Terraform, Ansible) · Network segmentation and firewalls (OPNsense, VLANs) · Intrusion detection (Suricata) · Active Directory and Group Policy · SIEM and log analysis (Wazuh, Splunk/SPL, Sysmon) · Detection engineering · Vulnerability management (OpenVAS) · Adversary simulation (MITRE ATT&CK) · Security governance (NIST CSF)

---

*This is a personal lab built for learning. All offensive testing is performed only against systems I own, inside an isolated network.*
