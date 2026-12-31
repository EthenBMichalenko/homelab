# Build log 8: The reboot test, a clock five hours fast, and a tighter firewall

**Dates:** December 26–27, 2026
**Goal:** Back up and patch the Proxmox host, reboot everything, and prove the lab comes back on its own. Then replace the "allow everything" admin firewall rule with one rule per service.

**Short version:** the network and both SIEMs came back after the reboot, but two problems were easy to miss. The host's Wazuh agent never started, and the domain controller's clock was 5 hours fast, so its logs looked like they had stopped. They were arriving the whole time, stamped with a time in the future.

All times are Eastern unless noted.

## Before the reboot

| Step | Result |
|---|---|
| Back up all six VMs to the bulk HDD | Finished without errors in about 14 minutes |
| Archive the host's configuration | Stored on the HDD only. It contains passwords and keys, so it never goes in this repo |
| Set VMs to start at boot | OPNsense first, then DC01, Wazuh and Splunk. Kali and WS01 stay manual |
| Update the host | Rebooted into kernel 7.0.14-36-pve |

The backups finished cleanly, but I haven't tested a restore yet.

## Reboot test results

| Check | Result |
|---|---|
| Host route to the lab, `vmbr1` | Pass |
| Offloads off on every VM tap (the timer from [build log 7](07-vulnerability-scan-false-negative.md)) | Pass |
| Offloads off inside the Splunk VM | Pass |
| Ports 1514, 1515 and 9997 reachable from the host | Pass |
| Suricata and the Splunk forwarder running on the host | Pass |
| **Wazuh agent running on the host** | **Fail** |
| nmap scan from Kali alerts in Splunk and Wazuh | Pass, after the agent fix |
| Truncated-packet alerts over 3 hours | Pass (0) |
| **DC01 logs arriving with the correct time** | **Fail** |

## Problem 1: the Wazuh agent didn't start

The agent on the Proxmox host was installed and had been working, but its service was **disabled**, so nothing started it at boot. This agent also carries Suricata's alerts to Wazuh.

- **Fix:** enabled and started the service. It reconnected at 12:11.
- **Impact:** Wazuh had no data from the host from about 10:31 to 12:11, roughly **1 hour 40 minutes**. Splunk has its own forwarder, which did start.

"Running" and "enabled" are different things. A service can work for weeks and still be gone after the next reboot.

## Problem 2: DC01's logs seemed to stop

In Splunk, DC01's events ended at 10:31, the time of the reboot. My first theory was that its forwarder had failed.

| Theory | Test | Result |
|---|---|---|
| The forwarder stopped | Checked the service on DC01 | **Wrong.** It was running |
| **The clock is wrong** | Compared DC01's clock with real time | **Confirmed.** 5 hours fast |

**Cause:** the VM is set to a Linux OS type in Proxmox (`ostype: l26`), so Proxmox gives it a hardware clock in UTC. Windows expects that clock to be in local time. It read the UTC time as Eastern, which is 5 hours ahead in winter.

**Why the logs disappeared:** Splunk stores two times for each event.

| Field | Meaning |
|---|---|
| `_time` | When the event says it happened |
| `_indextime` | When Splunk received it |

The events had a `_time` 5 hours in the future, so a "last 24 hours" search, which ends at *now*, left them out. Searching into the future and checking `_indextime` finds them:

```spl
index=* host=DC01 earliest=now latest=+1d
| stats count max(_indextime) as last_arrived
| convert ctime(last_arrived)
```

**3,006 events** had arrived with future times.

**Fix:**
1. On DC01, sync time from public NTP servers with `w32tm`.
2. On the host, `qm set 102 --localtime 1`, so the hardware clock is in local time. I left the OS type alone, because changing it could change the VM's virtual hardware.

**Check:** I shut DC01 down completely and started it again. No new future-stamped events arrived, and an hour later its logs were still coming in with the correct time.

**Why it matters:**
- Kerberos allows only 5 minutes of clock difference by default, and DC01 is the domain's time source.
- The 3,006 events are still stamped wrong. **Any DC01 timeline for December 26 between about 10:31 and 12:29 needs 5 hours subtracted.**

## Firewall cleanup

[Build log 6](06-suricata-network-ids.md) found two problems in the OPNsense rules:

- **"Admin access from my PC to lab"** allowed my PC to reach every lab host on every TCP port.
- **The Kali SSH rule was backwards.** Port 22 was set as the *source* port, so the rule never matched. Nobody noticed because the broad rule let SSH through.

### Changes

1. Reserved fixed DHCP addresses for Kali and WS01, so rules can't end up pointing at the wrong machine.
2. Fixed the Kali rule: source port any, destination port 22.
3. Added rules for the services that had none.
4. Disabled the broad rule.

| From | To | Ports |
|---|---|---|
| Admin PC | OPNsense | 443 |
| Admin PC | Wazuh | 22, 443 |
| Admin PC | Splunk | 22, 8000 |
| Admin PC | Kali | 22 |
| Admin PC | DC01, WS01 | 3389 |
| Proxmox host | Wazuh | 1514, 1515 |
| Proxmox host | Splunk | 9997 |

### Test

I ran the same PowerShell port test from my PC before and after. It included two ports that *should* become blocked.

| Service | Before | After | Expected |
|---|---|---|---|
| Wazuh SSH (22) | Open | Open | Open |
| Wazuh web (443) | Open | Open | Open |
| Splunk SSH (22) | Open | Open | Open |
| Splunk web (8000) | Open | Open | Open |
| Kali SSH (22) | Open | Open | Open |
| DC01 RDP (3389) | Open | Open | Open |
| **DC01 SMB (445)** | Open | **No answer** | Blocked |
| **Splunk management (8089)** | Open | **No answer** | Blocked |

The "before" run matters. Without it, "no answer" could just mean the service was down.

WS01's RDP rule is untested because that VM was off.

## Findings

1. **"No results" doesn't mean "no events."** The events can be there with the wrong time. Check `_indextime` before deciding a source is down.
2. **Reboot on purpose.** Both failures were already waiting. A planned reboot found them while I was looking.
3. **A broad rule hides broken ones.** The Kali rule looked fine only because another rule was doing its job.
4. **Test what should fail, too.** Checking only the allowed ports would have passed with the broad rule still on.
5. **Silence needs an alert.** Neither SIEM told me that a source had gone quiet. I only found out by checking.

## Follow-ups

- [x] (Done Dec 28, [build log 9](09-silent-host-alerts.md)) Alert when a host stops sending logs, and when events arrive with future times.
- [ ] Test WS01's RDP rule, then delete the disabled broad rule.
- [ ] Restore one VM from backup to prove the backups work.
- [ ] Check the clock on WS01, which was off during this test.
