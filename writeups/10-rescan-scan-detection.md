# Build log 10: The rescan, and catching my own scanner

**Dates:** December 30–31, 2026
**Goal:** Rescan DC01 to prove the fixes from [build log 7](07-vulnerability-scan-false-negative.md) worked, and use the scan as live traffic to build and test new detections.

**Short version:** the TLS finding is gone. The rescan also answered an open question: Microsoft Defender really is what makes the scanner's checks time out. And the scan that once meant tens of thousands of alerts now sends one message to my phone.

All times are Eastern, 24-hour.

## Before and after

I ran the same credentialed OpenVAS task and didn't update its feed first, so the two scans could be compared.

| Finding | CVSS | Dec 25 | Dec 30 | Status |
|---|---|---|---|---|
| IExpress search path | 7.8 | Found | Found | [Accepted](../policies/vulnerability-exceptions.md) |
| HID over USB | 6.9 | Found | Found | [Accepted](../policies/vulnerability-exceptions.md) |
| RPC enumeration, port 135 | 5.0 | Found | Found | [Accepted](../policies/vulnerability-exceptions.md) |
| **TLS 1.0/1.1 on RDP** | 4.3 | Found | **Gone** | **Fixed.** nmap agrees |
| Snipping Tool | 3.3 | Found | Found | False positive |
| Checks that errored | | 26 | 26 | Explained below |

## Is Defender causing the timeouts?

In build log 7, I confirmed that Defender blocked the scanner's remote commands. That this *caused* the failed checks was only a likely explanation. This time I compared the two directly.

- **OpenVAS:** 26 errors. 22 checks timed out after **320 seconds**, 3 after **900 seconds**, and WinRM failed its test command.
- **Defender:** 24 blocks of `VirTool:Win32/Impacket.D` between 18:09 and 20:44.

If a blocked command makes a check hang until it times out, the next block should come about 320 or 900 seconds later:

| Gap between blocks | Count | Matches |
|---|---|---|
| 320–345 seconds | 19 | The 320-second timeout |
| 900–913 seconds | 3 | The 900-second timeout, which also happened 3 times |
| 416 seconds | 1 | Neither |

22 of the 23 gaps match, so I now treat this as the cause. The only stronger test would be to scan with Defender out of the way, and I won't do that on a domain controller.

### What this scan can't tell me

A check that timed out is **not** a clean result. "Windows Full Build Number" failed again, and so did the detections for **Log4j, Spring and OpenSSL**. OpenVAS finding none of those on DC01 proves nothing. For Windows patches I rely on the Wazuh agent, which reads the version locally.

## Triage: a severe alert on my phone

At 18:09, about a minute after the scan began logging in, Discord showed a level 12 Defender detection on DC01. I expected the scanner, but a real attack during a scan would look the same.

| Source | What it showed |
|---|---|
| Defender event 1116 | `VirTool:Win32/Impacket.D`, a remote `cmd.exe` command, blocked |
| Impacket's output file name | It contains a Unix timestamp: 18:09:00, one second before the block |
| Splunk, Event ID 4624 | 301 logons by `svc-openvas` from Kali between 18:07:47 and 18:11:00 |

**Closed as authorized testing.** This was a true positive with a harmless cause, not a false positive. Defender was right about what it saw.

The first message didn't say what was detected, so I added the event details to the Discord script.

## New detection: network scans

Wazuh gave every Suricata alert level 3, so a scan looked like routine noise. Two rules fix that:

```xml
<rule id="100210" level="5">
  <if_sid>86601</if_sid>
  <field name="alert.signature">^ET SCAN</field>
  <description>Suricata scan signature: $(alert.signature)</description>
</rule>
<rule id="100211" level="10" frequency="10" timeframe="120" ignore="3600">
  <if_matched_sid>100210</if_matched_sid>
  <same_field>src_ip</same_field>
  <description>Likely network scan from $(src_ip): 10+ scan alerts in 2 minutes</description>
  <mitre>
    <id>T1046</id>
  </mitre>
</rule>
```

**Result at 18:20:** 6,880 scan alerts, one Discord message, naming the scanner's address.

**Was anything lost in the flood?** Wazuh had no queue warnings. Splunk counted 6,897 scan alerts over a slightly longer period, and the newest alert in each was one second apart.

**Limits:** it needs a matching `ET SCAN` signature and 10 alerts in 2 minutes. A slow or quiet scan could get past it.

**Update, Jan 1:** the one-hour `ignore` setting also suppressed elevated alerts from a different source. The original rule above is retained as historical evidence; the corrected rule and a before/after test are in [build log 11](11-scan-alert-regression.md).

## New detection: the scan account

`svc-openvas` is a Domain Admin that should only be used during a scan. It logged in **3,621 times** during this one, and Wazuh rated every logon level 6, so nothing reached my phone.

| Rule | Alerts when | Tested |
|---|---|---|
| `100220` | `svc-openvas` logs in | Not yet. The next scan will test it |
| `100221` | A login as `svc-openvas` **fails** | Yes. One attempt from Kali on Dec 31 at 15:35 reached Discord within about a minute |

Both are mapped to T1078, Valid Accounts, and send at most one alert an hour.

My first version only covered successful logins. The account is disabled between scans, so an attacker's attempt would fail, and that rule would have stayed silent.

## Proxmox host: fewer findings, same Criticals

| | Before the Dec 26 update | Dec 30 |
|---|---|---|
| Total | 385 | **238** |
| Critical | 25 | **26** |

A 38% drop sounds good until you look at the Criticals. The 26 are really **20 different CVEs**, all in Perl packages that Proxmox depends on. Wazuh counts two of them four times, because Perl is split into four packages. The only update available was a kernel, so there was nothing to patch.

I haven't confirmed that any of them can be reached on this host. The web interface is written in Perl, though, so I limited it to one admin PC until fixes arrive (`ALLOW_FROM` and `DENY_FROM` in `/etc/default/pveproxy`).

This is an open finding with a compensating control, not an accepted risk.

## Also found

- **OpenVAS wouldn't start.** Its PostgreSQL database wasn't set to start at boot. The Wazuh agent had the same problem in [build log 8](08-reboot-test-firewall-cleanup.md).
- **Truncated packets came back for about two minutes.** 340 alerts at 18:04 and 18:06, starting in the same minute as the scan. Every offload was off when I checked, and the alerts don't record a sender. **Cause unknown.**

## Findings

1. **A count can hide the answer.** "Medium went from 3 to 2" didn't say which finding was fixed, and "26 Critical" was really 20.
2. **Read the errors before the results.** The scan looks cleaner than it is, because 25 checks never finished.
3. **Timing is evidence.** The gaps between blocks matched the scanner's timeouts closely enough to answer the question.
4. **Group before you notify.** One message about 6,880 alerts gets read. 6,880 messages don't.
5. **Watch for failures too.** For an account that should be off, a failed login matters as much as a successful one.
6. **Verify the expected answer.** The severe alert was the scanner, and it still took three sources to be sure.

## Follow-ups

- [x] Confirm `svc-openvas` is disabled after this scan (confirmed Dec 31).
- [ ] Test rule 100220 (successful login) during the next scan.
- [ ] Check for Perl fixes on the Proxmox host (January 6), then rescan.
- [ ] Find out why WinRM failed. It might let OpenVAS finish its checks without the method Defender blocks.
- [ ] Turn on MFA for the Proxmox login, and test restoring a backup.
- [ ] If truncated packets return, have Suricata save the packets so the sender can be identified.
