# Build log 4: Splunk as a second SIEM

**Date:** December 16–17, 2026
**Goal:** Add Splunk Enterprise next to Wazuh. Wazuh handles real-time detection and alerting; Splunk handles investigation, SPL hunting and dashboards. Then forward Windows Security, System and Sysmon logs from both Windows hosts and check the earlier attack tests in SPL.

## What was built

| Component | Details |
|---|---|
| Splunk VM | Ubuntu Server 24.04, 4 vCPU, 6 GB RAM, 100 GB disk, `10.10.10.20` on the isolated lab bridge |
| Splunk Enterprise | 10.4.2, running as the `splunk` user, started by systemd at boot, on the 60-day trial license |
| Receiving | TCP 9997 for Universal Forwarders |
| Indexes | `wineventlog` (Security + System), `sysmon` (Sysmon Operational) |
| Universal Forwarder | Installed on DC01 and WS01, service runs as Local System, sends to `10.10.10.20:9997` |
| Firewall | One WAN rule: admin PC → `10.10.10.20` on TCP 22 and 8000 only (port alias `SPLUNK_ADMIN_PORTS`) |

Forwarder inputs (`etc\system\local\inputs.conf`):

```ini
[WinEventLog://Security]
disabled = 0
index = wineventlog
renderXml = true

[WinEventLog://System]
disabled = 0
index = wineventlog
renderXml = true

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = sysmon
renderXml = true
```

## Design decisions

- **Two SIEMs, two jobs.** Wazuh alerts in real time. Splunk is for searching and SPL, the query language that appears most often in SOC job postings. Splunk Free has no alerting, so Wazuh covers that gap after the trial ends.
- **Least privilege on the firewall.** The first draft of the WAN rule allowed all ports. It was narrowed to TCP 22 and 8000, from one source host. Forwarder traffic (9997) stays inside the lab subnet and never crosses the firewall.
- **Stay on the trial license for now.** Converting to Free removes authentication, so anyone who can reach port 8000 gets admin. The trial runs through mid-February. Switching is scheduled for before it expires, after checking that the firewall rule is still tight.
- **Inputs written by hand, not through installer checkboxes.** This sends each log to the right index and uses XML rendering, the format the Windows and Sysmon add-ons expect.

## Problems and fixes

| Problem | Cause | Fix |
|---|---|---|
| splunk.com download page returned HTTP 500 | Splunk website outage | Downloaded the `.deb` straight from Splunk's official file server (`download.splunk.com`) by its exact versioned filename |
| Splunkbase app install asked for a splunk.com login | Splunkbase downloads need a Splunk account | Deferred the add-ons; receiving and indexes were set up first |
| WS01 sent only its System log (247 events), with no Security or Sysmon | The forwarder hadn't been restarted after `inputs.conf` was written. The service account was already Local System, which ruled out permissions | Restarted the forwarder, after which all three sources arrived (Sysmon 2,138, Security 1,891, System 247) |

**Lesson:** the forwarder **failed silently**. Nothing errored; data just didn't arrive. Running `stats count by source` per host after onboarding is a cheap way to catch this.

## Checking the earlier tests in SPL

### All three failed-logon patterns in one table

```spl
index=wineventlog EventCode=4625
| stats count by host, TargetUserName, SubStatus, IpAddress
| sort - count
```

| Host | Account | SubStatus | Source | Count | From |
|---|---|---|---|---|---|
| DC01 | JohnSmith | `0xC000006A` (wrong password) | 10.10.10.241 (WS01) | 10 | [Build log 2](02-detection-test-auth-failures.md): network password guessing |
| WS01 | jsmith | `0xC0000064` (no such user) | 127.0.0.1 | 6 | Build log 2: console test with the wrong username |
| DC01 | JohnSmith | `0xC000006A` | 10.10.10.5 (DC01) | 5 | [Build log 3](03-hardening-account-lockout.md): attempts before the lockout |

The counts match what Wazuh showed for the same tests. Two tools agreeing on the same numbers is good evidence that collection is complete.

### Lockout and unlock

```spl
index=wineventlog (EventCode=4740 OR EventCode=4767)
| table _time, EventCode, TargetUserName, SubjectUserName
```

| Time (UTC) | Event | Account | By |
|---|---|---|---|
| 2026-12-15 20:50:26 | 4740 locked out | JohnSmith | DC01$ (the system) |
| 2026-12-15 20:56:07 | 4767 unlocked | JohnSmith | Administrator |

### Process baseline (Sysmon Event ID 1)

```spl
index=sysmon host=WS01 EventCode=1
| stats count by Image
| sort - count
```

There are 169 distinct executables. The most frequent are normal Windows activity (taskhostw, svchost, Edge). `SysWOW64\auditpol.exe`, `SysWOW64\SecEdit.exe` and `SysWOW64\...\powershell.exe` are the 32-bit Wazuh agent's configuration scans. That confirms the triage of the Dec 14 "SecEdit launched by SysWOW64 powershell" alert as benign.

**Hunting technique:** to look for anomalies, sort the same search ascending (`| sort count`). Rare executables, especially from user-writable paths like `C:\Users\` or `C:\ProgramData\`, are where intrusions tend to show up. This is called stack counting.

## Next

- [ ] Install the Splunk Add-ons for Windows and Sysmon (waiting on a splunk.com account)
- [ ] Check the Splunk installer's SHA-512 against the official value once splunk.com is back (`sha512sum splunk-*.deb`)
- [ ] Send OPNsense firewall logs to Splunk over syslog
- [ ] Save the 4625 and 4740 searches; build a first dashboard
- [ ] Before the trial ends (reminder set for Feb 10), switch to the Free license and confirm the firewall still limits port 8000 to the admin PC
