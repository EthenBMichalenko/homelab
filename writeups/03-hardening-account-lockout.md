# Build log 3: First hardening fix (account lockout policy)

**Date:** December 15, 2026
**Finding from:** [Build log 2](02-detection-test-auth-failures.md). Ten wrong passwords against a domain account caused no lockout, so an attacker could guess without limit.
**Control:** CIS Benchmark account lockout settings (lockout threshold of 5 or fewer)
**ATT&CK mitigation:** M1036 Account Use Policies, against T1110 Brute Force

## Before

```powershell
Get-ADDefaultDomainPasswordPolicy | Select LockoutThreshold, LockoutDuration, LockoutObservationWindow
```

`LockoutThreshold` was **0**, which means accounts never lock.

## Change

```powershell
Set-ADDefaultDomainPasswordPolicy -Identity lab.local -LockoutThreshold 5 -LockoutDuration 00:15:00 -LockoutObservationWindow 00:15:00
```

| Setting | Value | Why |
|---|---|---|
| Lockout threshold | 5 attempts | CIS recommendation; stops online guessing quickly |
| Lockout duration | 15 minutes | Unlocks on its own, which limits help-desk load and denial-of-service impact |
| Observation window | 15 minutes | How long failures are counted before the counter resets |

**Trade-off:** lockout policies can be abused for denial of service. An attacker who knows usernames can lock out real users on purpose. A short automatic unlock limits that, and lockout alerts let the SOC spot it.

## After: retest

The same password-guessing test as build log 2, with 8 attempts:

```powershell
1..8 | ForEach-Object { net use \\10.10.10.5\IPC$ /user:LAB\JohnSmith WrongPass$_; Start-Sleep 1 }
```

| Attempts | Result |
|---|---|
| 1–5 | System error **1326**, wrong user name or password |
| 6–8 | System error **1909**, account is locked out |

## Evidence in Wazuh

| Event | Agent | Key fields |
|---|---|---|
| **4625** failed logon (attempts 1–5) | DC01 | `subStatus 0xC000006A` (wrong password), `logonType 3`, NTLM |
| **4740** account locked out | DC01 | `targetUserName: JohnSmith`, `Caller Computer Name: DC01` |
| **4767** account unlocked | DC01 | `subjectUserName: Administrator` unlocked `targetUserName: JohnSmith` |

**Caller Computer Name** is the key field when investigating a lockout. It names the machine that sent the bad passwords. Common causes:
- a stale saved password on a phone or a mapped drive
- a service account with an old password
- an attacker

This retest ran on DC01 itself, and the field correctly reported **DC01**. In build log 2 the attack came from WS01, and the 4625s showed `workstationName: WS01`.

## Analyst notes: 4625 failure codes so far

| Field | Code | Meaning | Pattern it suggests |
|---|---|---|---|
| SubStatus | `0xC0000064` | User name does not exist | Username enumeration or password spraying |
| SubStatus | `0xC000006A` | Wrong password for a real account | Password guessing against a known user |
| **Status** | `0xC0000234` | Account is locked out | Attempts continuing after the lockout |

Wrong-user and wrong-password failures share the general Status `0xC000006D` and differ in SubStatus. A locked-out failure carries its reason in **Status** itself, so search that field: `data.win.eventdata.status: 0xc0000234`.

## Next

- [ ] Confirm the post-lockout 4625s show Status `0xC0000234`
- [x] Unlocked with `Unlock-ADAccount JohnSmith`; event 4767 confirmed in Wazuh
- [ ] Build a Splunk search that alerts on 4740 events by Caller Computer Name (week 2, with Splunk)
