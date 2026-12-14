# Build log 2: First detection test (failed logons and account creation)

**Date:** December 14, 2026
**Goal:** Prove the SIEM pipeline works end to end: make known-bad activity happen in the domain, then find it in Wazuh and read the evidence the way a SOC analyst would.

**ATT&CK mapping:**
- T1110.001 Brute Force: Password Guessing
- T1136.002 Create Account: Domain Account

## Test plan

| # | Action | Where | Expected evidence |
|---|---|---|---|
| 1 | Create a new domain user `testuser` | DC01 (as Administrator) | Event 4720, account created |
| 2 | Type wrong passwords at the logon screen | WS01 console | Event 4625, logon type 2 |
| 3 | Scripted wrong passwords over the network (10 attempts) | WS01 → DC01 | Event 4625, logon type 3, plus a correlation alert |

The test in step 3:

```powershell
1..10 | ForEach-Object { net use \\10.10.10.5\IPC$ /user:LAB\JohnSmith WrongPass$_; Start-Sleep 1 }
```

## Results

### 1. Account creation: detected

- Wazuh rule **60109**, "User account enabled or created" (level 8), from agent **DC01**.
- `subjectUserName: Administrator` created `targetUserName: testuser` (`testuser@lab.local`).
- `userAccountControl` showed `Account Disabled`, `Password Not Required` and `Normal Account`. This is normal at creation time: AD creates the account disabled with no password, then sets the password and enables it.
- **Triage:** expected admin activity, matching a planned change. In production this would be checked against a change ticket.

### 2. Console logon failures: detected, with an unexpected finding

- 6 alerts, rule **60122**, "Logon Failure - Unknown user or bad password" (level 5), from agent **WS01**.
- `logonType: 2` (interactive), `ipAddress: 127.0.0.1`, process `svchost.exe` / `User32`.
- **Finding:** `status 0xC000006D` with **`subStatus 0xC0000064`** means *the user name does not exist*. The test typed `jsmith`, but the account's real logon name is `JohnSmith`. The logs showed the mistake.
- Windows throttled the logon screen after 6 failures. That is built-in brute-force protection, and the reason step 3 was scripted.

### 3. Network password guessing: detected and correlated

- Alerts came from **DC01**, since the domain controller checks domain credentials.

| Field | Value | Meaning |
|---|---|---|
| `subStatus` | `0xC000006A` | Account exists, **wrong password** |
| `logonType` | 3 | Network logon |
| `ipAddress` / `workstationName` | 10.10.10.241 / WS01 | Source of the attempts |
| `ipPort` | changes on every attempt | Each attempt is a new connection |
| `authenticationPackageName` | NTLM | Connecting by IP forces NTLM, because Kerberos needs a hostname |

- Correlation rule **60204**, "Multiple Windows logon failures", **fired**.
- **No lockout (no event 4740).** The domain has no account lockout threshold set, so an attacker could keep guessing without limit.

## Analyst notes

- **SubStatus tells you what kind of attack it is:**
  - Many `0xC0000064` failures across many usernames look like username enumeration or password spraying.
  - Many `0xC000006A` failures on one account look like password guessing against a known user.
- **NTLM network logons to a DC by IP** are worth hunting for, because many attack tools do exactly this.
- The built-in `Administrator` (RID 500) is not subject to lockout, so failures against it deserve more attention.

## Problems and fixes

| Problem | Cause | Fix |
|---|---|---|
| Logon failures showed "unknown user" | Wrong logon name (`jsmith` vs `JohnSmith`) | Checked the account name, retested with the correct one |
| Logon screen timed out after 6 tries | Windows logon throttling | Generated the failures with a script over the network instead |
| `net use \\dc01` risked error 1219 | The admin session already had a connection to the DC under another account | Targeted the DC by IP address |
| Correlation alert didn't fire in test 2 | 6 failures is below the rule's threshold | 10 failures in test 3 triggered rule 60204 |

## Gaps found, for Phase 5 (Hardening)

- [ ] Set an account lockout policy in the Default Domain Policy (for example, 5 attempts, 15-minute lockout), then rerun this test and confirm event 4740 appears.
- [ ] Audit and restrict NTLM where possible.
- [ ] Remove `testuser` after testing, or disable it.
