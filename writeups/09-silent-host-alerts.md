# Build log 9: Alerting on silence

**Dates:** December 28 and 30, 2026
**Goal:** Get an alert when a machine stops sending logs, or sends them with the wrong time. [Build log 8](08-reboot-test-firewall-cleanup.md) found both problems by hand.

**Short version:** my first fix would have missed the gap it was meant to catch. Wazuh's built-in rules fire when an agent *changes* from connected to disconnected. On December 26, Wazuh never recorded that change. The better question is "who is missing right now?", so both SIEMs now ask it on a schedule.

All times are Eastern.

## What did Wazuh know on December 26?

The Proxmox host's Wazuh agent was off for about 1 hour 40 minutes that day. I searched for Wazuh's built-in agent rules over 7 days:

```
rule.id: (504 or 506)
```

| Date | Agent | Rule | Level |
|---|---|---|---|
| Dec 25, 18:52 | DC01 | 506, agent stopped | 3 |
| Dec 25, 18:51 | DC01 | 506, agent stopped | 3 |
| Dec 22, 12:25 | WS01 | 504, agent disconnected | 3 |
| **Dec 26** | **Proxmox host** | **Nothing** | |

**Most likely reason:** the Wazuh VM runs on the host that was rebooting. It was down when the agent stopped, and the agent never came back to cause another change.

My first search covered only the last 24 hours and also returned nothing. I had to widen it to 7 days before "nothing" meant anything.

## Two kinds of check

| | Change-based | State-based |
|---|---|---|
| Asks | Did an agent just disconnect? | Is anything missing right now? |
| Speed | Within seconds of a clean stop | Up to one check interval |
| Weakness | Misses changes that happen while the SIEM is down | Needs a list of expected machines |

I used both.

## Wazuh

**Change-based:** two custom rules raise the built-in level 3 alerts.

```xml
<group name="local,agent_silence,">
  <rule id="100200" level="12">
    <if_sid>504</if_sid>
    <description>Agent went silent: disconnected without a clean stop</description>
  </rule>
  <rule id="100201" level="10">
    <if_sid>506</if_sid>
    <description>Agent was stopped: check that it comes back</description>
  </rule>
</group>
```

**State-based:** a script on the manager compares the agent list with the machines that should always be on.

```bash
#!/bin/bash
# Report expected agents that are not Active. Skip the first 5 minutes after a manager start.
age=$(ps -o etimes= -C wazuh-remoted | head -1 | tr -d ' ')
[ "${age:-9999}" -lt 300 ] && exit 0
list=$(/var/ossec/bin/agent_control -l)
for a in DC01 pve; do
  grep -q "Name: $a, .*, Active" <<< "$list" || echo "silent_agent name=$a"
done
exit 0
```

Wazuh runs it every 10 minutes as a `command` log source, and rule `100202` turns its output into a level 12 alert:

```xml
<rule id="100202" level="12">
  <if_sid>530</if_sid>
  <match>silent_agent name=</match>
  <description>Expected agent is missing: see full_log for its name</description>
</rule>
```

If the agent list can't be read, every machine is reported missing. A broken check should be loud, not quiet.

## Splunk

A scheduled alert runs every 15 minutes, limited to one alert an hour:

```spl
| makeresults
| eval expected="DC01:_internal:15 DC01:wineventlog:60 DC01:sysmon:60 pve:_internal:15 pve:suricata:60"
| makemv expected
| mvexpand expected
| rex field=expected "(?<host>[^:]+):(?<index>[^:]+):(?<limit>\d+)"
| fields host index limit
| join type=left host index
    [| tstats max(_indextime) as last_arrived max(_time) as newest_event where index IN (_internal, wineventlog, sysmon, suricata) earliest=-7d latest=+1d by host, index]
| eval minutes_quiet=round((now()-last_arrived)/60,1)
| eval problem=case(isnull(last_arrived), "no data in 7 days", minutes_quiet>limit, "gone quiet", newest_event>now()+600, "clock is ahead")
| where isnotnull(problem)
| table host index minutes_quiet limit problem
```

- **It starts from a list of expected machines.** A search over existing data can't show a machine that has none.
- **It uses arrival time (`_indextime`).** A wrong clock can't hide a machine or make it look quiet.
- **It checks for future events.** That is meant to catch the 5-hour clock error from build log 8.
- **`_internal` is the heartbeat.** Forwarders send their own logs there constantly, even when a machine has nothing else to report.

## Tests

| Test | Expected | Result |
|---|---|---|
| Splunk search, everything healthy | No results | Pass |
| Splunk search with limits set to 0 | DC01 and the host listed | Pass |
| Stop the host's Wazuh agent (16:24) | Rule 100201, level 10 | Pass |
| Leave the agent off (16:34) | Rule 100202, level 12 | Pass, 16:42 |
| Stop the host's Splunk forwarder | Scheduled alert fires | Pass |
| Turn both back on | Splunk search returns nothing | Pass |

**Not tested yet:**
- **An exact repeat of December 26.** I meant to stop the agent while Wazuh was down, but Wazuh logged the stop at 16:34, so it was running. The state check doesn't depend on seeing the stop, but only a full host reboot will prove it.
- **The "clock is ahead" condition** and **rule 100200** (an agent that vanishes without a clean stop).

## Update, December 30: alerts that reach me

The alerts above only helped if I was looking at a dashboard. Two additions fixed that.

### Wazuh to Discord

A custom Wazuh integration (a short Python script on the manager) posts selected alerts to a private Discord channel.

| Rule | Meaning |
|---|---|
| 100200, 100201, 100202 | An agent went silent, was stopped, or is missing |
| 62123 | Microsoft Defender detected malware |

- **I chose rules by ID instead of "everything at level 12 and up".** New vulnerability findings would flood the channel, and I would start ignoring it.
- **Repeats are limited.** Rule 100202 fires every 10 minutes while a machine is missing, so the script sends the same one at most once an hour.
- **The webhook URL is a secret.** Anyone who has it can post to the channel. It is stored only on the Wazuh server, not in this repo.

### A dead man's switch outside the lab

If the Proxmox host, the firewall or the internet connection goes down, Wazuh can't send anything. So the Wazuh VM now reports to Healthchecks.io every 5 minutes, and that service alerts me when the reports stop.

```ini
# lab-heartbeat.service, started every 5 minutes by a systemd timer
[Service]
Type=oneshot
EnvironmentFile=/etc/lab-heartbeat.env
ExecCondition=/usr/bin/systemctl is-active --quiet wazuh-manager
ExecStart=/usr/bin/curl -fsS -m 10 --retry 3 -o /dev/null ${PING_URL}
```

`ExecCondition` skips the report when Wazuh isn't running, so a stopped Wazuh manager looks the same as a dead host.

### Tests

| Test | Result |
|---|---|
| Stop the host's Wazuh agent | "Agent was stopped" in Discord within about a minute |
| Stop the Wazuh manager | "Homelab is DOWN" in Discord 10 minutes after the last report |
| Start it again | "Homelab is UP" in Discord |

I tested the heartbeat by stopping Wazuh, not by powering off the host.

## Findings

1. **Test a fix against the original problem.** Raising the severity of rules 504 and 506 looked right, but those rules never fired on December 26.
2. **A monitor can miss what happens while it is down.** Checking current state covers that, and checking for changes doesn't.
3. **Silence needs a list.** You can't notice something is missing unless you wrote down what should be there.
4. **Both SIEMs share one host.** If the Proxmox host goes down, neither can alert, so the last check has to live outside the lab.

## Follow-ups

- [ ] At the next host reboot, disable the host's Wazuh agent first and confirm rule 100202 fires.
- [ ] Test the "clock is ahead" condition and rule 100200.
- [x] Send these alerts somewhere I'll see them (done Dec 30 for Wazuh, above). Splunk's alert still only shows in its dashboard.
- [ ] Splunk's scheduled alerts stop when the trial becomes the Free license in February. Wazuh has no clock check yet, so add one before then.
- [ ] Watch for false alarms for a week and adjust the time limits.
