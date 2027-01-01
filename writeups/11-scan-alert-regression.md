# Build log 11: One scanner should not silence another

**Date:** January 1, 2027
**Goal:** Fix a detection blind spot found during the repository audit: unrelated scan sources should still raise alerts during a notification cooldown.

**Short version:** the old scan rule matched two separate sources, but generated an alert for only the first. I moved the one-hour cooldown from the detection rule into the Discord integration, keyed by source IP. In the live retest, all 36 matching events were accounted for, five were elevated, and only two scan notifications reached Discord.

## The problem

[Build log 10](10-rescan-scan-detection.md) used rule 100210 to elevate individual Suricata `ET SCAN` events to level 5 and rule 100211 to correlate ten or more events from one source within two minutes. Rule 100211 had `ignore="3600"` to avoid flooding Discord.

The catch: Wazuh's `ignore` setting acts on the rule, not the matching source field ([Wazuh issue #28171](https://github.com/wazuh/wazuh/issues/28171)). Although `same_field` groups the events by source, one legitimate scan could suppress an elevated alert for a second source.

## Baseline: matching is not the same as alerting

**Environment:** Wazuh 4.14.11 (manager revision reported as rc2).

The first attempt used hand-built JSON events. Wazuh decoded them, but the scan rules did not match. I then reused a genuine recorded Suricata EVE event and its log-source location in an isolated `wazuh-logtest` session. I substituted two documentation-range source addresses and replayed 12 events from each.

The first summary counted every elevated rule match and misleadingly indicated success for both sources. Inspecting the full output revealed the distinction: only the first rule match included `Alert to be generated`.

| Source (synthetic) | Base rule matches | Elevated rule matches | Elevated alerts generated |
|---|---:|---:|---:|
| 192.0.2.10 | 11 | 1 | 1 |
| 192.0.2.20 | 11 | 1 | 0 |

Both sources met the correlation threshold. The second was suppressed during the first source's cooldown.

## Change

I backed up the original rules and integration script before modifying either.

- Removed only `ignore="3600"` from rule 100211. Its level, ten-event threshold, 120-second timeframe and same-source correlation remain unchanged.
- Kept all elevated detections available in Wazuh.
- Added one-hour per-source notification deduplication to the existing Discord integration. Each source has a hashed state-file key. A file lock avoids concurrent duplicate sends, and a successful delivery updates the cooldown marker.
- Preserved the existing missing-agent notification logic; the scan-account rules were not changed.

The [corrected scan rules](../detections/wazuh/scan-rules.xml) and [Discord integration](../monitoring/wazuh/custom-discord) are now versioned. The actual webhook and host-side backups remain outside the repository.

## Verification

**1. Offline integration test:** The first source sent, a repeated source was suppressed, and the second source sent. HTTP was mocked and the state directory was temporary.

**2. Ruleset regression:** I validated the modified rules with `wazuh-analysisd -t`, then replayed the exact same input. This time I counted alert-generation markers, not merely rule matches.

| Source (synthetic) | Elevated alerts before | Elevated alerts after |
|---|---:|---:|
| 192.0.2.10 | 1 | 1 |
| 192.0.2.20 | 0 | 1 |

**3. Controlled service restart:** The manager came back active, the analysis and integration components were running, the domain controller and Proxmox agents were active, and Filebeat was active. WS01 was disconnected. No host or VM reboot was performed.

**4. Live notification test:** I ran the installed integration against the actual Discord webhook with labeled synthetic alerts, using temporary state. Discord received two messages, one for each source, while suppressing the repeated source.

**5. End-to-end sensor test:** I sent benign HTTP requests to the lab Splunk web interface from two machines, using the User-Agent pattern observed in the earlier OpenVAS alert (Suricata signature 2012726). This is a controlled signature trigger, not a real vulnerability scan or exploitation attempt.

First the Wazuh VM sent 12 requests; then the Windows admin PC sent 12. Discord reported both sources through rule 100211, approximately 40 seconds apart. I sent another 12 requests from the first source.

| Source | HTTP requests | Base (100210) | Elevated (100211) | Discord scan notifications |
|---|---:|---:|---:|---:|
| Wazuh VM | 24 | 20 | 4 | 1 |
| Windows admin PC | 12 | 11 | 1 | 1 |
| **Total** | **36** | **31** | **5** | **2** |

The observed Wazuh counts account for all 36 expected matching events. Both sources generated elevated alerts, and repeating the first source caused more elevated alerts in Wazuh but no additional Discord notification. The two notifications in the separate synthetic delivery test are not included in these live sensor-test counts.

## Findings

1. **Filter notifications, not evidence.** The original cooldown hid an unrelated source's elevated alert. Independent notification state solves that reproduced weakness.
2. **Read the test output carefully.** A matching rule ID did not prove that the engine would actually generate an alert.
3. **Test from the source to the analyst.** Ruleset tests, live webhook tests and actual sensor traffic each validated a different part of the pipeline.
4. **Verify the negative outcome.** The repeated source still generated detection evidence but did not send a duplicate message.

The audit's cross-source suppression finding (H4) is remediated for rule 100211 and verified in the controlled test.

## Follow-ups and limitations

- [ ] Monitor elevated alert rates, Wazuh/integration queues, notification failures and state-file growth during the next scheduled vulnerability scan. The 36-request test does not prove sustained throughput at thousands of events.
- [ ] Test cooldown expiry and retry after a failed webhook delivery explicitly.
- [ ] Review the separate scan-account rules 100220/100221 and their cooldown behavior; they were deliberately unchanged here.
- [ ] Continue work on clock and telemetry health, backup restoration, and network segmentation.
