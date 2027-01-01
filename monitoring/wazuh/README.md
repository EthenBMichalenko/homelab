# Wazuh scan detection and Discord notification integration

This is the versioned copy of the custom integration deployed on January 1, 2027 (Wazuh 4.14.11). See [build log 11](../../writeups/11-scan-alert-regression.md) for test evidence and limitations.

- [Scan rules](../../detections/wazuh/scan-rules.xml): rules 100210 and 100211. This is a reference for updating the existing rules, **not an additional file to deploy alongside rules with the same IDs**.
- [custom-discord](custom-discord): receives the alert filename and webhook through Wazuh's existing integration arguments. No credentials are embedded.
- [Offline test](test_custom_discord.py): uses a mocked HTTP response, temporary state directory, and documentation-range source addresses. It sends no network traffic.

Run the offline test on Linux with the Wazuh bundled Python and the repository checked out:

```bash
/var/ossec/framework/python/bin/python3 monitoring/wazuh/test_custom_discord.py
```

## Deployment notes

1. Back up `/var/ossec/etc/rules/local_rules.xml` and `/var/ossec/integrations/custom-discord` outside the live rules directory.
2. Confirm the current rules before editing; remove the `ignore` attribute from rule 100211 only. Preserve all unrelated local rules.
3. Install the script with ownership `root:wazuh` and permissions `0750`. Keep the existing `custom-discord` integration configuration and secret webhook in the manager configuration; never put the webhook in version control.
4. Check the rules with `/var/ossec/bin/wazuh-analysisd -t`. Use a new `wazuh-logtest` session with representative EVE JSON and its actual source location to confirm that both sources report an alert.
5. Restart the Wazuh manager in a planned maintenance window and verify manager processes, connected agents, Filebeat, and real notifications. If validation or deployment fails, restore both backups, revalidate the rules, and restart the manager.

The per-source state files live under `/var/ossec/tmp`. A missing source IP is deliberately not throttled by this feature. The existing missing-agent behavior is retained; other integration rules are unchanged. Track elevated-alert volume, integration errors, notification delivery failures, and state-file growth during the next vulnerability scan. The test does not establish high-volume performance or validate cooldown behavior for different rules.
