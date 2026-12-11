# wazuh-vsphere

Wazuh decoders and rules for VMware vCenter Server and ESXi syslog. Every line was tested against real log lines with `wazuh-logtest`.

Wazuh's stock VMware content (`0360-vmware_decoders.xml`, `0235-vmware_rules.xml`) was written for ESX 3/4-era logs. It decodes almost nothing that a vSphere 8 environment sends today. Point vCenter and ESXi at a Wazuh manager and you get hundreds of thousands of undecoded lines a day, while the events that matter go unnoticed:

- failed logins and brute force against vCenter, SSO, the REST API and ESXi;
- permission and role changes;
- mass VM power-off or deletion, which is what ransomware does before encrypting datastores;
- SSH or shell being enabled, lockdown mode being turned off, and unsigned VIBs being installed.

This repo decodes those events and writes rules for them, with tuned levels, so routine traffic stays out of the alert stream. Routine traffic here means vCenter's own service accounts, backup-product guest operations, vMotion and REST housekeeping.

Content is split by vSphere major version, because log formats change between majors (vSphere 9 is substantially different). Each major version gets its own directory and its own rule-ID range.

| Directory | Tested against | Rule IDs |
|---|---|---|
| `v8/` | vCenter Server 8.0, ESXi 8.0.3, Wazuh 4.14.11 | 140000-140999 |
| `v9/` (planned) | | 141000-141999 |

## Install (v8)

Copy the files to the manager, check them, then restart:

```bash
sudo cp v8/decoders/vsphere8_decoders.xml /var/ossec/etc/decoders/
sudo cp v8/rules/vsphere8_rules.xml /var/ossec/etc/rules/
sudo chown wazuh:wazuh /var/ossec/etc/decoders/vsphere8_decoders.xml /var/ossec/etc/rules/vsphere8_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t          # silent = the files load
sudo ./tests/run-samples.sh tests/v8/sample_logs.txt
sudo systemctl restart wazuh-manager
```

`run-samples.sh` feeds every sample line through `wazuh-logtest` and checks it against the rule it should fire. It uses a fresh logtest session, so it works before the restart.

## Getting the logs in

- **vCenter:** VAMI (`https://<vcenter>:5480`) > Syslog > add the Wazuh manager.
- **ESXi:** set `Syslog.global.logHost` (for example `udp://192.0.2.8:514`). ESXi's own firewall must also allow it: `esxcli network firewall ruleset set -r syslog -e true`. The ESXi firewall only opens outbound syslog when that ruleset is enabled.

The content works whichever way the lines reach Wazuh:

- Wazuh's own syslog listener (`<remote><connection>syslog`);
- or rsyslog/syslog-ng writing per-host files that Wazuh reads with `<localfile>` and `log_format syslog`.

A front end like rsyslog is worth it for vCenter. It sends a large backlog when forwarding is first enabled, and a front end lets you drop noisy programs before Wazuh sees them. The noisiest are vpxd-profiler, vsan-health, the ui-* threads and analytics on vCenter, and the vSAN daemons on ESXi hosts.

## What's covered

Status:

- **real** means the rule was tested with an unmodified line captured from a live system.
- **synthetic** means the line uses a real line's exact structure, with an event type or ID taken from VMware's documentation that the test lab didn't produce.

Synthetic rules match on the event type or ID, never on message wording.

### vCenter: vpxd events (`vcenter8-event`)

| Rule | Level | Fires on | Status |
|---|---|---|---|
| 140000 | 0 | Any vpxd event (base) | real |
| 140001 | 3 | User login (UserLoginSessionEvent) | real |
| 140002 | 0 | Login by vCenter's own solution users | real |
| 140003 | 0 | Logout | real |
| 140004 | 5 | Failed login (BadUsernameSessionEvent), to vCenter or relayed from a host | real |
| 140005 | 10 | 5 failed logins in 2 min from one address | real |
| 140006 | 8 | Permission, role or host-account added, removed or updated | real (role), synthetic (permission) |
| 140007 | 5 | Alarm changed to Red | real |
| 140008 | 5 | VM removed | synthetic |
| 140009 | 3 | VM created, cloned, registered or deployed | untested |
| 140010 | 3 | VM powered off | synthetic |
| 140011 | 10 | 5 VMs powered off in 5 min | synthetic |
| 140012 | 12 | 5 VMs removed in 10 min | synthetic |
| 140013 | 7 | Host connection lost, shutdown or removed | synthetic |
| 140014 | 3 | Host entered or left maintenance mode | untested |
| 140015 | 2 | NFC copy (backups, OVF export, datastore downloads) | real |
| 140016 | 2 | User-logged event (GeneralUserEvent) | real |
| 140017 | 5 | Host SSH enabled, relayed by vCenter (no host name; for vCenter-only forwarding) | real |

### vCenter: SSO and REST API

| Rule | Level | Fires on | Status |
|---|---|---|---|
| 140100 | 0 | Any SSO audit event (base) | real |
| 140101 | 5 | SSO failed login (any client: UI, REST, SOAP) | real |
| 140102 | 10 | 5 SSO failed logins in 2 min for one user | real |
| 140103 | 3 | Other SSO error events | untested |
| 140151 | 5 | REST `POST /api/session` 401 | real |
| 140152 | 10 | 5 REST failed logins in 2 min on one vCenter | real |
| 140153 | 0 | Other REST 4xx (routine) | real |
| 140154 | 0 | REST POSTs (routine; silences stock 31530) | real |

### ESXi: hostd events (`esxi8-hostd-event`)

| Rule | Level | Fires on | Status |
|---|---|---|---|
| 140500 | 0 | Any hostd event (base) | real |
| 140501 | 5 | Failed login | real |
| 140502 | 10 | 5 failed logins in 2 min from one address | real |
| 140503 | 3 | User login | real |
| 140504 | 0 | vCenter agent (vpxuser) login | real |
| 140505 | 5 | Guest operation authentication failed | real |
| 140506 | 2 | Guest operation Start Program | real |
| 140507 | 0 | VM unregistered from host (every vMotion source) | real |

### ESXi: vobd events (`esxi8-vobd`) and shell

| Rule | Level | vob ID | Status |
|---|---|---|---|
| 140550 | 0 | Any vobd event (base; also the lower-layer `vob.*` copies) | real |
| 140551 | 8 | `esx.audit.ssh.enabled` | real |
| 140552 | 8 | `esx.audit.shell.enabled` | synthetic |
| 140553 | 8 | `esx.audit.lockdownmode.disabled` / `.exceptions.changed` | synthetic |
| 140554 | 10 | `esx.audit.account.locked` | synthetic |
| 140555 | 5 | `esx.audit.account.loginfailures` | synthetic |
| 140556 | 12 | `esx.audit.esximage.install.novalidation` | synthetic |
| 140557 | 10 | `esx.audit.esximage.hostacceptance.changed` | synthetic |
| 140558 | 10 | `esx.audit.net.firewall.disabled` | synthetic |
| 140559 | 7 | `esx.problem.vmsyslogd.remote.failure` | real |
| 140560 | 5 | `esx.audit.ssh.session.opened` | synthetic |
| 140561 | 8 | `esx.audit.dcui.login.passwd.changed` | synthetic |
| 140562 | 5 | `esx.audit.host.stop.reboot` / `.shutdown` | synthetic |
| 140563 | 0 | vobd's duplicate "sent immediately to hostd" copy | real |
| 140564 | 3 | `esx.audit.ssh.disabled` | real |
| 140600 | 3 | ESXi Shell / SSH command (`shell` program) | synthetic |

If you can capture real lines for the synthetic rules, pull requests with sanitized samples are welcome.

## Things worth knowing

- **vCenter uses RFC 5424, which Wazuh doesn't pre-decode.** vCenter lines arrive as `1 <timestamp> <host> <app> <procid> - - <message>`, with no program name, so the vCenter decoders match the raw line. ESXi lines are pre-decoded, so the ESXi decoders key on the program name (`Hostd`, `vobd`, `shell`).
- **The REST access log belongs to the stock web-accesslog decoder.** Stock decoders load before `etc/decoders`, and the stock decoder's prematch swallows the RFC 5424 header. So the REST rules build on stock rule 31101 instead. That decoder puts the syslog timestamp in `srcip`, so the client address is only in `full_log`, and 140152 groups by vCenter (`same_location`) instead of by client. For a client address on failed logins, use the SOAP rule (140004/140005); for the user, use SSO (140101/140102).
- **Split events.** vpxd splits long events into parts (`[1-2]`, `[2-2]`); only part 1 is decoded.
- **EventEx lines carry the message but not the extended event type ID.** That's why the NFC rule matches the message text.
- **Level-0 siblings run first.** Wazuh evaluated a level-0 sibling rule ahead of a higher-level one regardless of file order (seen with 140151/140153). Exclusions therefore name what they exclude.
- **Tune locally.** Put environment-specific silencing (a backup server's login address, a monitoring account) in your own rules file, as a child of these rules with your own IDs. Don't edit these files. Name the file so it sorts after `vsphere8_rules.xml` (for example `vsphere8_tuning_local.xml`): Wazuh loads rule files in name order, and a rule whose `if_sid` parent isn't loaded yet is dropped with only a warning (7617), which `analysisd -t` doesn't treat as a failure. For example:

  ```xml
  <rule id="100910" level="0">
    <if_sid>140001</if_sid>
    <srcip>192.0.2.31</srcip>
    <user>Administrator$</user>
    <description>vCenter: backup server login - routine</description>
  </rule>
  ```

## Licence

MIT. See [LICENSE](LICENSE).
