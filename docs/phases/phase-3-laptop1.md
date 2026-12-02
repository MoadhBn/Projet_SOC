# Phase 3: AI engine, Shuffle side (laptop 1)

Status: started 2 December 2026. Steps 3.0 to 3.3 done; joint session of 2 December done on the laptop 1 side (3.6): cable, agents, UC-02 checked up to IRIS, alert noise measured and tuned. MISP indicators redesigned (3.4), Sysmon network fields added to the lookup (3.1b), IRIS test and noise alerts closed (3.6c). Indexer access for the analysis API done (3.5): read-only user, port 9200 limited to laptop 2, archives switched on and off by a script with a 7-day retention, all tested. Remaining before the playbook calls the API: T-05 rule (3.5b).

This file is the journal of phase 3 on laptop 1.

## 1. Objective

On laptop 1, phase 3 connects the Shuffle playbook to the analysis API of laptop 2 (exchange 6): the playbook sends each enriched alert, receives the score and the decision, and handles the alert according to the level (low: archived with its explanation; medium and high: IRIS case with the score detail; high: response in phase 4). Repeated alerts are grouped (BF-04).

## 2. Plan

| Step | Content | Status |
|---|---|---|
| 3.0 | Shuffle branch conditions tested on a separate workflow | done |
| 3.1 | MISP lookup on source, destination and DNS domain | done |
| 3.1b | Sysmon network fields (`sourceIp`, `destinationIp`) added to the MISP lookup and the IRIS context | done (2 December) |
| 3.2 | Services restart by themselves (BNF-06) | done (checked, nothing to change) |
| 3.3 | Interface with the analysis API agreed with laptop 2 | agreed on 2 December (four amendments, section 6 of the interface file) |
| 3.4 | MISP test indicators redesigned | done (2 December) |
| 3.5 | Wazuh archives and read-only indexer access for the anomaly model, port 9200 limited to 10.10.10.20 | done (2 December); archives off until the recording |
| 3.5b | Wazuh custom rule and CDB list for T-05 and UC-08 (Sysmon events 3 and 22) | agreed, to do |
| 3.6 | Joint session, laptop 1 side: cable, agents, use cases checked up to IRIS | done (2 December); normal activity not recorded yet (needs 3.5) |
| 3.6b | Tuning of the alerts sent to Shuffle (noise measured at the joint session) | done (2 December) |
| 3.6c | IRIS cleanup: test and noise alerts of the session closed through the API | done (2 December) |
| 3.7 | Playbook v2: call of the API, branches by level, IRIS cases | waiting for `/analyze` on laptop 2 |
| 3.8 | Grouping of repeated alerts (BF-04) | owner to agree (3.3) |

## 3. Review of the laptop 2 work (2 December 2026)

Commits `2ec9e3d` to `abaf511` (input format, explanation, prompt injection, RAG, anomaly model) read before planning this phase. The test suite was run again outside laptop 2: `pytest` in `ai-engine/`, 66 passed, 5 model tests deselected, as written in `docs/phases/phase-3-laptop2.md`. The input format expected by the API (`{"alert": $exec.all_fields, "misp_attributes": $misp_lookup.body.response.Attribute}`) matches the variables of the current playbook. Points raised for the agreement: no `/analyze` endpoint yet, no authentication on the API, explanation time (12 to 27 s) against the one-minute target, the MISP test indicators (below), the archives, and the owner of the grouping.

## 4. Steps

### Step 3.0: Shuffle branch conditions (done, 2 December 2026)

In phase 2 (step 2.6e) a branch condition "is empty" on a field missing from the alert did not stop its branch. Phase 3 needs branches by level, so the operator to be used was tested first, on a separate workflow `Test-Conditions` (the production workflow was not touched):

```
test hook (webhook) -> start (repeat $exec) -> branch_low     if $exec.level equals low
                                           -> branch_medium  if $exec.level equals medium
                                           -> branch_high    if $exec.level equals high
```

Four bodies posted to the webhook with `curl`, 5 seconds apart:

| Body | Execution | Nodes run |
|---|---|---|
| `{"level":"low"}` | 09:46:55, 2 + 2 = 4 | start, branch_low (`LOW`) |
| `{"level":"medium"}` | 09:47:00, 2 + 2 = 4 | start, branch_medium (`MEDIUM`) |
| `{"level":"high"}` | 09:47:05, 2 + 2 = 4 | start, branch_high (`HIGH`) |
| `{"level":"none"}` | 09:47:10, 1 + 3 = 4 | start only |

Branches with `equals` are exclusive in Shuffle 2.3.0, and no branch runs when no condition matches. Rule kept for the playbook: branch only on values that are always present (such as the `level` returned by the API), never on a missing field. The test webhook was stopped after the test.

### Step 3.1: MISP lookup on source, destination and domain (done, 2 December 2026)

The phase 2 lookup read `data.srcip` only. Three gaps: Suricata alerts use the eve.json names `data.src_ip` and `data.dest_ip` (pointed out in `docs/phases/phase-3-laptop2.md`, step A.1), so they were looked up as `none`; the destination of a connection was never looked up, although T-05 and UC-08 are about a machine contacting a known bad address; the DNS domain was never looked up.

First, the MISP API alone (`/attributes/restSearch`, read-only key, `curl` from the VM):

| Test | `value` | Result |
|---|---|---|
| A | `"10.10.30.10"` | 2 attributes (`ip-src`, `ip-dst`) |
| B | `["none","10.10.30.10","none","none","none"]` | the same 2 attributes: a list means "any of these values" |
| C | `["none","none","none","none","none"]` | 0 |
| D | `["none","none","none","none","malicious.test.lab"]` | 1 (`domain`) |

Then the two nodes of `Wazuh-Alerts` (exported file updated in `shuffle/wazuh-alerts-workflow.json`, keys still removed):

| Node | Change |
|---|---|
| MISP_lookup | `value` is a list of five values: `data.srcip`, `data.src_ip`, `data.dstip`, `data.dest_ip`, `data.win.eventdata.queryName` (Sysmon DNS query), each `none` when missing (Liquid `default`) |
| Create_IRIS_alert_MISP | Context `src_ip` and `dst_ip` from either naming (`{{ "$exec.all_fields.data.srcip" \| default: "$exec.all_fields.data.src_ip" }}`), description "addresses and domain checked in MISP" |

The format sent to the analysis API does not change: `misp_attributes` stays the list returned by MISP.

Test with five alerts in the format of Wazuh's integration, posted to the production webhook 15 seconds apart (rule 100, level 10, title "TEST 2c-n"):

| Alert | Fields | IRIS context | MISP attributes |
|---|---|---|---|
| 2c-1 SSH | `srcip` 10.10.30.10 | src 10.10.30.10 | `ip-src`, `ip-dst` |
| 2c-2 Suricata inbound | `src_ip` 10.10.30.10, `dest_ip` 10.10.20.20 | src 10.10.30.10, dst 10.10.20.20 | found |
| 2c-3 Suricata outbound | `src_ip` 10.10.20.20, `dest_ip` 10.10.30.10 | src 10.10.20.20, dst 10.10.30.10 | found (destination) |
| 2c-4 Sysmon DNS | `queryName` malicious.test.lab | empty | `domain` malicious.test.lab |
| 2c-5 none | none | empty | none |

Each execution ran its three nodes (3 + 0 = 3). The variable inside the argument of `default` is replaced by Shuffle (2c-2 shows the address from `src_ip`). IRIS alerts 14 to 18 closed after the test. The Suricata and Sysmon field names are those expected from Wazuh's decoders; they are confirmed on the first real alerts (joint session).

### Step 3.1b: Sysmon network fields in the MISP lookup (done, 2 December 2026)

Found by laptop 2 (`docs/integration-laptop1-laptop2.md`, section 6; `phase-3-laptop2.md`, section 12): a T-05 alert raised on a Sysmon network connection (event 3) carries its addresses in `data.win.eventdata.sourceIp` and `destinationIp`, which the lookup of step 3.1 did not read; such an alert would have had no MISP match on the C2 address.

| Node | Change |
|---|---|
| MISP_lookup | Seven values: `srcip`, `src_ip`, `win.eventdata.sourceIp`, `dstip`, `dest_ip`, `win.eventdata.destinationIp`, `win.eventdata.queryName`, each `none` when missing |
| Create_IRIS_alert_MISP | `src_ip` and `dst_ip` of the context taken from the first present of the three namings (two chained Liquid `default` filters) |

Test with four alerts posted to the webhook (rule 100, level 10), after step 3.4:

| Alert | Fields | IRIS context | MISP |
|---|---|---|---|
| 3.1b-1, SSH from Kali | `srcip` 10.10.30.10 | src 10.10.30.10 | none (Kali no longer an indicator) |
| 3.1b-2, Suricata to the C2 | `src_ip` 10.10.20.10, `dest_ip` 10.10.30.66 | src 10.10.20.10, dst 10.10.30.66 | `ip-dst` 10.10.30.66 |
| 3.1b-3, Sysmon event 3 to the C2 | `win.eventdata.sourceIp` 10.10.20.10, `destinationIp` 10.10.30.66, `destinationPort` 443 | src 10.10.20.10, dst 10.10.30.66 (third level of the `default` chain) | `ip-dst` 10.10.30.66, comment "C2 address on Kali, used only by scenario T-05" |
| 3.1b-4, no address | none | empty | none |

IRIS alerts 485 to 488, closed after the test. The real Sysmon event 3 field names are confirmed with the T-05 rule (step 3.5b).

### Step 3.4: MISP test indicators (done, 2 December 2026)

Agreed in `docs/integration-laptop1-laptop2.md`, section 2. Changed in the MISP web interface with the administrator account (the key used by Shuffle is read-only), event 1 "SOC lab - test indicators (T-05, UC-08)":

| Attribute | Before | After |
|---|---|---|
| `ip-src` 10.10.30.10 (Kali) | present | deleted (soft delete, kept in the history) |
| `ip-dst` 10.10.30.10 (Kali) | present | deleted (soft delete) |
| `domain` malicious.test.lab | present | kept |
| `ip-dst` 10.10.30.66 | absent | added: category Network activity, for IDS, distribution "inherit event", comment "C2 address on Kali, used only by scenario T-05" |

| Test | Result |
|---|---|
| `restSearch` with the read-only key: 10.10.30.10, 10.10.30.66, malicious.test.lab | 0; 1 (`ip-dst`); 1 (`domain`) |
| Alert from Kali (`srcip` 10.10.30.10) posted to the webhook | IRIS alert 483, no MISP attribute |
| Alert to the C2 (`src_ip` 10.10.20.10, `dest_ip` 10.10.30.66) | IRIS alert 484, `ip-dst` 10.10.30.66 (attribute 4, event 1) |

Effect on the scores: an attack from Kali no longer gets the 25 MISP points; only a connection to 10.10.30.66 or a query for `malicious.test.lab` does. The address 10.10.30.66 on Kali and the OPNsense rules for T-05 are laptop 2's part.

### Step 3.6c: IRIS cleanup (done, 2 December 2026)

464 alerts of the session were still "New" (mostly the noise of step 3.6). Closed through the IRIS API with a script kept on the VM (`~/iris_close.py`, no key inside: the key is passed in an environment variable read with `read -s`). Identifiers read from the API first: status Closed 6; resolutions True Positive Without Impact 3, Not Applicable 4. Each alert was classified by its `rule-<id>` tag:

| Rules | Alerts | Resolution |
|---|---|---|
| 19007, 19005, 510, 92213, 92201, 92204, 60602 (noise of step 3.6) | 449 | Not Applicable |
| 86601, 92057, 2502, 5712 (the attacks of the session) | 15 | True Positive Without Impact |

Run in three modes: `list` (counts only, no change; no alert without tag), `test` (alerts 19 and 20 closed, checked in the interface), `apply` (462 closed, 0 errors). Alerts left "New": 0. Nothing was deleted: the alerts stay available as evidence, among them 469 (UC-01) and 472 (UC-02). The one 92213 alert raised by `powershell.exe` during the UC-02 test (473) is closed as Not Applicable with the other 92213 alerts.

### Step 3.2: services restart by themselves (done, 2 December 2026)

| Check | Result |
|---|---|
| `systemctl is-enabled docker containerd` | `enabled`, `enabled` |
| Restart policy of the 18 containers | Wazuh, DFIR-IRIS and MISP `always`; Shuffle `unless-stopped` |

BNF-06 is met for the services: they start with the VM and after a crash. `unless-stopped` only leaves down a container stopped by hand. Nothing changed.

### Step 3.5: indexer access for the analysis API (done, 2 December 2026)

Agreed in `docs/integration-laptop1-laptop2.md`, section 3. Laptop 2 reads the indexer for the anomaly component (`ai-engine/app/indexer.py`, URL `https://wazuh.indexer:9200`, index `wazuh-archives-4.x-*`).

#### 3.5a: state before the change (read only)

| Check | Result | Consequence |
|---|---|---|
| Indexer certificate (`wazuh.indexer.pem`) | Subject and only SAN `DNS:wazuh.indexer`, valid until November 2036 | Laptop 2 maps `wazuh.indexer` to 10.10.10.10 in its `hosts` file and verifies with `root-ca.pem` (public, given by hand, not in the repository); certificates not regenerated |
| `docker port`, `ss -ltn` | 9200 published on `0.0.0.0` and `[::]` | Reachable from every machine of the SOC link |
| `iptables -S DOCKER-USER` | Empty chain; no `iptables-persistent` | Rules to add, persistence to provide |
| Archives | `<logall_json>no</logall_json>` in `wazuh_manager.conf`; Filebeat `archives: enabled: false` | Off, as agreed |
| Template `/etc/filebeat/wazuh-template.json` | `index_patterns`: `wazuh-alerts-4.x-*` and `wazuh-archives-4.x-*` | Archive indices get Wazuh's mapping |
| Disk | 37 GB used, 43 GB free | Enough for 7 days of archives |

Read in the official image (wazuh-docker tag v4.14.9, `build-docker-images/wazuh-manager/config/`): `ossec.conf` is copied at each start from the mounted host file; `/etc/filebeat/filebeat.yml` and `etc/lists/malicious-ioc/*` are in `PERMANENT_DATA_EXCP` (`permanent_data.env`): `0-wazuh-init` puts the image's copy back when a new container is created (the temporary `data_tmp` folder is deleted after the first start, so a restart of the same container keeps local changes); `services.d/filebeat/finish` stops the whole container when Filebeat exits, so Filebeat cannot be restarted alone.

#### 3.5b: read-only user

Created in the dashboard (Indexer management, Security): role `ai_engine_read` with cluster permission `cluster_composite_ops_ro` and index permission `read` on `wazuh-alerts-*` and `wazuh-archives-*`, no document or field restriction, no tenant; internal user `ai-engine` (random password, given by hand to laptop 2, kept nowhere in the repository) mapped to the role.

| Test (from the VM) | Result |
|---|---|
| `GET wazuh-alerts-*/_count` | `count` 1244 |
| `PUT ai-engine-write-test` | 403 `no permissions for [indices:admin/create]` |
| `GET .opendistro_security/_search` | 403 |

Limit: the user is stored in the indexer's security index; running `securityadmin` again with the configuration files (for example for a new `admin` password) would remove it, and it would have to be created again.

#### 3.5c: port 9200 limited to laptop 2

Docker's published ports are not filtered by `ufw`; rules go in the `DOCKER-USER` chain. `soc-docker-user.sh` (copy in `infra/laptop1-soc/wazuh/`), installed as `/usr/local/sbin/soc-docker-user.sh` and run after Docker by `soc-docker-user.service` (enabled), adds idempotently:

| Rule | Effect |
|---|---|
| `DOCKER-USER -i ens34 ... --ctorigdstport 9200 -j DROP` | Nothing from the NAT side |
| `DOCKER-USER -i ens33 ... --ctorigdstport 9200 ! -s 10.10.10.20 -j DROP` | Only laptop 2 from the SOC link |
| `ip6tables INPUT --dport 9200 -j DROP` | No IPv6 access (`ens33` has no IPv6 address; precaution) |

| Test | Result |
|---|---|
| Laptop 2: `Test-NetConnection 10.10.10.10 -Port 9200` | True |
| Laptop 2: `curl.exe -u ai-engine .../wazuh-alerts-*/_count` | `count` 1245 |
| Laptop 1 host: `curl.exe --max-time 10 https://10.10.10.10:9200/` | `000` (no connection) |
| VM: `curl https://127.0.0.1:9200`, `https://10.10.10.10:9200` | 401, 401 (indexer answers locally) |
| After a reboot of the VM | Service `active`, both rules present, 18 containers |

#### 3.5d: archives, switched on only when needed

`archives.sh` (copy in `infra/laptop1-soc/wazuh/`, run from `~/wazuh-docker/single-node`): `status`; `on` sets `<logall_json>yes</logall_json>` in the host file, recreates the manager, then sets `archives: enabled: true` in Filebeat and restarts the same container; `off` sets `no` and recreates (the new container gets the image's Filebeat file back). The script checks the folder and that the file has exactly one `<logall_json>`. Limit: any later recreation of the manager switches Filebeat archives off again; run `on` again after it.

Retention: index state management policy `soc-archives-7d` (copy in `infra/laptop1-soc/wazuh/ism-soc-archives-7d.json`), created in the dashboard: archive indices deleted at 7 days, attached automatically to new `wazuh-archives-*` indices (`ism_template`).

| Test | Result |
|---|---|
| `status` before | `no`, `no`, `archives enabled: false` |
| `on` | `yes`, `yes`, `archives enabled: true` |
| A few minutes later, `ai-engine`: `wazuh-archives-4.x-*/_count` | 32 |
| `_cat/indices` (admin) | `wazuh-archives-4.x-2026.12.02`, 82 documents, 219.1 kB |
| `_plugins/_ism/explain` | policy `soc-archives-7d` attached |
| `off` | `no`, `no`, `archives enabled: false` |
| After `off` | `analysisd`, `remoted`, `integratord` running; 4 agents Active (manager and the three agents) |

Volume: about 2.7 kB per archived event on a quiet lab; the growth during real activity is measured at the start of the recording of normal activity.

### Step 3.6: joint session, laptop 1 side (done, 2 December 2026)

Cable link: `docs/phases/phase-0-laptop1.md`, step 0.7. Use cases run by laptop 2: `docs/phases/phase-1-laptop2.md`, steps 1.5 and 1.6.

| Check on the soc VM | Result |
|---|---|
| `agent_control -l` | 001 `target-linux`, 002 `target-win`, 003 `soc-fw.lab.local` (OPNsense), all Active; dashboard: 3 active, Ubuntu 26.04.1, Windows 10 Pro, BSD 15.1; OPNsense agent 4.14.8 (older than the manager, allowed) |
| `ossec.log`, `authd` | Enrolment of `target-linux` from 10.10.20.20 (10:34 UTC), `target-win` from 10.10.20.10 (10:35), `soc-fw.lab.local` from 10.10.10.254 (10:57), without password ("requested by any") |
| `Agent key already in use: agent ID '002'` | 8 lines, at 10:38 and from 12:01:55 to 12:02:45 every 10 s, then none: the agent restarts made by laptop 2 to check the enrolment, not a duplicate agent |
| UC-02 up to IRIS | Rule 92057 at 14:41:27.9 UTC, IRIS alert 472 at 14:41:37 (about 10 s) |
| Resources after the session | 18 containers, disk 38 GB used, VM 3.5 GiB available, swap 0; Windows host 0.73 GB free with the VM running |

Open point for the report: enrolment needs no password. Port 1515 is reachable only from the targets zone (OPNsense rule 5); an enrolment password is a possible hardening (BNF-02), not done to avoid breaking the enrolled agents.

#### Alert noise

IRIS alert numbers went from 18 (last test of step 3.1) to 481 during the session. The day's `alerts.log` held 458 alerts sent to Shuffle (level 7 or more, or rule 86601), counted by hour, agent and rule:

| Rule | Level | Agent | Alerts | Nature |
|---|---|---|---|---|
| 19007 (and 19005) | 7 (9) | target-win | 312 (2), all at 10 h UTC | SCA: CIS benchmark checks failed at enrolment, configuration audit |
| 510 | 7 | target-linux | 80, all at 10 h UTC | Rootcheck "Trojaned version of file '/usr/bin/ls'", `env`, `date`, `chmod`...: generic signatures on healthy Ubuntu binaries |
| 92213 | 15 | target-win | 30 | 26 with image `C:\Windows\system32\cleanmgr.exe` (Disk Cleanup) |
| 92201 | 9 | target-win | 17 at enrolment, more at each PowerShell start | Only `Temp\__PSScriptPolicyTest_<random>.ps1`, written by PowerShell itself |
| 92204 | 9 | target-win | 2 | `CLR_v4.0\UsageLogs\powershell.exe.log`, .NET usage log |
| 5712, 2502, 86601, 92057 | 10, 10, 3, 12 | targets, firewall | about 15 | The attacks of the session |

Raising the threshold to 8 was rejected: rule 31103 (web attack, UC-03) and rule 550 (file integrity, UC-07) are level 7.

### Step 3.6b: tuning (done, 2 December 2026)

Child rules in `/var/ossec/etc/rules/local_rules.xml` (copy in `infra/laptop1-soc/wazuh/local_rules.xml`) lower each proven noise to level 3: the alerts stay in Wazuh but are no longer sent to Shuffle.

| Rule | Lowers | Only when |
|---|---|---|
| 100010 | SCA 19004, 19005, 19007, 19011, 19014 (every SCA rule of level 7 or more; descriptions checked: "SCA summary", "Status changed from passed to failed"...) | always |
| 100011 | 510 | full log contains `Trojaned version of file '/usr/bin/` |
| 100012 | 92201, 92213 | `targetFilename` is `Temp\__PSScriptPolicyTest_<random>.<random>.ps1` |
| 100013 | 92204 | `targetFilename` ends with `CLR_v4.0[_32]\UsageLogs\powershell.exe.log` |
| 100014 | 92213 | `image` is `C:\Windows\system32\cleanmgr.exe` |

The patterns were tested beforehand on the real paths (Windows values arrive with doubled backslashes) and refuse `C:\Windows\Temp\evil.ps1` and a `cleanmgr.exe` outside `system32`. One 92213 alert created by `powershell.exe` during the UC-02 test (IRIS 473) is not covered: its file is not known, so it is not treated as noise.

Installation: original saved as `local_rules.xml.bak-orig`; new file copied with `docker cp`, owner `wazuh:wazuh`, mode 660 as the original; `wazuh-analysisd -t` returned 0; `wazuh-control restart` inside the container (the rules directory is in the `wazuh_etc` volume, so no recreation is needed).

| Test (15:16 UTC onwards) | Result |
|---|---|
| `wazuh-control status`, `ossec.log` | `analysisd`, `remoted`, `integratord` running; no new error |
| `powershell.exe -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA` on target-win (answer `target-win\moadh`) | `Rule: 100012 (level 3)` twice and `Rule: 92057 (level 12)`; no 92201 |
| IRIS | One new alert, rule 92057; none for the test files |
| Rootcheck | Not forced: Wazuh does not always alert again on a known finding; rule 100011 is checked at the next periodic scan |

Limit for the report: a file named exactly `__PSScriptPolicyTest_x.y.ps1` in a Temp folder no longer raises 92201; its execution is still covered by other rules (92057 for UC-02).

## 5. Problems met and how they were handled

| Problem | Handling |
|---|---|
| Phase 2 branch condition "is empty" on a missing field did not stop its branch | `equals` tested on a separate workflow: reliable; branches only on values always present |
| Suricata alerts, destinations and DNS domains not looked up in MISP | Lookup on a list of five values, tested on MISP alone then end to end |
| Kali's address is a MISP indicator, so every lab attack gets the MISP points | Redesign agreed in `docs/integration-laptop1-laptop2.md`; Kali's attributes deleted and the C2 address 10.10.30.66 added (step 3.4) |
| Indexer certificate valid for the name `wazuh.indexer` only | Laptop 2 uses that name through its `hosts` file and checks `root-ca.pem` |
| Port 9200 open to the whole SOC link; `ufw` does not filter Docker ports | `DOCKER-USER` rules applied by a systemd service after Docker, tested from both laptops and after a reboot |
| Filebeat's archive setting is reset when the manager container is recreated, and Filebeat cannot be restarted alone | `archives.sh`: recreate first, then edit Filebeat and restart the same container |
| Sysmon network connections not looked up in MISP (found by laptop 2) | `win.eventdata.sourceIp` and `destinationIp` added to the lookup and the IRIS context (step 3.1b) |
| 464 alerts left "New" in IRIS after the session | Closed through the API in three checked modes, with a resolution per rule (step 3.6c) |
| 458 alerts sent to Shuffle on the session day, about 430 of them noise (SCA, rootcheck, PowerShell's own files, Disk Cleanup) | Noise measured by rule and agent, proven on samples, lowered by five child rules; threshold kept at 7 |
| A first count by level compared levels as text, so levels 10 to 15 were missed | Corrected with a numeric comparison (`lv+0`) |
