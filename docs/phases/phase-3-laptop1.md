# Phase 3: AI engine, Shuffle side (laptop 1)

Status: started 2 December 2026. Steps 3.0 to 3.3 done; joint session of 2 December done on the laptop 1 side (3.6): cable, agents, UC-02 checked up to IRIS, alert noise measured and tuned. Remaining before the playbook calls the API: MISP indicators (3.4), indexer access and archives (3.5), T-05 rule (3.5b).

This file is the journal of phase 3 on laptop 1.

## 1. Objective

On laptop 1, phase 3 connects the Shuffle playbook to the analysis API of laptop 2 (exchange 6): the playbook sends each enriched alert, receives the score and the decision, and handles the alert according to the level (low: archived with its explanation; medium and high: IRIS case with the score detail; high: response in phase 4). Repeated alerts are grouped (BF-04).

## 2. Plan

| Step | Content | Status |
|---|---|---|
| 3.0 | Shuffle branch conditions tested on a separate workflow | done |
| 3.1 | MISP lookup on source, destination and DNS domain | done |
| 3.2 | Services restart by themselves (BNF-06) | done (checked, nothing to change) |
| 3.3 | Interface with the analysis API agreed with laptop 2 | agreed on 2 December (four amendments, section 6 of the interface file) |
| 3.4 | MISP test indicators redesigned | agreed, to do |
| 3.5 | Wazuh archives and read-only indexer access for the anomaly model, port 9200 limited to 10.10.10.20 | agreed, to do |
| 3.5b | Wazuh custom rule and CDB list for T-05 and UC-08 (Sysmon events 3 and 22) | agreed, to do |
| 3.6 | Joint session, laptop 1 side: cable, agents, use cases checked up to IRIS | done (2 December); normal activity not recorded yet (needs 3.5) |
| 3.6b | Tuning of the alerts sent to Shuffle (noise measured at the joint session) | done (2 December) |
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

### Step 3.2: services restart by themselves (done, 2 December 2026)

| Check | Result |
|---|---|
| `systemctl is-enabled docker containerd` | `enabled`, `enabled` |
| Restart policy of the 18 containers | Wazuh, DFIR-IRIS and MISP `always`; Shuffle `unless-stopped` |

BNF-06 is met for the services: they start with the VM and after a crash. `unless-stopped` only leaves down a container stopped by hand. Nothing changed.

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
| Kali's address is a MISP indicator, so every lab attack gets the MISP points | Redesign proposed in `docs/integration-laptop1-laptop2.md`, applied after agreement |
| 458 alerts sent to Shuffle on the session day, about 430 of them noise (SCA, rootcheck, PowerShell's own files, Disk Cleanup) | Noise measured by rule and agent, proven on samples, lowered by five child rules; threshold kept at 7 |
| A first count by level compared levels as text, so levels 10 to 15 were missed | Corrected with a numeric comparison (`lv+0`) |
