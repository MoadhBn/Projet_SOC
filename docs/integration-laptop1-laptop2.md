# Interface between laptop 1 and laptop 2

Status: **proposed by laptop 1 on 2 December 2026, answered by laptop 2 on 2 December 2026.** Each point is marked "agreed" once both sides accept it; nothing that changes what the other laptop receives is applied before. "Agreed (laptop 2 detail)" means laptop 2 accepts and adds a detail that laptop 1 still has to confirm; points added by laptop 2 are marked "proposed by laptop 2".

This file fixes what crosses the cable between the SOC (laptop 1: Wazuh, Shuffle, MISP, DFIR-IRIS) and the AI engine (laptop 2: analysis API, Ollama). Details of each side stay in its phase journals.

## 1. Calls from Shuffle to the analysis API (exchange 6)

| Point | Proposal | Reason | Status |
|---|---|---|---|
| Body | `{"alert": $exec.all_fields, "misp_attributes": $misp_lookup.body.response.Attribute}`, as in `ai-engine/app/alert.py` | Already defined by laptop 2; same variables as the working IRIS node | agreed (laptop 2, step A.1) |
| Two calls | `POST /analyze`: trimming, MISP, anomaly, base score, `level`, `respond_before_llm`, without the language model, answer in about a second. Then `POST /explain` with the same body: explanation, label, final score, `level`, `respond` | The explanation takes 12 to 27 s; the response to a high base score must not wait (BNF-01, `respond_before_llm` in `app/scoring.py`) | agreed |
| `level` | Always present, one of `low`, `medium`, `high` | Shuffle branches with `equals` on it: tested reliable (`docs/phases/phase-3-laptop1.md`, step 3.0); a missing field is not reliable | agreed. Laptop 2 detail: in `/analyze` it is the level of the base score, in `/explain` the final level |
| Score detail | Always returned (severity, MISP, anomaly, LLM, base, final), copied into the IRIS case | BNF-05, BF-14 | agreed |
| Address | API listening on `10.10.10.20:8000` (not `localhost`); Windows firewall of laptop 2 allows only 10.10.10.10 on that port | Shuffle runs in the soc VM | agreed |
| Authentication | Header `X-API-Key`, one key for Shuffle, kept outside the repository on both sides | BNF-02: one key per integration | agreed (laptop 2 detail): the key is in an ignored `.env` on laptop 2 and exchanged in person at the joint session, never through the repository; `GET /health` answers without a key (it returns no data), so the link can be checked first |
| Timeouts | Shuffle waits 10 s for `/analyze`, 90 s for `/explain` (model loading included) | Measured times on laptop 2 | agreed (model timeout inside the API: 60 s) |
| API down | Shuffle still creates the IRIS alert, marked "analysis unavailable"; no automatic response | An incident is never lost; no action without a score | agreed. Same rule when only the model fails: `/explain` still answers, with no explanation and an `error` field |

## 2. MISP test indicators

Current state (phase 2): event 1 holds `ip-src` and `ip-dst` 10.10.30.10 (Kali) and `domain` malicious.test.lab.

Problem: every attack of the lab comes from Kali, so every alert gets the 25 MISP points (SSH brute force 33 becomes 58, SQL injection 23 becomes 48, Suricata scan 10 becomes 35). MISP then recognises the attacking machine instead of measuring threat intelligence, and the calibration of the thresholds is biased.

| Point | Proposal | Status |
|---|---|---|
| Kali's address | Removed from MISP | agreed; **done on laptop 1** on 2 December (`phase-3-laptop1.md`, step 3.4; `restSearch` on 10.10.30.10 returns nothing). Consequence noted by laptop 2: SSH brute force (T-01) keeps a base score of 33 without MISP, so it reaches "high" through the calibration of the thresholds and the model's label |
| T-05 indicator | A second address on Kali used only as a "command and control" destination, for example 10.10.30.66, as `ip-dst`; `malicious.test.lab` resolves to it (host override on OPNsense) | agreed (laptop 2 detail): OPNsense needs two new rules on TARGETS, done by laptop 2: targets to 10.10.30.66 on one port only, and DNS from the targets to the firewall (neither is allowed today). Still to check on laptop 2: how Suricata sees this outgoing connection. MISP side **done on laptop 1** on 2 December: `ip-dst` 10.10.30.66 added, `domain` kept (step 3.4) |
| Lookup | Source, destination (both namings) and DNS domain: done on laptop 1 (step 3.1) | done |
| Consequence for laptop 2 | `tests/fixtures/ssh_bruteforce_5712.json` without MISP attributes; calibration note of `phase-3-laptop2.md` already assumes no MISP match for SSH | agreed: laptop 2 removes the Kali attributes from the SSH and web fixtures and adds a T-05 fixture (connection to 10.10.30.66) so that the MISP match stays tested |

## 3. Raw activity for the anomaly model

| Point | Proposal | Status |
|---|---|---|
| Source | Wazuh archives enabled on the soc VM (`logall_json`, Filebeat archives, index `wazuh-archives-*`) while normal activity is recorded and during the scenarios | agreed |
| Retention | Archive indices deleted after 7 days (index policy); disk checked before and after the recording (44 GB free on 2 December) | agreed |
| Access | Indexer user for the AI engine, read only on `wazuh-alerts-*` and `wazuh-archives-*`; laptop 2 reaches `10.10.10.10:9200`; password kept outside the repository | agreed (laptop 2 details): port 9200 accepts only 10.10.10.20 from the SOC link; laptop 2 checks the indexer's certificate with Wazuh's root certificate (`root-ca.pem`, public, given at the joint session) instead of disabling verification |

Laptop 1, 2 December 2026: **done** (`phase-3-laptop1.md`, step 3.5). User `ai-engine` (role `ai_engine_read`: `read` on `wazuh-alerts-*` and `wazuh-archives-*`, nothing else), password given by hand; port 9200 reachable from 10.10.10.20 only (tested from both laptops, persistent after a reboot); the indexer certificate holds only the name `wazuh.indexer`, so laptop 2 maps it to 10.10.10.10 in its `hosts` file and verifies with `root-ca.pem` (given by hand). Archives: `archives.sh on|off|status` on the soc VM, policy `soc-archives-7d` attached to new archive indices; tested on and off, left **off** until the recording of normal activity.

## 4. Grouping of repeated alerts (BF-04)

| Option | For | Against |
|---|---|---|
| In Shuffle (cache of the Shuffle Tools app, key rule + source, time window) | As in the brief | Hard to test; state in Shuffle |
| In the analysis API (small table, same key and window), returning `group_key` and `new_group` (`true` / `false`) | Tested Python code, like the rest of the API; Shuffle only branches with `equals` | Deviation from the brief to state in the report |

Proposal: in the analysis API, Shuffle adds new alerts of an existing group to the same IRIS case. Status: **agreed by laptop 2**, with these details (to confirm by laptop 1):

| Detail | Proposal by laptop 2 | Reason |
|---|---|---|
| Where | `/analyze` returns `group_key`, `new_group` (the strings `"true"` or `"false"`, for `equals`) and `group_count` (alerts in the group so far) | Decided in the fast call, before any response |
| Key | Wazuh rule identifier plus source address; the agent identifier when the alert has no source address | Brief: "same rule, same origin" |
| Window | A group stays open while its alerts arrive less than 10 minutes apart | Same length as the anomaly windows; to adjust on the scenarios |
| `/explain` | Called by Shuffle only when `new_group` is `"true"` | Ollama explains one alert at a time (about 15 s each): a scan giving 10 alerts would otherwise queue 150 s and exceed the 90 s timeout |
| State | Kept in memory by the API; a restart of the API opens new groups | Lightest; a lost group only means one more IRIS case |

## 5. Joint session

| What | Who |
|---|---|
| Real alerts of UC-01, UC-02, UC-04 (and UC-03 if possible) exported from Wazuh as JSON, without secrets, for the fixtures and the model comparison on 20 to 30 alerts | laptop 1 gives them, laptop 2 commits them |
| Field names of Suricata and Sysmon alerts checked on real alerts | both |
| Period of normal activity recorded for the anomaly model | both |
| `http://10.10.10.20:8000/health` reached from the soc VM | both |
| Added by laptop 2: normal activity needs at least 5 hours (30 windows of 10 minutes per machine, an estimate), with the link up the whole time: plan a long session or let the recording run | both |
| Added by laptop 2: API key and indexer password exchanged in person, never through the repository | both |
| Added by laptop 2: T-05 rules on OPNsense (section 2) in place and tested | laptop 2 |

Status: agreed, with the laptop 2 additions to confirm by laptop 1.

Before the session (proposed by laptop 2):

| Laptop | Ready before the joint session |
|---|---|
| Laptop 2 | `/analyze`, `/explain`, grouping and the API key; Windows firewall rule; memory measured with the four lab VMs, Ollama with Gemma 3 4B and the API running together (never tested yet) |
| Laptop 1 | MISP indicators redesigned; read-only indexer user; archives and retention configured but switched off until the recording |

## 6. Confirmation by laptop 1 (2 December 2026)

Every laptop 2 detail above is confirmed by laptop 1. Four amendments were agreed in person on 2 December; laptop 2 marks them "agreed" here when they are in the code:

| Amendment | Replaces | Reason |
|---|---|---|
| `/analyze` returns an `analysis_id`; `/explain` receives it and only adds the label points to the stored base score, without computing trimming, MISP or anomaly again | `/explain` "with the same body" | The anomaly window moves in the 15 to 30 s between the calls: a recomputed base could differ from the one that triggered the response; the final score must always equal base plus label (BF-14) |
| The API listens on `0.0.0.0:8000`; the Windows firewall rule allows only 10.10.10.10 on that port | Listening on `10.10.10.20:8000` | 10.10.10.20 exists only while the Ethernet card is up; bound to it, the API would not start otherwise. Same protection through the firewall |
| Shuffle calls `/analyze` for every alert, also inside an existing group, and starts the response whenever `respond_before_llm` is `"true"` (blocking is idempotent); only `/explain` is limited to new groups | Implicit: nothing done for alerts of an existing group | A group opened at medium level must still get a response if a later alert of it is high |
| T-05 and UC-08 detection: custom Wazuh rule with a CDB list (C2 address and `malicious.test.lab`) on Sysmon network connections (event 3) and DNS queries (event 22), done by laptop 1 | Nothing: no default rule alerts on these events | Without a Wazuh alert nothing reaches Shuffle, whatever MISP holds |

Laptop 2, 2 December 2026: the first three amendments are **agreed and in the code** (`ai-engine/app/main.py`, `phase-3-laptop2.md` section 11). `/analyze` answers every alert in full, including `respond_before_llm`, also inside an existing group. The API runs on `0.0.0.0:8000`, the Windows firewall allows only 10.10.10.10, and the soc VM reached `GET /health` (200). For Shuffle:

| Call | Body | Header | Branch on |
|---|---|---|---|
| `POST http://10.10.10.20:8000/analyze` | `{"alert": $exec.all_fields, "misp_attributes": $misp_lookup.body.response.Attribute}` | `X-API-Key` | `respond_before_llm` equals `true`; `new_group` equals `true` (then `/explain`) |
| `POST http://10.10.10.20:8000/explain` | `{"analysis_id": "<analysis_id from /analyze>"}` | `X-API-Key` | `respond` equals `true` (response if not already started) |

Both answers carry `score` (severity, misp, anomaly, llm, base, final) and `level`; `/explain` adds `label`, `summary`, `justification` and `error`. A restart of the API forgets the stored analyses (`/explain` then answers 404) and the open groups. The anomaly component is 0 until the API reads the indexer.

Point for laptop 1 (laptop 2, 2 December 2026): the MISP lookup (step 3.1) does not read `data.win.eventdata.destinationIp`. A T-05 alert raised on a Sysmon network connection (event 3) would get no MISP match on 10.10.30.66; adding it as a sixth value of the lookup's list would cover it. The API already reads it (`phase-3-laptop2.md`, section 12).

Laptop 1, 2 December 2026: **done**. The lookup now has seven values, with `win.eventdata.sourceIp` and `destinationIp`; the IRIS context takes the addresses from any of the three namings. Tested with a Sysmon event 3 alert to 10.10.30.66: MISP match `ip-dst` (`phase-3-laptop1.md`, step 3.1b). The API key was received in person on 2 December.

Laptop 1 notes on its own tasks:

- Port 9200 limited to 10.10.10.20: Docker's published ports bypass `ufw`; the filter goes in iptables' `DOCKER-USER` chain on the soc VM, made persistent.
- `root-ca.pem`: the indexer certificate was generated for the name `wazuh.indexer`; laptop 1 checks whether it also holds the address 10.10.10.10 before the session and tells laptop 2 which name to use.
- Normal activity: 5 hours is exactly the 30-window minimum of `app/anomaly.py`; laptop 1 suggests 8 hours or a night, with real activity (SSH logins, DVWA browsing, ordinary Windows use), so that one gap does not stop the training.

## 7. Who changes what

| Files | Owner |
|---|---|
| `ai-engine/`, `docs/phases/*-laptop2.md`, `infra/laptop2-*` | laptop 2 |
| `shuffle/`, `infra/laptop1-soc/`, `docs/phases/*-laptop1.md` | laptop 1 |
| This file, `docs/PROJECT_STATUS.md` | both, each in its own sections; always `git pull --rebase` first |

Status: agreed.

## 8. Response target and protected list (phase 4)

Status: **proposed by laptop 2 on 3 December 2026**, to be confirmed by laptop 1. Nothing is changed in the API before.

The brief (section 7) asks that the response depend on the attack type, that the blocked address always be the one outside the protected zone, and (section 8) that SOC machines and essential equipment never be blocked automatically. Proposal: the API decides **what** to do and **which address**, from trusted fields only (validated addresses, never attacker-written text); Shuffle only executes.

| Point | Proposal | Reason |
|---|---|---|
| Protected networks | 10.10.10.0/24 (SOC link: soc VM, both hosts, firewall), 10.10.20.0/24 (targets: monitored machines are never blocked, brief section 7), the firewall's own addresses 10.10.20.1 and 10.10.30.1, loopback; configurable on laptop 2 (`SOC_PROTECTED_NETS`) | Everything we own is protected; only the attack zone and outside addresses can be blocked |
| Choice | Source address outside the protected networks: block the source (brute force, scan, web attack). Otherwise destination outside: block the destination (connection to a malicious address, T-05). Otherwise, an alert on a monitored machine: host response (Wazuh active response, step 4.4). Otherwise: none | Brief, section 7 table, decided from the addresses rather than from rule names, so a new rule needs no change |
| New fields in `/analyze` and `/explain` | `response_action`: `block_ip`, `host_response` or `none` (string, for `equals`); `block_ip`: the address, or `""`; `response_reason`: one short sentence for the IRIS case | Shuffle branches with `equals` |
| When to act | Unchanged: on `respond_before_llm` = `true` (or `respond` = `true` after `/explain`) **and** `response_action` = `block_ip` | The level decides whether to act, the action decides how |
| Block call | `POST https://10.10.10.254/api/firewall/alias_util/add/SOC_BLOCKLIST`, body `{"address": "<block_ip>"}`, key of the OPNsense user `shuffle-api` (single privilege "Diagnostics: PF Table IP addresses"; given in person); answer `{"status":"done"}` (`phase-4-laptop2.md`, step 4.1) | Tested on the lab |
| Unblock | Same with `.../delete/SOC_BLOCKLIST`, after a delay; proposed 15 minutes for the lab, returned by the API as `block_minutes` so there is one place to change it | Temporary block (brief, section 8) |
| Second barrier | Shuffle refuses to block an address in the same protected networks even if asked (a copy of the list in the playbook) | A bug in one place cannot block the SOC |
| Firewall reboot | External alias entries are lost at reboot (OPNsense manual): a block ends early, never lasts longer | Acceptable: fails open, stated in the report |
| Already open connection | The manual warns that an existing state may outlive a new block; for the lab attacks (new connections), not needed; to note in the report | |
