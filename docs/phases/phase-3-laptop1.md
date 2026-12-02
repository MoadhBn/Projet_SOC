# Phase 3: AI engine, Shuffle side (laptop 1)

Status: started 2 December 2026, laptop 1 alone. Steps 3.0 to 3.2 done (preparation that needs neither laptop 2 nor the joint session). The interface with the analysis API is proposed in `docs/integration-laptop1-laptop2.md`, to be agreed with laptop 2 before the playbook calls the API.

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
| 3.6 | Joint session: real alerts given to laptop 2, normal activity recorded | waiting for the joint session |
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

## 5. Problems met and how they were handled

| Problem | Handling |
|---|---|
| Phase 2 branch condition "is empty" on a missing field did not stop its branch | `equals` tested on a separate workflow: reliable; branches only on values always present |
| Suricata alerts, destinations and DNS domains not looked up in MISP | Lookup on a list of five values, tested on MISP alone then end to end |
| Kali's address is a MISP indicator, so every lab attack gets the MISP points | Redesign proposed in `docs/integration-laptop1-laptop2.md`, applied after agreement |
