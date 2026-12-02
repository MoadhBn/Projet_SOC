# Interface between laptop 1 and laptop 2

Status: **proposed by laptop 1 on 2 December 2026, to be agreed by laptop 2.** Each point is marked "agreed" once both sides accept it; nothing that changes what the other laptop receives is applied before.

This file fixes what crosses the cable between the SOC (laptop 1: Wazuh, Shuffle, MISP, DFIR-IRIS) and the AI engine (laptop 2: analysis API, Ollama). Details of each side stay in its phase journals.

## 1. Calls from Shuffle to the analysis API (exchange 6)

| Point | Proposal | Reason | Status |
|---|---|---|---|
| Body | `{"alert": $exec.all_fields, "misp_attributes": $misp_lookup.body.response.Attribute}`, as in `ai-engine/app/alert.py` | Already defined by laptop 2; same variables as the working IRIS node | agreed (laptop 2, step A.1) |
| Two calls | `POST /analyze`: trimming, MISP, anomaly, base score, `level`, `respond_before_llm`, without the language model, answer in about a second. Then `POST /explain` with the same body: explanation, label, final score, `level`, `respond` | The explanation takes 12 to 27 s; the response to a high base score must not wait (BNF-01, `respond_before_llm` in `app/scoring.py`) | proposed |
| `level` | Always present, one of `low`, `medium`, `high` | Shuffle branches with `equals` on it: tested reliable (`docs/phases/phase-3-laptop1.md`, step 3.0); a missing field is not reliable | proposed |
| Score detail | Always returned (severity, MISP, anomaly, LLM, base, final), copied into the IRIS case | BNF-05, BF-14 | proposed |
| Address | API listening on `10.10.10.20:8000` (not `localhost`); Windows firewall of laptop 2 allows only 10.10.10.10 on that port | Shuffle runs in the soc VM | proposed |
| Authentication | Header `X-API-Key`, one key for Shuffle, kept outside the repository on both sides | BNF-02: one key per integration | proposed |
| Timeouts | Shuffle waits 10 s for `/analyze`, 90 s for `/explain` (model loading included) | Measured times on laptop 2 | proposed |
| API down | Shuffle still creates the IRIS alert, marked "analysis unavailable"; no automatic response | An incident is never lost; no action without a score | proposed |

## 2. MISP test indicators

Current state (phase 2): event 1 holds `ip-src` and `ip-dst` 10.10.30.10 (Kali) and `domain` malicious.test.lab.

Problem: every attack of the lab comes from Kali, so every alert gets the 25 MISP points (SSH brute force 33 becomes 58, SQL injection 23 becomes 48, Suricata scan 10 becomes 35). MISP then recognises the attacking machine instead of measuring threat intelligence, and the calibration of the thresholds is biased.

| Point | Proposal | Status |
|---|---|---|
| Kali's address | Removed from MISP | proposed |
| T-05 indicator | A second address on Kali used only as a "command and control" destination, for example 10.10.30.66, as `ip-dst`; `malicious.test.lab` resolves to it (host override on OPNsense) | proposed; the address and how Suricata sees a blocked outgoing connection to check on laptop 2 |
| Lookup | Source, destination (both namings) and DNS domain: done on laptop 1 (step 3.1) | done |
| Consequence for laptop 2 | `tests/fixtures/ssh_bruteforce_5712.json` without MISP attributes; calibration note of `phase-3-laptop2.md` already assumes no MISP match for SSH | to do by laptop 2 after agreement |

## 3. Raw activity for the anomaly model

| Point | Proposal | Status |
|---|---|---|
| Source | Wazuh archives enabled on the soc VM (`logall_json`, Filebeat archives, index `wazuh-archives-*`) while normal activity is recorded and during the scenarios | recommended by laptop 2 (step 8); proposed |
| Retention | Archive indices deleted after 7 days (index policy); disk checked before and after the recording (44 GB free on 2 December) | proposed |
| Access | Indexer user for the AI engine, read only on `wazuh-alerts-*` and `wazuh-archives-*`; laptop 2 reaches `10.10.10.10:9200`; password kept outside the repository | proposed |

## 4. Grouping of repeated alerts (BF-04)

| Option | For | Against |
|---|---|---|
| In Shuffle (cache of the Shuffle Tools app, key rule + source, time window) | As in the brief | Hard to test; state in Shuffle |
| In the analysis API (small table, same key and window), returning `group_key` and `new_group` (`true` / `false`) | Tested Python code, like the rest of the API; Shuffle only branches with `equals` | Deviation from the brief to state in the report |

Proposal: in the analysis API, Shuffle adds new alerts of an existing group to the same IRIS case. Status: to decide together.

## 5. Joint session

| What | Who |
|---|---|
| Real alerts of UC-01, UC-02, UC-04 (and UC-03 if possible) exported from Wazuh as JSON, without secrets, for the fixtures and the model comparison on 20 to 30 alerts | laptop 1 gives them, laptop 2 commits them |
| Field names of Suricata and Sysmon alerts checked on real alerts | both |
| Period of normal activity recorded for the anomaly model | both |
| `http://10.10.10.20:8000/health` reached from the soc VM | both |

## 6. Who changes what

| Files | Owner |
|---|---|
| `ai-engine/`, `docs/phases/*-laptop2.md`, `infra/laptop2-*` | laptop 2 |
| `shuffle/`, `infra/laptop1-soc/`, `docs/phases/*-laptop1.md` | laptop 1 |
| This file, `docs/PROJECT_STATUS.md` | both, each in its own sections; always `git pull --rebase` first |
