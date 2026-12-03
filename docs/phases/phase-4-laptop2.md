# Phase 4: response and supervision (laptop 2)

Status: started on 3 December 2026, while the last steps of phase 3 wait for laptop 1 (indexer access, T-05 rule, playbook calls) and for the joint recording of normal activity.

This file is the journal of phase 4.

## 1. Objective

Make the automatic response possible and safe on the laptop 2 side: Shuffle (laptop 1) blocks and unblocks addresses on the OPNsense firewall through its API, with a key that can do nothing else; a blocked address is really cut off; the guardrails of the brief (section 8) hold: temporary and reversible blocks, protected addresses never blocked, cancel link.

## 2. Why it is built this way

- **Block list instead of rule changes.** The firewall already has, at the top of TARGETS and ATTACK, a block rule on the alias `SOC_BLOCKLIST` (phase 0). The response only adds or removes an address in that alias; the rules never change. An alias of type External holds its entries outside the saved configuration, so a block costs no configuration change and no reload of the rules.
- **A dedicated API user.** OPNsense API keys belong to a local user and carry that user's privileges. A user created only for Shuffle, with the single privilege that covers the alias API, follows BNF-02 ("one API key per integration with minimal rights"). The key is given to laptop 1 in person and stored in Shuffle, never in the repository.
- **Known limits of the External alias** (OPNsense manual, Aliases): its entries are lost when the firewall reboots, and a connection already open from an address may stay open after the address is blocked (existing state); the manual suggests removing the state. Both are recorded for the guardrails and the cancel link.

Sources: OPNsense manual (Aliases: External type, `alias_util` example, persistence; Use the API: key and secret, HTTP basic authentication; Users: privileges by user or group), OPNsense firewall API reference (`alias_util` commands), and the controller source `AliasUtilController.php` in `opnsense/core` (add and delete need POST with the field `address`; both answer `{"status": "done"}` or `{"status": "failed"}`; add also answers `not_an_address` or "nonexistent alias").

## 3. Plan

| Step | Content | Needs laptop 1 |
|---|---|---|
| 4.1 | API user for Shuffle, minimal privilege, key; block and unblock tested by hand from the SOC network | no |
| 4.2 | Protected list (addresses never blocked) and where it is enforced | to agree |
| 4.3 | Shuffle playbook: block on `respond_before_llm` or `respond`, unblock after a delay, cancel link | yes (laptop 1) |
| 4.4 | Wazuh active response on the targets (attack on the machine itself) | yes |
| 4.5 | Dashboards and indicators | yes |

## 4. Steps

### Step 4.1: API user and manual block test (done on 3 December 2026, one check pending)

Settings applied by Moadh in the OPNsense web interface, tests run on the laptop 2 host, target-win and Kali.

| Item | Setting | Reason |
|---|---|---|
| User | `shuffle-api` (UID 2000), local, **Scrambled Password** ticked, login shell default (none), no group, full name "Shuffle", comment "Shuffle: SOC_BLOCKLIST only" | API keys belong to a user; nobody logs in as it |
| Privilege | Only **"Diagnostics: PF Table IP addresses"** (`page-diagnostics-tables`), whose match list is exactly `ui/firewall/alias_util/*` and `api/firewall/alias_util/*` (System > Access > Privileges, search "alias") | The narrowest privilege covering the block list API. "Firewall: Alias: Edit" and "Firewall: Aliases" (`ui/firewall/alias/*`, `api/firewall/alias/*`) would also let the key change alias definitions, so they were not given. Not found in the firewall ACL file of `opnsense/core`; read in the GUI of this firewall |
| Key | Created in the user's API section, downloaded once as a file with `key=` and `secret=`; kept on laptop 2 in `ai-engine/secrets/` (ignored by git) for the test, then given to laptop 1 in person | The secret cannot be downloaded again |
| Calls | `GET /api/firewall/alias_util/list/SOC_BLOCKLIST`, `POST .../add/SOC_BLOCKLIST` and `POST .../delete/SOC_BLOCKLIST` with `{"address": "<address>"}` | Source of the controller |
| Test address | 10.10.30.66 (the T-05 C2 address) | Tests both block rules: TARGETS (destination in the list) and ATTACK (source in the list) |
| TLS in the test | The firewall's web certificate is self-signed for its host name; the manual test uses `curl -k`. How Shuffle trusts this certificate is settled in step 4.3 | Open point, not hidden |

The key was generated in System > Access > Users (key button of `shuffle-api`, "Generate and download API key?"); the browser saved it as `soc-fw.lab.local_shuffle-api_apikey.txt`, stored as `ai-engine/secrets/opnsense-shuffle-api.txt` (ignored by git). The test script (kept outside the repository) reads the file, never prints the secret and calls `curl.exe -k`.

| Test | Result |
|---|---|
| `GET .../alias_util/list/SOC_BLOCKLIST` | HTTP 200, `{"total":0,"rowCount":0,"current":1,"rows":[]}` |
| `POST .../alias_util/add/SOC_BLOCKLIST`, `{"address":"10.10.30.66"}` | HTTP 200, `{"status":"done"}` |
| Blocked: target-win `Test-NetConnection 10.10.30.66 -Port 443` | `TcpTestSucceeded : False` (TARGETS block rule, address as destination) |
| Blocked: Kali `ping -c 2 -I 10.10.30.66 10.10.20.20` | 2 sent, 0 received (ATTACK block rule, address as source) |
| Blocked: Kali `ping -c 2 10.10.20.20` (from 10.10.30.10) | 2 received, TTL 63: only the listed address is cut off |
| `POST .../alias_util/delete/SOC_BLOCKLIST`, `{"address":"10.10.30.66"}` | HTTP 200, `{"status":"done"}` |
| Unblocked: target-win `Test-NetConnection 10.10.30.66 -Port 443` | `TcpTestSucceeded : True`; Kali's `nc -lvnp 443` shows the connection from 10.10.20.10 |

This answers the open point of the brief's section 12 on the OPNsense API calls: add and delete are both `POST /api/firewall/alias_util/<add|delete>/SOC_BLOCKLIST` with `{"address": "<address>"}`, answer `{"status":"done"}`, and take effect at once, without applying the rules.

Residual risk, kept for the report: the privilege is not limited to one alias. A stolen key could add or remove runtime entries of other Host, Network or External aliases (for example `WAZUH_MANAGER`), not change their definitions, rules or anything else; entries added this way disappear at the next reboot. Mitigation: the key exists only in Shuffle (and on laptop 2 for this test), and the firewall's web interface and API are reachable only from the SOC network (rule 9).

| Same key outside its privilege: `GET /api/firewall/alias/search_item`, `GET /api/core/firmware/status` | HTTP 403 and HTTP 403: refused |

Pending: the key's hand-over to laptop 1 (in person) and its removal from the browser's downloads folder.

### Step 4.2: response target and protected list (proposed, waiting for laptop 1)

Proposal written in `docs/integration-laptop1-laptop2.md`, section 8, on 3 December 2026: the API returns `response_action` (`block_ip`, `host_response`, `none`), `block_ip`, `response_reason` and `block_minutes`, chosen from validated addresses against the protected networks (SOC link, targets, firewall addresses, loopback); Shuffle keeps a copy of the protected list as a second barrier. Applied in `ai-engine/` once laptop 1 agrees.
