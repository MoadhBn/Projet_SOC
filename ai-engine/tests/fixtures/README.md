# Test fixtures

Request bodies of the analysis API (`{"alert": ..., "misp_attributes": ...}`), as Shuffle will post them.

Two are **real alerts** from the joint session of 2 December 2026 (the indexer document's `_source`). The others are **hand-written** in the Wazuh 4.14.9 format (rule identifiers, levels and ATT&CK mappings of the use cases); their identifiers, timestamps and some values are invented, to be replaced by real lab alerts.

Kali's address (10.10.30.10) is not a MISP indicator any more (`docs/integration-laptop1-laptop2.md`, section 2): only the T-05 fixture has a MISP match.

| File | Use case | Origin | MISP |
|---|---|---|---|
| `ssh_bruteforce_5712.json` | UC-01, rule 5712, level 10 | hand-written (the real alert of 2 December is not exported yet) | empty list |
| `powershell_encoded_92057.json` | UC-02, rule 92057, level 12 | **real** (agent 002 `target-win`, `powershell.exe -NoProfile -EncodedCommand` of `whoami`; Windows account name replaced by `labuser`) | empty list |
| `web_sqli_31103.json` | UC-03, rule 31103, level 7 | hand-written (rule identifier and level to confirm on a real alert) | empty list |
| `suricata_scan_86601.json` | UC-04, rule 86601, level 3 | **real** (OPNsense agent 003, Kali scan of database ports) | `null` (lookup made with `none`) |
| `c2_connection_t05.json` | T-05 / UC-08, Sysmon network connection (event 3) from `target-win` to the lab C2 address 10.10.30.66, port 443 | hand-written: rule `100100`, level 12 and port 443 are **placeholders** until laptop 1 writes the T-05 rule (`phase-3-laptop1.md`, step 3.5b) and the OPNsense rule fixes the port; Sysmon field names follow the 92057 alert's naming | one attribute, `ip-dst` 10.10.30.66 |
