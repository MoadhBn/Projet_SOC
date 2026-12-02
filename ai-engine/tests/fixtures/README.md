# Test fixtures

Request bodies of the analysis API (`{"alert": ..., "misp_attributes": ...}`), as Shuffle will post them.

**Hand-written**, following the Wazuh 4.14.9 alert format (rule identifiers, levels and ATT&CK mappings of the use cases; Suricata fields named as in eve.json). Identifiers, timestamps and some values are invented. Replace them with real lab alerts after the joint session.

| File | Use case | MISP |
|---|---|---|
| `ssh_bruteforce_5712.json` | UC-01, rule 5712, level 10 | two attributes (Kali 10.10.30.10) |
| `powershell_encoded_92057.json` | UC-02, rule 92057, level 12: **real alert** from the joint session of 2 December 2026 (agent 002 `target-win`, `powershell.exe -NoProfile -EncodedCommand` of `whoami`), the indexer document's `_source`; the Windows account name replaced by `labuser` | empty list (not taken from the real run) |
| `web_sqli_31103.json` | UC-03, rule 31103, level 7 (rule identifier and level to confirm on a real alert) | one attribute (Kali) |
| `suricata_scan_86601.json` | UC-04, rule 86601, level 3: **real alert** from the joint session of 2 December 2026 (OPNsense agent 003, Kali scan of database ports), the indexer document's `_source` | `null` (lookup made with `none`) |
