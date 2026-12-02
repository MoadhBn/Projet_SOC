# Phase 1: detection base (laptop 2)

Status: laptop 2 side done on 16 October 2026 (steps 1.1 to 1.5b); enrolment of the three agents (step 1.5) done on 2 December 2026 at the joint session. First use cases (step 1.6): UC-04, UC-01 and UC-02 done on 2 December 2026. **Phase 1 done.**

This file is the journal of phase 1.

## 1. Objective

Make the lab observable: every attack of the test scenarios must leave a trace that reaches Wazuh and raises an alert. Milestone: séance 4 (first progress evaluation), where the detection base must work.

Phase 1 is finished when:

- the Wazuh agents of both targets and of the firewall report to the Wazuh manager on laptop 1;
- Sysmon events from the Windows target and Suricata network alerts arrive in Wazuh;
- the first use cases raise alerts (at least UC-01 SSH brute force, UC-02 encoded PowerShell, UC-04 port scan).

## 2. Why it is built this way

### Two complementary sources of detection

| Source | Sees | Misses |
|---|---|---|
| Host telemetry (Wazuh agent, Sysmon, system logs) | What happens on the machine: processes, command lines, logins, file changes, web server logs | Traffic that never touches a monitored machine |
| Network detection (Suricata on the firewall) | Traffic crossing the firewall between zones: scans, exploit attempts, known malicious patterns | Traffic inside one zone, content of encrypted connections, what happens after a payload runs |

Neither source is enough alone. A port scan is obvious on the network and almost invisible on the host; an encoded PowerShell command is the opposite. Wazuh brings both into one place, which is the base of the rest of the pipeline.

### Sysmon

Windows' own event log records logins and services but not, by default, each process launched with its command line or each network connection. Sysmon (Microsoft Sysinternals) adds these events. A configuration file decides what is recorded, to keep useful events and drop noise.

### Suricata in detection mode

Suricata runs on OPNsense in IDS mode (PCAP live capture): it raises alerts but never drops traffic. Blocking is decided later in the pipeline by the score (phase 4), not by the IDS itself, which keeps one decision point and avoids an unexplained block.

### Home network and external network

Suricata rules are written in terms of `HOME_NET` (what we protect) and `EXTERNAL_NET` (everything else); many rules only fire for traffic from `EXTERNAL_NET` towards `HOME_NET`. OPNsense's default home network is all private address space, which would make the attacker (10.10.30.10) part of `HOME_NET` and silence those rules. The home network is therefore limited to the SOC and targets zones, so the attack zone counts as external.

## 3. Plan

| Step | Content | Needs laptop 1 |
|---|---|---|
| 1.1 | Suricata on OPNsense with Emerging Threats Open rules | no |
| 1.2 | Sysmon on the Windows target | no |
| 1.3 | Vulnerable web application on the Linux target | no |
| 1.4 | Wazuh agent plugin on OPNsense (installed, not yet enrolled) | no |
| 1.5 | Wazuh agents on both targets, enrolment, Suricata events in Wazuh | yes (manager running, cable or VPN link) |
| 1.6 | First use cases: SSH brute force, encoded PowerShell, port scan | yes |

## 4. Points from the brief verified at the start of the phase

| Point (brief section 12) | Finding | Source |
|---|---|---|
| How Suricata's eve.json leaves OPNsense for Wazuh | Confirmed: the `os-wazuh-agent` plugin exists (community plugin, "as-is" support). Its option "Intrusion detection events" forwards the Suricata eve feed to the manager; Wazuh only accepts RFC 3164 syslog, so the plugin writes a copy to `/var/ossec/logs/opnsense_syslog.log` | OPNsense documentation, Wazuh Agent page |
| Current Wazuh version | 4.14.9 (14 October 2026). The agents must not be newer than the manager, so laptop 1 and laptop 2 must agree on the version | Wazuh release notes |
| Firewall block for the response (phase 4) | New option found: the plugin ships an active response `opnsense-fw` that adds and removes addresses on the firewall. To compare in phase 4 with the planned Shuffle call to the OPNsense API | OPNsense documentation, Wazuh Agent page |

## 5. Steps

### Step 1.1: Suricata on OPNsense (done)

Configuration (Services > Intrusion Detection > Administration):

| Setting | Value | Reason |
|---|---|---|
| Enabled | yes | |
| Capture mode | PCAP live mode (IDS) | Alerts only; blocking is decided by the score later in the pipeline |
| Promiscuous mode | off | Routed traffic is addressed to the firewall's card anyway |
| Interfaces | TARGETS, ATTACK | As decided in the brief |
| Pattern matcher | Hyperscan | Recommended by the documentation where the CPU supports it |
| Home networks | 10.10.10.0/24, 10.10.20.0/24 | The attack zone must count as external for `EXTERNAL_NET -> HOME_NET` rules to fire |
| Rule sets | ET Open categories for the scenarios only (scan, web server, SQL, exploit, attack response, policy) | Full ET Open would cost memory on a 3 GB firewall |

Verification: from Kali, `sudo nmap -sS -p 1433,1521,3306,5432,5900 10.10.20.20` raised Emerging Threats scan alerts (SIDs 2010935, 2010936, 2010937, 2010939: suspicious inbound connections to database ports), source 10.10.30.10, destination 10.10.20.20, action "allowed" (detection only). These rules are written from `EXTERNAL_NET` to `HOME_NET`, so they also confirm that the home network setting places the attacker outside.

Observations:

- A first scan of ports 1 to 1000 raised nothing: the classic ET scan rules watch specific higher ports (databases, VNC). Test commands must target what the rules look for.
- `nmap -sV -p 22` raised no alert. This is expected: a single version probe is not suspicious enough for network rules; SSH attacks (UC-01) will be detected from the target's authentication logs by Wazuh.
- Every alert appears twice, once on ATTACK and once on TARGETS, because the packet crosses both monitored interfaces. Grouping in Shuffle (phase 2) is expected to merge them; watching only TARGETS would halve the work and the duplicates, but changes a decision of the brief and is left to the team.

### Step 1.2: Sysmon on the Windows target (done)

| Item | Value |
|---|---|
| Sysmon | Current Sysinternals release (page dated 10 September 2026), 64-bit build, installed with `Sysmon64.exe -accepteula -i` |
| Configuration | SwiftOnSecurity `sysmon-config` (version 74), stored in the repository as `wazuh/sysmon/sysmonconfig.xml` (licence CC BY 4.0, attribution kept in the file header) |
| Files on the VM | `C:\Tools\Sysmon\`, copied from the host by drag and drop (no internet needed) |
| Event log | `Microsoft-Windows-Sysmon/Operational` |

Support note: Microsoft's Sysmon page now lists "Client: Windows 11 and higher". Windows 10 is no longer listed since its end of support. The current release installed and works on Windows 10 1903, but this is outside Microsoft's stated support.

Verification: the encoded PowerShell command `powershell -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA` (the encoded text is `whoami`) produced a Sysmon **Event ID 1** (Process Create) on `target-win`, whose CommandLine field contains the full `-EncodedCommand` argument. This is the raw event Wazuh will turn into a UC-02 (T1059.001) alert.

### Step 1.3: vulnerable web application on the Linux target (done)

Choice: **DVWA** (Damn Vulnerable Web Application) rather than OWASP Juice Shop. DVWA is a PHP and MySQL application: it is lighter on the 1.5 GB target, and its attacks (SQL injection, XSS) land in Apache's standard access log, which Wazuh already has decoders and rules for. Juice Shop is a heavier Node.js application whose attacks are harder to observe in logs.

| Item | Value |
|---|---|
| Installation | Native (not Docker), following the current DVWA README: Apache 2.4.66, MariaDB, PHP with `php-mysqli` and `php-gd`, DVWA cloned into `/var/www/html/DVWA` |
| Database | Database `dvwa`, local account `dvwa` with DVWA's documented default password (exists only inside the VM) |
| Security level | `low` (`default_security_level` in `config/config.inc.php`) so the scenario attacks work |
| PHP options | README's `allow_url_include` change not applied: only needed for remote file inclusion, which is not part of the scenarios |
| Internet | Maintenance rule 7 enabled only during the installation |
| Database initialisation | From Kali's browser (`/DVWA/setup.php`), Kali's desktop started temporarily and returned to text mode afterwards; the host cannot reach the targets zone by design |

Problem met: the setup page returned "500 Internal Server Error". Apache's error log showed `Access denied for user 'dvwa'@'localhost'`: the database account had not been created as expected. It was recreated with an idempotent command, and a direct connection test (`mariadb -h 127.0.0.1 -u dvwa ...`) confirmed the fix before retrying.

Verification:

| Test | Result |
|---|---|
| Login to DVWA from Kali (10.10.30.10) | Login page, POST login (302), index and security pages served (200) |
| `/var/log/apache2/access.log` on the target | Each request from 10.10.30.10 recorded with method, URL, status and user agent: the input Wazuh will analyse for UC-03 |
| Memory with Apache and MariaDB running | 503 MiB used, 906 MiB available out of 1.4 GiB |

### Step 1.4: Wazuh agent plugin on OPNsense (done, not enrolled)

| Item | Value |
|---|---|
| Plugin | `os-wazuh-agent` 1.3_1, community plugin (support tier 3), hidden until "Show community plugins" is ticked in System > Firmware > Plugins |
| Agent package installed with it | `wazuh-agent` **4.14.8** |
| State | Installed, **disabled**; manager address to be set to 10.10.10.10 when the manager exists |

Why the version matters: Wazuh requires an agent to be no newer than its manager, and the plugin's agent version is fixed by OPNsense's package repository, not chosen by us. With 4.14.8 on the firewall, a manager in 4.14.9 (current stable release) is compatible. Decision shared with laptop 1: **Wazuh 4.14.9** for the manager (official Docker single-node deployment, tag `v4.14.9`) and for the agents on both targets.

Problem met: the plugin installation was refused with "Installation out of date. The update to opnsense-26.7.7 is required": the firewall was still on 26.7 although the earlier update had appeared to finish. A second firmware update brought it to 26.7.7, after which the plugin installed.

### Step 1.5a: Wazuh agents pre-installed on the targets (done, waiting for the manager)

The agents are installed before the manager exists, pointing at 10.10.10.10. They retry until the manager answers, then enrol, which shortens the joint session with laptop 1.

| Target | Version | Installation |
|---|---|---|
| target-linux | 4.14.9 | Wazuh APT repository, version pinned (`wazuh-agent=4.14.9-1`), package put on hold so a system upgrade cannot make it newer than the manager; maintenance rule 7 enabled only during the installation |
| target-win | 4.14.9 | Official MSI downloaded on the host and copied to the VM, installed with `msiexec /q WAZUH_MANAGER="10.10.10.10"` |

Version policy: an agent must never be newer than its manager. Manager and target agents are on 4.14.9; the firewall's agent stays on 4.14.8, the version imposed by the OPNsense plugin, which is compatible.

Verification: `systemctl is-active wazuh-agent` returns `active` on the Linux target, `Get-Service wazuhsvc` returns `Running` on the Windows target.

Additional log sources, kept in the repository (`wazuh/agents/`):

| File | Adds | For |
|---|---|---|
| `target-linux-localfile.xml` | Apache access and error logs (`log_format` `apache`) | UC-03 |
| `target-win-localfile.xml` | Sysmon event channel `Microsoft-Windows-Sysmon/Operational` (`log_format` `eventchannel`) | UC-02, UC-05 |

On Linux the agent installer had already added both Apache logs to `ossec.conf` because Apache was installed before the agent, so nothing was added by hand. On Windows the Sysmon block was added to `C:\Program Files (x86)\ossec-agent\ossec.conf`; the file can only be edited from an administrator session (Notepad started from an administrator PowerShell).

Verification in the agents' own logs (no manager needed):

| Target | Log line | Meaning |
|---|---|---|
| target-linux | `wazuh-logcollector: INFO: (1950): Analyzing file: '/var/log/apache2/access.log'` (and `error.log`) | Apache logs are collected |
| target-win | `wazuh-agent: INFO: (1951): Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'` | Sysmon events are collected |

### Step 1.5: enrolment of the three agents (done, 2 December 2026, joint session)

Done after the cable link (`docs/phases/phase-0-laptop2.md`, step 0.7), with the Wazuh 4.14.9 manager of laptop 1 on 10.10.10.10.

Targets: both agents enrolled on their own as soon as the manager was reachable, then were restarted to check (`systemctl restart wazuh-agent`, `Restart-Service WazuhSvc`).

| Target | Agent log | Meaning |
|---|---|---|
| target-linux | `wazuh-agentd: INFO: (4102): Connected to the server ([10.10.10.10]:1514/tcp).` at 10:34, 10:42 and 10:45 (log clock in UTC) | Enrolled and connected; the `ERROR (1208): Unable to connect to enrollment service` lines of 13 November date from before the manager was reachable |
| target-win | `wazuh-agent: INFO: (4102): Connected to the server ([10.10.10.10]:1514/tcp).` at 11:38, 11:38 and 11:45 (local time) | Same |

On Linux, `grep` must be given `-a`: `ossec.log` contains a few non-text bytes and plain `grep` only answers "binary file matches".

OPNsense: plugin enabled in Services > Wazuh Agent > Settings.

| Setting | Value | Reason |
|---|---|---|
| Enable | ticked | |
| Manager hostname | 10.10.10.10 | |
| Applications | none | Firewall system logs are not needed by the use cases |
| Intrusion detection events | ticked | Forwards Suricata alerts (UC-04) |
| Active response | **off** | It would let the manager run blocking commands on the firewall; automatic blocking comes in phase 4 with its guardrails (protected list, temporary blocks, cancel link) |
| Policy monitoring and anomaly detection | **off** | Configuration audit of the firewall, not in the use cases; possible extra alerts |
| System inventory | **off** | Not in the use cases; extra load |
| Enrollment password, port | empty, 1515 | The manager requires no enrolment password (the targets enrolled without one) |

Agent log (Services > Wazuh Agent > Logfile / ossec): `wazuh-agentd: INFO: (4102): Connected to the server ([10.10.10.10]:1514/tcp).` at 10:57 (UTC). Laptop 1's dashboard lists the three agents as active.

Suricata alerts in Wazuh: from Kali, `sudo nmap -sS -p 1433,1521,3306,5432,5900 10.10.20.20` (the scan of step 1.1) raised ET SCAN alerts in OPNsense and rule 86601 alerts ("Suricata: Alert - ET SCAN ...") in Wazuh. A scan of ports 1 to 1000, tried first, raised nothing, as already noted in step 1.1: the ET scan rules watch specific database and VNC ports.

### Step 1.6: first use cases (done, 2 December 2026, joint session)

| Use case | Status |
|---|---|
| UC-04 port scan (T1046) | Done in step 1.5: Kali's database-port scan raised rule 86601 alerts in Wazuh |
| UC-01 SSH brute force (T1110) | Done, below |
| UC-02 encoded PowerShell (T1059.001) | Done, below |

#### UC-01: SSH brute force with Hydra

Hydra is a password-guessing tool shipped with Kali: it tries a list of passwords against a login service. It plays the attacker of scenario T-01.

Command, on Kali (10.10.30.10), against the Linux target's SSH (the attack path ATTACK to TARGETS, allowed by rule 3):

```
hydra -l nouser -P pw.txt -t 4 ssh://10.10.20.20
```

`-l nouser`: one user name, which does not exist on the target; `-P pw.txt`: a small local password list (not in the repository); `-t 4`: four parallel connections.

Rules involved (Wazuh 4.14.9 ruleset, `ruleset/rules/0095-sshd_rules.xml` and `0020-syslog_rules.xml` at tag v4.14.9):

| Rule | Level | Fires on | ATT&CK |
|---|---|---|---|
| 5710 | 5 | One login attempt with a non-existent user | T1110.001, T1021.004 |
| 5712 | 10 | 8 alerts 5710 from the same source address within 120 s; then silent for 60 s (`ignore`) | T1110 |
| 2502 | 10 | A syslog line "more authentication failures" or "REPEATED login failures" (PAM, when a connection closes after several failures) | T1110 |

Because the user does not exist, the brute-force rule is 5712, not 5763 (8 failed passwords of an existing user). Rule 5710 is not sent to Shuffle (Wazuh's integration script skips it, phase 3 journal, step A.1), so only the correlation rule reaches the playbook, as intended.

Results (times in local time, UTC+1, unless marked UTC; screenshots from laptop 1):

| Check | Result |
|---|---|
| Wazuh, `rule.id:5712`, last 45 minutes | 1 hit, 15:15:02.061, agent `target-linux`, level 10, "sshd: brute force trying to get access to the system. Non existent user." |
| Suricata, same attack | 2 alerts, rule 86601: "ET SCAN Potential SSH Scan" and "ET SCAN LibSSH Based Frequent SSH Connections Likely BruteForce Attack" (first event 14:14:59.807 UTC), source 10.10.30.10, destination 10.10.20.20 |
| Shuffle, workflow `Wazuh-Alerts` | 5 runs started at 15:15:00, 15:15:00, 15:15:02, 15:15:08, 15:15:09; the run checked (86601) is FINISHED in 7 s |
| DFIR-IRIS | 5 alerts, all tagged `misp-checked`: #467 and #468 (86601) and #469 (5712) at 15:15:07, #470 and #471 (2502) at 15:15:23 |
| MISP | Match on 10.10.30.10 (event 1, attribute `ip-src`, comment "Kali - lab attacker (source)") for the Suricata alerts |
| Time from Wazuh alert to IRIS alert | about 5 s for 5712 (15:15:02 to 15:15:07), about 7 s for the first Suricata alert; 15 s for 2502 |

Observations:

- UC-01 is detected twice, independently: on the host (5712, 2502) and on the network (Suricata). The ATT&CK technique T1110 comes from the Wazuh rule.
- One attack gave five IRIS alerts. This is what the grouping in the analysis API (BF-04, `docs/integration-laptop1-laptop2.md`, section 4) has to reduce: with the key "rule plus source", the two Suricata alerts fall into one group.
- Kali's address is still in MISP: its removal, agreed in the interface file (section 2), is not applied yet on laptop 1. Scores computed on these alerts would carry the 25 MISP points and must not be used for calibration.
- Not checked yet: the full 5712 alert (field names `data.srcip`, `data.srcuser`, `rule.mitre.id`), whether the 2502 alerts carry the source address, Hydra's own output (number of attempts), and the meaning of the red "!" icon shown next to every run in Shuffle's run list. The exported 5712 alert will replace the hand-written fixture `ai-engine/tests/fixtures/ssh_bruteforce_5712.json`.

#### UC-02: encoded PowerShell on the Windows target

Rule checked first (Wazuh 4.14.9 ruleset, `ruleset/rules/0800-sysmon_id_1.xml`): rule **92057**, level 12, on Sysmon event 1 (process creation), requires both:

| Field | Condition (pcre2, case-insensitive) |
|---|---|
| `win.eventdata.parentImage` | `powershell\.exe`: the encoded command must be started from a PowerShell process |
| `win.eventdata.commandLine` | `powershell\.exe.+\-\b(encodedcommand\|e\|ea\|ec\|encodeda\|encode\|en\|enco)\b` |

The command was therefore typed in a Windows PowerShell console on `target-win`, with `powershell.exe` written in full. The encoded text is `whoami` (harmless), as in step 1.2:

```
powershell.exe -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA
```

| Check | Result |
|---|---|
| Sysmon event 1 on `target-win` | `UtcTime` 2026-12-02 14:41:25.969, record 2190; parent and child `powershell.exe`, integrity level High (administrator console) |
| Wazuh, `rule.id:92057` | 1 hit, 15:41:27.934 local (14:41:27.934 UTC), agent `target-win` (002), level 12, "Powershell.exe spawned a powershell process which executed a base64 encoded command", ATT&CK T1059.001 (Execution) |
| Time from the process to the Wazuh alert | about 2 s |
| Shuffle and IRIS | Checked by laptop 1: IRIS alert 472 at 14:41:37 UTC, about 10 s after the Wazuh alert (`phase-3-laptop1.md`, step 3.6) |

Field names confirmed on the exported alert (decoder `windows_eventchannel`, location `EventChannel`): `data.win.eventdata.commandLine`, `image`, `parentImage`, `parentCommandLine`, `user`; `data.win.system.eventID` "1". Wazuh keeps the Windows values escaped: paths arrive with doubled backslashes and the quotes around the program as `\"`. The alert replaced the hand-written fixture `ai-engine/tests/fixtures/powershell_encoded_92057.json` (Windows account name replaced by `labuser`); the tests pass unchanged: 66 passed, 5 model tests deselected.

#### Phase 1 completion

The three conditions of section 1 are met: the three agents report to the manager, Sysmon events and Suricata alerts reach Wazuh, and UC-01, UC-02 and UC-04 raise alerts with their ATT&CK technique. UC-01 and UC-02 also reached DFIR-IRIS through the playbook.

## 6. Problems met and how they were handled

| Problem | Handling |
|---|---|
| Plugin `os-wazuh-agent` refused: "Installation out of date" (step 1.4) | Second firmware update to OPNsense 26.7.7, then the plugin installed |
| DVWA setup page: "500 Internal Server Error" (step 1.3) | Apache's error log showed the database account missing; account recreated and the connection tested before retrying |
| A scan of ports 1 to 1000 raised no Suricata alert (steps 1.1, 1.5) | The ET scan rules watch database and VNC ports; the test scan targets those ports |
| `grep` on the Linux agent's `ossec.log` answered "binary file matches" (step 1.5) | `grep -a` |
| Rule 92057 only fires for an encoded command started from PowerShell with `powershell.exe` in the command line (step 1.6) | Rule read in the official ruleset before the test; command typed in a PowerShell console with `powershell.exe` in full |

## 7. Résumé pour le rapport

### Ce qui a été réalisé

La base de détection du laptop 2 est en place. Suricata tourne sur le pare-feu OPNsense en mode détection (IDS) sur les interfaces des zones cibles et attaque, avec une sélection de catégories Emerging Threats Open ; le réseau protégé est limité aux zones SOC et cibles, pour que la zone d'attaque soit vue comme externe. Sysmon (configuration SwiftOnSecurity) enregistre les processus et leurs lignes de commande sur la cible Windows. L'application vulnérable DVWA est installée sur la cible Linux, ses requêtes apparaissent dans le journal d'Apache. Les agents Wazuh 4.14.9 des deux cibles et l'agent du pare-feu (greffon `os-wazuh-agent`, agent 4.14.8) se sont enrôlés auprès du manager du laptop 1 lors de la séance commune du 2 décembre 2026 ; le greffon transmet les alertes de Suricata.

### Ce qui a été vérifié

| Cas d'usage | Attaque | Alerte Wazuh | ATT&CK |
|---|---|---|---|
| UC-04 balayage de ports | `nmap` depuis Kali vers les ports de bases de données de la cible Linux | règle 86601 (alertes Suricata « ET SCAN ») | T1046 |
| UC-01 force brute SSH | `hydra` depuis Kali sur le SSH de la cible Linux | règle 5712 (niveau 10), et règles 2502 et 86601 | T1110 |
| UC-02 PowerShell encodé | `powershell.exe -EncodedCommand` sur la cible Windows | règle 92057 (niveau 12), environ 2 s après le processus | T1059.001 |

La force brute SSH est détectée deux fois, indépendamment : par les journaux de la machine et par Suricata. Ses cinq alertes sont arrivées dans DFIR-IRIS par le playbook en 5 à 15 secondes. Les alertes réelles ont confirmé les noms de champs utilisés par le moteur d'analyse (Suricata et Sysmon).

### Difficultés rencontrées

Le greffon Wazuh exigeait un pare-feu à jour ; la page d'installation de DVWA échouait faute de compte de base de données ; les règles Suricata de balayage ne surveillent que certains ports, et la règle 92057 n'accepte qu'une commande encodée lancée depuis PowerShell : les commandes de test ont été choisies d'après les règles officielles.

### Écarts par rapport à la conception

DVWA a été choisie comme application vulnérable (plus légère que Juice Shop). L'agent du pare-feu est en version 4.14.8, imposée par le greffon, compatible avec le manager 4.14.9. Chaque alerte Suricata apparaît deux fois (une par interface surveillée) ; le regroupement des alertes (BF-04) est confié à l'API d'analyse.

### Ce qui reste

Les cas d'usage UC-03 (injection SQL), UC-05 à UC-08 sont testés avec les scénarios de la phase 5. L'adresse de Kali doit être retirée de MISP (convenu avec le laptop 1) avant le calibrage des seuils.
