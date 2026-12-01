---
id: host-active-response
kind: response
name: Wazuh active response on the machine
use_cases: UC-02, UC-05, UC-06, UC-07
source: SOC IA project brief, section 7
---
Response to attacks on the machine itself (suspicious PowerShell, persistence, privilege escalation, modified critical files). When the score is high, Shuffle asks Wazuh to run an active response on the agent concerned, for example temporarily disabling the account used. The action is temporary and reversible, and can be cancelled through the notification link. The analyst then examines the machine: processes, scheduled tasks, services, recently changed files and the accounts involved.
