---
id: block-source-ip
kind: response
name: Temporary block of the attacker's address
use_cases: UC-01, UC-03, UC-04
source: SOC IA project brief, section 7
---
Response to network attacks coming from another zone (brute force, web exploitation, scan). When the score is high, Shuffle adds the source address to the SOC_BLOCKLIST alias of the OPNsense firewall, whose first rules drop all traffic from and to it. The block is temporary: Shuffle removes it after a set duration, and the analyst can cancel it at once through the link in the notification. A protected address (SOC machines, essential equipment) is never blocked, and a monitored machine is never blocked only because it appears as the source of an alert. The analyst then checks whether the attack succeeded on the target.
