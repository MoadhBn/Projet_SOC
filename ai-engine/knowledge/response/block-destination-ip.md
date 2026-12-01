---
id: block-destination-ip
kind: response
name: Temporary block of a malicious destination
use_cases: UC-08
source: SOC IA project brief, section 7
---
Response to a monitored machine contacting a known malicious address or domain. When the score is high, Shuffle adds the destination address, the one outside the protected zone, to the SOC_BLOCKLIST alias of the OPNsense firewall, which cuts the communication with the controller. The block is temporary, removed automatically after a set duration, and can be cancelled through the notification link; protected addresses are never blocked. The machine that made the connection should be investigated as possibly compromised.
