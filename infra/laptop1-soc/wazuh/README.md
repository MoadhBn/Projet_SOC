# Wazuh 4.14.9 on the soc VM

Official single-node Docker deployment (`wazuh/wazuh-docker`, tag `v4.14.9`), running on the soc VM (10.10.10.10). Journal: `docs/phases/phase-1-laptop1.md`.

## Files in this folder

| File | Content |
|---|---|
| `docker-compose.yml` | The official `single-node/docker-compose.yml` of tag v4.14.9, with the three passwords replaced by `${INDEXER_PASSWORD}`, `${DASHBOARD_PASSWORD}` and `${API_PASSWORD}`. Nothing else changed (SHA-256 `8472c14f090787b15fdc6c4b3687c39ec396af413366d5795b49219f3b9eea41`). |
| `.env.example` | The three variables with placeholder values. |
| `local_rules.xml` | Local rules of the manager (`/var/ossec/etc/rules/local_rules.xml`): tuning of the noise found at the joint session, see below. |
| `soc-docker-user.sh`, `soc-docker-user.service` | Port 9200 limited to the analysis API (10.10.10.20), see below. |
| `archives.sh` | Archives on, off or status, see below. |
| `ism-soc-archives-7d.json` | Index policy: archive indices deleted after 7 days. |

## Files that stay on the VM only

| File (in `~/wazuh-docker/single-node/`) | Why it is not committed |
|---|---|
| `.env` | The three passwords |
| `config/wazuh_indexer/internal_users.yml` | Password hashes of `admin` and `kibanaserver` |
| `config/wazuh_dashboard/wazuh.yml` | Password of `wazuh-wui` |
| `config/wazuh_indexer_ssl_certs/` | Private keys of the lab certificate authority and of each component |

## Rebuild from scratch

On the soc VM (Docker Engine and the Compose plugin installed, `vm.max_map_count` at least 262144; Ubuntu 24.04 sets 1048576):

1. `git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.9 --depth 1`, then work in `wazuh-docker/single-node`.
2. Replace `docker-compose.yml` with the one in this folder; create `.env` from `.env.example` with real passwords, `chmod 600 .env`.
3. Certificates: `sudo docker compose -f generate-indexer-certs.yml run --rm generator`.
4. Put the `wazuh-wui` password in `config/wazuh_dashboard/wazuh.yml`, and the hashes of the `admin` and `kibanaserver` passwords in `config/wazuh_indexer/internal_users.yml` (hash tool: `sudo docker run --rm -ti wazuh/wazuh-indexer:4.14.9 bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh`).
5. `sudo docker compose up -d`; once `https://localhost:9200` answers 401, apply the security configuration:

```bash
sudo docker exec single-node-wazuh.indexer-1 bash -c 'export JAVA_HOME=/usr/share/wazuh-indexer/jdk; C=/usr/share/wazuh-indexer/config; bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh -cd $C/opensearch-security/ -nhnv -cacert $C/certs/root-ca.pem -cert $C/certs/admin.pem -key $C/certs/admin-key.pem -p 9200 -icl'
```

Source of the password procedure: "Changing the default password of Wazuh users", Wazuh documentation 4.14 (`wazuh/wazuh-documentation`, `source/deployment-options/docker/changing-default-password.rst`).

## Integration with Shuffle

The manager sends alerts to a Shuffle webhook with Wazuh's built-in `shuffle` integration (Integrator module). The two blocks below are in `config/wazuh_cluster/wazuh_manager.conf` on the VM, right after the first `<ossec_config>` line. The real webhook ID stays on the VM: anyone who knows it can start the workflow.

```xml
  <integration>
    <name>shuffle</name>
    <hook_url>http://10.10.10.10:5001/api/v1/hooks/webhook_<ID></hook_url>
    <level>7</level>
    <alert_format>json</alert_format>
  </integration>
  <integration>
    <name>shuffle</name>
    <hook_url>http://10.10.10.10:5001/api/v1/hooks/webhook_<ID></hook_url>
    <rule_id>86601</rule_id>
    <alert_format>json</alert_format>
  </integration>
```

- Level 7 or more covers SSH brute force (5712, 5763: level 10) and encoded PowerShell (91809: 10; 92057, 92071: 12). Suricata alerts (86601) are level 3, so they have their own block. Level 3 was used for the first tests; reasons in `docs/phases/phase-2-laptop1.md`, step 2.8.
- Both blocks load (`Enabling integration for: 'shuffle'` twice in `ossec.log`).
- HTTP to the Shuffle backend (port 5001): the traffic stays inside the VM; HTTPS on 3443 uses a self-signed certificate.
- **Apply a change of `wazuh_manager.conf` with `sudo docker compose up -d --force-recreate wazuh.manager`.** A plain `docker compose restart` did not copy the mounted file into `/var/ossec/etc/ossec.conf`; a recreated container does (the data stays in the volumes).
- Vulnerability detection is disabled (`<vulnerability-detection><enabled>no</enabled>`): with no agent it downloaded about 1 GB and wrote tens of GB to disk per day, and it is not used by the use cases. Set it back to `yes` to enable it.
- Shuffle receives the alert reformatted by `/var/ossec/integrations/shuffle.py`: `severity` (1 to 3), `title`, `text`, `rule_id`, `timestamp`, `id`, and the complete alert under `all_fields`.

## Local rules (tuning)

`local_rules.xml` lowers proven noise to level 3 (SCA results, rootcheck generic trojan signatures on `/usr/bin`, PowerShell's own execution-policy test files and .NET usage log, Windows Disk Cleanup). Evidence and tests: `docs/phases/phase-3-laptop1.md`, step 3.6b. The file lives in the `wazuh_etc` volume, so it survives container recreation.

Install or update it:

```bash
sudo docker exec single-node-wazuh.manager-1 cp -p /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak
sudo docker cp local_rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/local_rules.xml
sudo docker exec single-node-wazuh.manager-1 sh -c "chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml && chmod 660 /var/ossec/etc/rules/local_rules.xml"
sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-analysisd -t
sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
```

Restart only if `wazuh-analysisd -t` returns 0; otherwise copy the `.bak` file back.

## Access of the analysis API to the indexer

- Indexer user `ai-engine`, role `ai_engine_read` (cluster `cluster_composite_ops_ro`; `read` on `wazuh-alerts-*` and `wazuh-archives-*`), created in the dashboard (Indexer management, Security). Its password is not in the repository. Running `securityadmin` again with the configuration files would remove it.
- The indexer certificate holds only the name `wazuh.indexer`: clients map it to 10.10.10.10 and verify with `root-ca.pem`.
- Port 9200 is limited to 10.10.10.20 by rules in Docker's `DOCKER-USER` chain (`ufw` does not filter Docker ports):

```bash
sudo install -m 755 soc-docker-user.sh /usr/local/sbin/soc-docker-user.sh
sudo install -m 644 soc-docker-user.service /etc/systemd/system/soc-docker-user.service
sudo systemctl daemon-reload && sudo systemctl enable --now soc-docker-user.service
sudo iptables -S DOCKER-USER
```

To remove the filter: `sudo systemctl disable --now soc-docker-user.service`, then `sudo iptables -F DOCKER-USER` and `sudo ip6tables -D INPUT -p tcp --dport 9200 -j DROP`.

## Archives

Every event (not only alerts) goes to `wazuh-archives-4.x-*` only while archives are on: during the recording of normal activity and the scenarios. From `~/wazuh-docker/single-node`, with `archives.sh` copied there:

```bash
sudo sh archives.sh status
sudo sh archives.sh on
sudo sh archives.sh off
```

`on` changes `<logall_json>` in `config/wazuh_cluster/wazuh_manager.conf`, recreates the manager, then enables the Filebeat archives and restarts the same container. The image puts its own `filebeat.yml` back in every new container, so any later `docker compose up --force-recreate wazuh.manager` switches Filebeat archives off: run `on` again after it. Retention: policy `soc-archives-7d` (`ism-soc-archives-7d.json`), created in the dashboard (Index Management, State management policies, JSON editor). The plain files in `/var/ossec/logs/archives/` inside the manager also grow while archives are on.

## Ports published by the VM

| Port | Service | Used by |
|---|---|---|
| 443/tcp | Dashboard | Analysts' browser |
| 1514/tcp, 1515/tcp | Manager: agent events, enrolment | Agents of the targets and of OPNsense (allowed by the firewall towards 10.10.10.10) |
| 55000/tcp | Wazuh server API | Dashboard; Shuffle in phase 4 (active response) |
| 9200/tcp | Indexer | Analysis API on laptop 2 only (reads events, phase 3); other sources dropped by the `DOCKER-USER` rules |
| 514/udp | Syslog | Official default, not used by the design |

Port 443 belongs to Wazuh; MISP and DFIR-IRIS get other ports in phase 2.
