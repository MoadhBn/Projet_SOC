#!/bin/sh
# Wazuh archives (every event, index wazuh-archives-4.x-*) on or off, for the
# recording of normal activity and the scenarios (anomaly model of laptop 2).
#
# Usage, on the soc VM, from ~/wazuh-docker/single-node:
#   sudo sh archives.sh status
#   sudo sh archives.sh on
#   sudo sh archives.sh off
#
# Why two places (wazuh-docker v4.14.9, build-docker-images/wazuh-manager):
# - ossec.conf is copied at each start from the mounted host file
#   config/wazuh_cluster/wazuh_manager.conf, so <logall_json> is changed there
#   and applied by recreating the container;
# - /etc/filebeat/filebeat.yml is on the filebeat_etc volume, but the image puts
#   its own copy back (archives: enabled: false) when a NEW container is created
#   (PERMANENT_DATA_EXCP in permanent_data.env). A restart of the same container
#   keeps it. So "on" recreates first, then edits Filebeat and restarts.
# Any later `docker compose up --force-recreate wazuh.manager` switches Filebeat
# archives off again while ossec.conf stays on: run "on" again after it.
set -e

CONF=config/wazuh_cluster/wazuh_manager.conf
C=single-node-wazuh.manager-1

wait_manager() {
  i=0
  until docker exec "$C" /var/ossec/bin/wazuh-control status 2>/dev/null | grep -q "wazuh-analysisd is running"; do
    i=$((i + 1)); [ "$i" -gt 30 ] && { echo "manager not ready after 150 s"; exit 1; }
    sleep 5
  done
  sleep 15
}

status() {
  echo "host file:  $(grep -o '<logall_json>[a-z]*</logall_json>' "$CONF")"
  echo "container:  $(docker exec "$C" grep -o '<logall_json>[a-z]*</logall_json>' /var/ossec/etc/ossec.conf)"
  echo "filebeat:   archives $(docker exec "$C" sh -c "grep -A1 'archives:' /etc/filebeat/filebeat.yml | grep -o 'enabled: [a-z]*'")"
}

[ -f "$CONF" ] || { echo "run from ~/wazuh-docker/single-node"; exit 2; }
[ "$(grep -c '<logall_json>' "$CONF")" -eq 1 ] || { echo "expected exactly one <logall_json> in $CONF"; exit 2; }

case "$1" in
  on)
    sed -i 's|<logall_json>no</logall_json>|<logall_json>yes</logall_json>|' "$CONF"
    docker compose up -d --force-recreate wazuh.manager
    wait_manager
    docker exec "$C" sed -i '/archives:/{n;s/enabled: false/enabled: true/}' /etc/filebeat/filebeat.yml
    docker restart "$C"
    wait_manager
    status
    ;;
  off)
    sed -i 's|<logall_json>yes</logall_json>|<logall_json>no</logall_json>|' "$CONF"
    # A new container also gets the image's filebeat.yml back (archives off).
    docker compose up -d --force-recreate wazuh.manager
    wait_manager
    status
    ;;
  status)
    status
    ;;
  *)
    echo "usage: sh archives.sh on|off|status"; exit 2
    ;;
esac
