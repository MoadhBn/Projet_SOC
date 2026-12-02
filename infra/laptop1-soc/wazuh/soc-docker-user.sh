#!/bin/sh
# SOC lab: the Wazuh indexer (published port 9200) is reachable only by the
# analysis API on laptop 2 (10.10.10.20). Internal Docker traffic (dashboard,
# Filebeat) does not cross these interfaces and is not affected.
# Installed as /usr/local/sbin/soc-docker-user.sh, run by soc-docker-user.service.
set -e
add4() { iptables -C DOCKER-USER "$@" 2>/dev/null || iptables -I DOCKER-USER "$@"; }
add4 -i ens34 -p tcp -m conntrack --ctorigdstport 9200 -j DROP
add4 -i ens33 -p tcp -m conntrack --ctorigdstport 9200 ! -s 10.10.10.20 -j DROP
ip6tables -C INPUT -p tcp --dport 9200 -j DROP 2>/dev/null || ip6tables -I INPUT -p tcp --dport 9200 -j DROP
