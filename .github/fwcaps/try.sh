#!/bin/sh
# The commands block_ip runs with no nft (ipset path), as the bot service
# runs them: under systemd-run with the bot unit's limits and its own
# network namespace (PrivateNetwork=yes), so the runner's rules are not
# touched. $1 is the iptables binary (iptables-legacy, iptables-nft).
r() { echo "\$ $*"; "$@" 2>&1; echo "[exit $?]"; }
I=$1; I6=$(echo "$1" | sed 's/^iptables/ip6tables/')
grep -E '^Cap(Eff|Bnd)' /proc/self/status
r $I -V
r ipset create shentu4 hash:ip family inet timeout 0 -exist
r $I -w -N SHENTU
r $I -w -A SHENTU -m set --match-set shentu4 src -j DROP
r $I -w -I INPUT 1 -j SHENTU
r ipset add shentu4 203.0.113.7 timeout 60
r ipset test shentu4 203.0.113.7
r $I -w -S
r ipset create shentu6 hash:ip family inet6 timeout 0 -exist
r $I6 -w -N SHENTU
r $I6 -w -A SHENTU -m set --match-set shentu6 src -j DROP
r $I6 -w -I INPUT 1 -j SHENTU
r $I6 -w -S
