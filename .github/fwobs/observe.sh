#!/bin/sh
# Gap 1 observation (draft, never merged): blocking with no nft binary.
# Runs inside the target container T only (its own network namespace on a
# Docker network of its own); the source S is another container. Nothing
# here touches the runner's own network or firewall. Writes to /out.
# usage: observe.sh <step>; each step's output in /out/<step>.txt
S=172.30.0.20
COMMENT="shentu until=1797200000"
step=$1
exec > "/out/$step${2:+-$2}.txt" 2>&1
r() { echo "\$ $*"; "$@"; echo "[exit $?]"; }
state() {
	for c in iptables ip6tables iptables-legacy iptables-nft ipset ufw firewall-cmd nft python3; do
		printf '%s: %s\n' "$c" "$(command -v $c || echo absent)"
	done
	r iptables -V
	r ls -l "$(command -v iptables)"
	if command -v update-alternatives > /dev/null; then r update-alternatives --display iptables; fi
	if command -v alternatives > /dev/null; then r alternatives --display iptables; fi
	if command -v dpkg > /dev/null; then dpkg -l iptables ipset ufw nftables firewalld 2>&1 | grep -E '^(ii|un|rc)'; fi
	if command -v rpm > /dev/null; then rpm -q iptables iptables-services ipset firewalld nftables; fi
	r iptables -m comment -h > /tmp/h 2>&1; grep -i -A2 'comment match' /tmp/h | head -4
	r ipset --version
}
rules() {
	r iptables -S
	command -v iptables-legacy > /dev/null && r iptables-legacy -S
	command -v iptables-nft > /dev/null && r iptables-nft -S
	command -v nft > /dev/null && r nft list ruleset
	command -v ipset > /dev/null && r ipset list
}
case $step in
defaults)
	. /etc/os-release; echo "$PRETTY_NAME"
	state ;;
install)
	. /etc/os-release
	case $ID in
	ubuntu|debian)
		[ "$ID" = debian ] && [ "$VERSION_ID" = 11 ] && sed -i 's#http://deb.debian.org/debian-security#http://archive.debian.org/debian-security#' /etc/apt/sources.list
		export DEBIAN_FRONTEND=noninteractive
		apt-get update -qq
		r apt-get install -y -qq --no-install-recommends iptables ipset ufw python3 iproute2
		r apt-get remove -y -qq nftables ;;
	rocky)
		r dnf install -y -q iptables ipset python3 iproute
		r dnf remove -y nftables ;;
	centos)
		sed -i -e 's/^mirrorlist=/#mirrorlist=/' -e 's#^\#baseurl=http://mirror.centos.org#baseurl=http://vault.centos.org#' /etc/yum.repos.d/CentOS-*.repo
		r yum install -y -q iptables ipset firewalld python3 iproute dbus ;;
	esac
	state
	nohup python3 -m http.server 8080 > /tmp/http.log 2>&1 &
	sleep 1; echo "listener started" ;;
plain-block)
	r iptables -N SHENTU
	r iptables -I INPUT 1 -j SHENTU
	r iptables -A SHENTU -s $S -m comment --comment "$COMMENT" -j DROP
	rules ;;
plain-unblock)
	r iptables -D SHENTU -s $S -m comment --comment "$COMMENT" -j DROP
	rules ;;
ipset-block)
	r ipset create shentu4 hash:ip timeout 0
	r ipset add shentu4 $S timeout 20
	r iptables -A SHENTU -m set --match-set shentu4 src -j DROP
	rules ;;
ipset-expired)
	rules ;;
cleanup)
	iptables -D INPUT -j SHENTU; iptables -F SHENTU; iptables -X SHENTU; ipset destroy shentu4
	rules ;;
ufw-on)
	r ufw default allow incoming
	r ufw --force enable
	rules ;;
ufw-reload)
	r ufw reload
	r iptables -C INPUT -j SHENTU
	r iptables -S SHENTU ;;
ufw-cycle)
	r ufw disable
	r ufw --force enable
	r iptables -C INPUT -j SHENTU
	r iptables -S SHENTU ;;
fwd-on)
	mkdir -p /run/dbus; dbus-daemon --system --fork
	nohup firewalld --nofork --nopid > /tmp/firewalld.log 2>&1 &
	for _ in $(seq 1 30); do firewall-cmd --state > /dev/null 2>&1 && break; sleep 1; done
	r firewall-cmd --state
	r firewall-cmd --get-default-zone
	r firewall-cmd --add-port=8080/tcp
	grep -i backend /etc/firewalld/firewalld.conf
	rules ;;
fwd-reload)
	r firewall-cmd --reload
	r firewall-cmd --add-port=8080/tcp
	r iptables -C INPUT -j SHENTU
	r iptables -S SHENTU ;;
fwd-ipset)
	r firewall-cmd --permanent --new-ipset=shentu --type=hash:ip --option=timeout=0
	r firewall-cmd --reload
	r firewall-cmd --add-port=8080/tcp
	r firewall-cmd --permanent --add-rich-rule='rule source ipset=shentu drop'
	r firewall-cmd --reload
	r firewall-cmd --add-port=8080/tcp
	r firewall-cmd --ipset=shentu --add-entry=$S
	r ipset add shentu $S timeout 20
	rules
	r firewall-cmd --list-all ;;
fwd-ipset-reload)
	r firewall-cmd --reload
	r firewall-cmd --add-port=8080/tcp
	r ipset list shentu ;;
esac
