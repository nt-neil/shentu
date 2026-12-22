#!/bin/sh
# install.sh's cases, each run as root in a fresh container by
# oldlinux.yml's install-init job: install-cases.sh <install.sh> <case>.
# A host with systemd is made by its marker alone (/run/systemd/system),
# with a systemctl that does nothing: nothing is started.
set -u
I=$1
fail() { echo "FAIL ($2): $1"; [ -f out.txt ] && cat out.txt; exit 1; }
left() { for f in /usr/local/bin/shentu /usr/bin/shentu /etc/shentu /var/lib/shentu /etc/systemd/system/shentu-patrol.service; do [ -e "$f" ] && echo "$f"; done; true; }
systemd_host() {
	mkdir -p /run/systemd/system /etc/systemd/system /usr/local/sbin # Alpine has no /usr/local/sbin
	printf '#!/bin/sh\nexit 0\n' > /usr/local/sbin/systemctl && chmod 755 /usr/local/sbin/systemctl
}
case $2 in
no-service-words) # S-515-1: yes and true ask for no services as 1 does, on a systemd host too
	systemd_host
	for v in yes true TRUE 1; do
		SHENTU_NO_SERVICE=$v SHENTU_NO_SETUP=1 sh "$I" > out.txt 2>&1 || fail "it did not install" "$v"
		grep -q "installed without its services" out.txt || fail "not said to be without its services" "$v"
		[ ! -e /etc/systemd/system/shentu-patrol.service ] || fail "a service was installed" "$v"
	done
	cat out.txt
	;;
no-service-other) # S-515-1: any other value stops it before anything is installed
	systemd_host
	if SHENTU_NO_SERVICE=on SHENTU_NO_SETUP=1 sh "$I" > out.txt 2>&1; then fail "it installed" on; fi
	grep -q "Nothing was installed" out.txt || fail "no reason given" on
	l=$(left); [ -z "$l" ] || fail "left behind: $l" on
	cat out.txt
	;;
no-service-reinstall) # S-515-2: services from an earlier install are left, and the bot's restart is said
	systemd_host
	touch /etc/systemd/system/shentu-patrol.service /etc/systemd/system/shentu-bot.service
	SHENTU_NO_SERVICE=1 SHENTU_NO_SETUP=1 sh "$I" > out.txt 2>&1 || fail "it did not install" 1
	grep -q "systemctl restart shentu-bot" out.txt || fail "the bot's restart is not said" 1
	[ -e /etc/systemd/system/shentu-bot.service ] || fail "the bot's unit was taken away" 1
	cat out.txt
	;;
block-note-ipset) # with iptables and ipset (no nftables) block_ip works: no note
	systemd_host
	if command -v apk > /dev/null; then apk add -q iptables ipset; else apt-get update -qq && apt-get install -y -qq --no-install-recommends iptables ipset > /dev/null; fi
	[ ! -x /usr/sbin/nft ] || fail "nftables is installed" ipset
	SHENTU_NO_SETUP=1 sh "$I" > out.txt 2>&1 || fail "it did not install" ipset
	! grep -q "block_ip will not work" out.txt || fail "says block_ip will not work" ipset
	cat out.txt
	;;
block-note-none) # with neither, the note says what block_ip needs
	systemd_host
	SHENTU_NO_SETUP=1 sh "$I" > out.txt 2>&1 || fail "it did not install" none
	grep -q "it needs nftables, or iptables with ipset" out.txt || fail "no note" none
	cat out.txt
	;;
*) echo "unknown case $2"; exit 2 ;;
esac
