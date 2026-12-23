#!/bin/sh
# OpenRC's services, in an Alpine container booted with OpenRC (busybox
# init as PID 1, then openrc), run by oldlinux.yml's openrc job as root:
# openrc-cases.sh. Shentu is installed from the unpacked release archive
# (/pkg). The container has its own network namespace, with no network.
set -u
S=/usr/local/bin/shentu
fail() { echo "FAIL: $*"; echo "--- the system log, last lines"; tail -n 30 /var/log/messages 2> /dev/null; exit 1; }
status() { # the bot's /proc status lines: Uid, Gid, Groups, the capability sets, NoNewPrivs
	for p in /proc/[0-9]*; do
		[ "$(cat "$p/comm" 2>/dev/null)" = shentu ] && tr '\0' ' ' < "$p/cmdline" | grep -q ' bot' && { echo "pid ${p#/proc/}"; grep -E '^(Uid|Gid|Groups|CapEff|CapPrm|CapBnd|CapAmb|NoNewPrivs):' "$p/status"; return; }
	done
	echo "no bot"
}
want() { # want <line> in the bot's status
	status > st.txt
	grep -qx "$1" st.txt || { cat st.txt; fail "bot's status has no line \"$1\""; }
}

[ "$(cat /proc/1/comm)" = init ] && [ -d /run/openrc ] || fail "not booted with OpenRC: PID 1 is $(cat /proc/1/comm)"
echo "=== install.sh"
SHENTU_NO_SETUP=1 sh /pkg/install.sh > out.txt 2>&1 || { cat out.txt; fail "install.sh"; }
cat out.txt
grep -q "OpenRC" out.txt || fail "install.sh does not say OpenRC runs the services"
[ ! -e /etc/systemd/system/shentu-patrol.service ] || fail "a systemd unit was written"

echo "=== what root reads, before the shentu account"
$S patrol --dry-run > root.txt 2>&1; echo "exit $?"
id shentu 2> /dev/null && fail "the shentu account is there before service install"

echo "=== service install"
$S service install || fail "service install"
id shentu || fail "no shentu account"
[ "$(stat -c %U /var/lib/shentu)" = shentu ] || fail "/var/lib/shentu is $(stat -c %U /var/lib/shentu)'s"
crontab -l -u root > cron.txt
cat cron.txt
grep -q -- "--confine patrol 2>&1" cron.txt && grep -q -- "--confine patrol --daily 2>&1" cron.txt || fail "the patrol's lines"
grep -q "run-parts /etc/periodic/15min" cron.txt || fail "Alpine's own lines were taken"
rc-service crond status | grep -q started || fail "crond is not started"
rc-update show default | grep -q crond || fail "crond is not in the default runlevel"
$S service status

echo "=== the patrol as cron runs it (shentu --confine), and as root typed it"
$S --confine patrol --dry-run > confined.txt 2>&1; echo "exit $?"
$S patrol --dry-run > typed.txt 2>&1; echo "exit $?" # typed as root: runs as the account too
for f in confined.txt typed.txt; do
	echo "--- root.txt vs $f"
	diff root.txt "$f" && echo same
done
[ -z "$(find /var/lib/shentu ! -user shentu)" ] || { find /var/lib/shentu ! -user shentu; fail "state files not the account's"; }
if $S --confine setup > o.txt 2>&1; then fail "--confine setup ran"; fi

echo "=== the bot under supervise-daemon"
echo "TG_BOT_TOKEN=$(date +%s):orcfake$$" >> /etc/shentu/env
sed -i 's/^# telegram_token = "\${TG_BOT_TOKEN}".*/telegram_token = "${TG_BOT_TOKEN}"/' /etc/shentu/shentu.toml
grep -q '^telegram_token' /etc/shentu/shentu.toml || fail "token line"
# interaction 1 reads no messages (the bot exits at once): 2 answers questions.
sed -i 's/^interaction = 1/interaction = 2/' /etc/shentu/shentu.toml
grep -q '^interaction = 2' /etc/shentu/shentu.toml || fail "interaction line"
# No network here: Telegram's name is this machine, and what is sent to its
# port 443 is dropped, so the bot waits on its first call (about 70 s, then
# it ends and supervise-daemon starts it again) instead of ending at once.
echo '127.0.0.1 api.telegram.org' >> /etc/hosts
iptables -w -A OUTPUT -o lo -p tcp --dport 443 -j DROP || fail "the drop rule for Telegram's port"
$S service install --bot || fail "service install --bot"
sleep 3
rc-update show default | grep -q shentu-bot || fail "the bot is not in the default runlevel"
u=$(id -u shentu); g=$(id -g shentu)
want "Uid:	$u	$u	$u	$u"
want "Gid:	$g	$g	$g	$g"
want "CapBnd:	0000000000080004"
want "CapEff:	0000000000080004"
want "CapAmb:	0000000000080004"
want "NoNewPrivs:	1"
cat st.txt

echo "=== interaction 3: CAP_NET_ADMIN and CAP_NET_RAW too"
sed -i 's/^interaction = 2/interaction = 3/' /etc/shentu/shentu.toml
$S service install --bot || fail "service install --bot again"
sleep 3
want "CapBnd:	0000000000083004"
want "CapEff:	0000000000083004"
cat st.txt

echo "=== the bot ended: supervise-daemon starts it again in 30 s"
pid=$(sed -n 's/^pid //p' st.txt)
kill "$pid"
sleep 40
status > st2.txt
cat st2.txt
new=$(sed -n 's/^pid //p' st2.txt)
[ -n "$new" ] && [ "$new" != "$pid" ] || fail "not started again (was $pid, now ${new:-none})"

echo "=== service stop and start --bot"
$S service stop --bot || fail "stop"
sleep 2
[ "$(status)" = "no bot" ] || fail "still running after stop"
$S service start --bot || fail "start"
sleep 3
[ "$(status)" != "no bot" ] || fail "not running after start"

echo "=== the bot stopped as soon as it is started: none stays"
sh /t/openrc-stopnow.sh 60 || fail "a bot that was stopped still runs"

echo "=== uninstall --bot"
$S service uninstall --bot || fail "uninstall --bot"
sleep 2
[ "$(status)" = "no bot" ] || fail "still running"
[ ! -e /etc/init.d/shentu-bot ] || fail "script left"
rc-update show default | grep -q shentu-bot && fail "still in the runlevel"

echo "=== uninstall: Shentu's ipset chain and sets go, the blocks with them"
ipset create shentu4 hash:ip family inet timeout 0
ipset add shentu4 203.0.113.9 timeout 600
iptables -w -N SHENTU
iptables -w -A SHENTU -m set --match-set shentu4 src -j DROP
iptables -w -I INPUT 1 -j SHENTU
iptables -w -A INPUT -p tcp --dport 22 -j ACCEPT
$S service uninstall > un.txt 2>&1 || { cat un.txt; fail "uninstall"; }
cat un.txt
grep -q "1 block(s) still in place ended now" un.txt || fail "the lifted block is not said"
ipset list shentu4 > /dev/null 2>&1 && fail "set left"
iptables -w -S SHENTU > /dev/null 2>&1 && fail "chain left"
[ "$(iptables -w -S INPUT | grep -c -- '-j ')" = 1 ] || { iptables -w -S INPUT; fail "INPUT is not as it was"; }
crontab -l -u root | grep -q shentu && fail "crontab lines left"
crontab -l -u root | grep -q "run-parts /etc/periodic/15min" || fail "Alpine's own lines were taken"
id shentu > /dev/null || fail "the account was taken"
echo "all passed"
