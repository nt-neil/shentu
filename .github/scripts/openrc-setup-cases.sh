#!/bin/sh
# The guided setup where OpenRC runs the services, in an Alpine container
# booted with OpenRC (as openrc-cases.sh's), run by oldlinux.yml's openrc
# job as root: openrc-setup-cases.sh guided|links|switch|noip6. Telegram and the model
# are openrc-fakes.py's, on this machine; the container has no network.
#   guided  setup from the first question to the first report: nothing in
#           the state folder is root's after it, and the patrol, the bot
#           and block_ip work as the shentu account; files an earlier
#           version left to root are given back by service install
#   links   links to root's files left in the state folder, as the shentu
#           account could: setup and service install change none of them
#   switch  the notification channel changed from Telegram to none, in the
#           settings files and with setup: the account is unpaired and the
#           bot off, bot.json stays the shentu account's, and what that
#           account cannot write is not written by root instead
#   noip6   a kernel without ip6tables' filter table: IPv4 is blocked and
#           unblocked, an IPv6 block is refused with nothing left of it, and
#           service uninstall does all the rest, then says IPv6 was not read
set -u
S=/usr/local/bin/shentu
D=/var/lib/shentu
F=/root/fakes
fail() { echo "FAIL: $*"; echo "--- the system log, last lines"; tail -n 30 /var/log/messages 2> /dev/null; exit 1; }
notshentu() { find "$D" ! -user shentu ! -type l; }

[ "$(cat /proc/1/comm)" = init ] && [ -d /run/openrc ] || fail "not booted with OpenRC"
SHENTU_NO_SETUP=1 sh /pkg/install.sh > out.txt 2>&1 || { cat out.txt; fail "install.sh"; }
mkdir -m 0700 "$F"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=api.telegram.org -addext subjectAltName=DNS:api.telegram.org \
	-keyout "$F/key.pem" -out "$F/crt.pem" 2> /dev/null || fail "certificate"
cat "$F/crt.pem" >> /etc/ssl/certs/ca-certificates.crt
echo '127.0.0.1 api.telegram.org' >> /etc/hosts
python3 /t/openrc-fakes.py "$F" > "$F/out.txt" 2>&1 &
sleep 2
kill -0 $! || { cat "$F/out.txt"; fail "the fakes ended"; }
printf '[llm]\nbase_url = "http://127.0.0.1:11434/v1"\nmodel = "fake"\n' > /etc/shentu/llm.toml
SHENTU_BOT_TOKEN="$(date +%s):orcfake$(head -c 14 /dev/urandom | od -An -tx1 | tr -d ' \n')"
export SHENTU_BOT_TOKEN

case "$1" in
guided)
	echo "=== the guided setup"
	python3 /t/openrc-wizard.py "$F" > setup.txt; rc=$?
	cat setup.txt
	[ $rc = 0 ] || fail "setup ended with $rc"
	for w in "Saved. Actions from Telegram" "The bot is running" "Patrols are on" "Done. Shentu is running"; do
		grep -q "$w" setup.txt || fail "setup did not say \"$w\""
	done
	grep -E "Could not|could not be sent|warning:" setup.txt && fail "setup says something failed"
	[ "$(stat -c %U "$D")" = shentu ] || fail "$D is $(stat -c %U "$D")'s"
	ls -la "$D"
	for f in bot.json state.json log.jsonl attacks.json; do [ -f "$D/$f" ] || fail "no $f"; done
	[ -z "$(notshentu)" ] || { notshentu; fail "state files not the account's"; }
	grep -q '"tool":"bot_pair"' "$D/log.jsonl" || fail "the pairing is not in log.jsonl"
	[ "$(grep -c . "$F/sent.jsonl")" -ge 2 ] || { cat "$F/sent.jsonl"; fail "the first report was not sent"; }

	echo "=== the patrol and the daily report as cron runs them"
	for a in "" --daily; do
		$S --confine patrol $a > p.txt 2>&1 || { cat p.txt; fail "patrol $a"; }
		cat p.txt
		grep -E "warning:|attack detection:" p.txt && fail "patrol $a says something failed"
	done
	[ -z "$(notshentu)" ] || { notshentu; fail "state files not the account's"; }
	rc-service shentu-bot status | grep -q started || fail "the bot is not started"

	echo "=== block_ip as the shentu account, iptables-legacy, no /run/xtables.lock yet"
	iptables -V
	iptables -V | grep -q legacy || fail "not iptables-legacy"
	rm -f /run/xtables.lock
	printf '%s\n' 'do block_ip {"ip":"203.0.113.9","ttl":"10m","reason":"ci","override_unverified":true}' y exit | $S chat > chat.txt 2>&1 || { cat chat.txt; fail "chat"; }
	cat chat.txt
	ls -l /run/xtables.lock
	ipset list shentu4 | grep -q '^203.0.113.9 timeout' || { ipset list; fail "not in the set"; }
	iptables -S INPUT 1 | grep -q -- "-j SHENTU" || { iptables -S; fail "no jump"; }
	[ "$(stat -c '%U %a' /run/xtables.lock)" = "root 600" ] || fail "xtables.lock"
	grep -q "in one iptables-restore transaction" chat.txt || fail "the jump was not put in by iptables-restore"

	echo "=== budget is written by root"
	$S budget --tokens 2000000 || fail "budget"
	grep -q 2000000 /etc/shentu/budget.toml || fail "budget.toml"

	echo "=== files an earlier version left to root: said, then repaired"
	rc-service shentu-bot stop
	echo keep > /root/keep
	chmod 600 /root/keep
	ln -sf /root/keep "$D/surface-notice.json"
	touch "$D/reports/$(printf 'a\033[2Jb')"
	chown root:root "$D/log.jsonl" "$D/state.json" "$D/bot.json" "$D/bot.lock" "$D/attacks.lock"
	chown -R root:root "$D/reports"
	lines=$(grep -c . "$D/log.jsonl")
	$S --confine patrol > p.txt 2>&1
	cat p.txt
	grep -q "not being recorded" p.txt || fail "a log that cannot be written is not said"
	grep -q "attack detection:" p.txt || fail "attacks.lock that cannot be written is not said"
	$S usage > u.txt 2>&1
	grep -q "not being recorded" u.txt || { cat u.txt; fail "usage does not say it"; }
	$S service install > i.txt || { cat i.txt; fail "service install again"; }
	cat i.txt
	grep -q "Repaired $D" i.txt || fail "the repair is not said"
	grep -q "$(printf '\033')" i.txt && fail "a file name's control characters reached the terminal"
	[ -z "$(notshentu)" ] || { notshentu; fail "still root's"; }
	[ "$(stat -c '%U %a' /root/keep) $(cat /root/keep)" = "root 600 keep" ] || fail "a link's target was changed"
	[ "$(grep -c . "$D/log.jsonl")" -ge "$lines" ] || fail "log.jsonl lost lines"
	$S --confine patrol > p.txt 2>&1 || { cat p.txt; fail "patrol after the repair"; }
	grep "not being recorded" p.txt && fail "still not recorded"
	$S service install > i.txt || fail "service install a third time"
	grep Repaired i.txt && fail "repaired again"

	echo "=== uninstall with the bot there"
	$S service uninstall > un.txt || fail "uninstall"
	cat un.txt
	grep -q "bot is still installed" un.txt || fail "the bot is not said"

	echo "=== the account deleted and its uid taken: the steps printed, run as they are"
	$S service install || fail "service install"
	$S service start --bot || fail "start --bot"
	old=$(id -u shentu)
	lines=$(grep -c . "$D/log.jsonl")
	rc-service shentu-bot stop
	deluser shentu
	adduser -S -D -H -u "$old" other || fail "another account with that uid"
	$S patrol > o.txt 2>&1 && fail "patrol ran"
	sleep 1
	grep -q "shentu patrol did not run" /var/log/messages || fail "not said in the system log"
	$S service install > o.txt 2>&1 && fail "installed over another account's folder"
	cat o.txt
	sed -n 's/^    //p' o.txt > steps.sh
	[ "$(grep -c . steps.sh)" = 7 ] || { cat steps.sh; fail "not the seven steps"; }
	grep '^while ' steps.sh > wait.sh || fail "no step that waits"
	echo "$(command -v pidof) is $(readlink -f "$(command -v pidof)")"
	timeout 5 sh wait.sh || fail "the waiting step waits with nothing of Shentu's running: $(pidof shentu)"
	timeout 120 sh -e steps.sh || fail "the steps ended with $?"
	[ "$(id -u shentu)" != "$old" ] || fail "the same uid: this case shows nothing"
	[ "$(stat -c '%U %a' "$D")" = "shentu 700" ] && [ -z "$(notshentu)" ] || { notshentu; fail "not the account's again"; }
	[ "$(grep -c . "$D/log.jsonl")" -ge "$lines" ] || fail "log.jsonl lost lines"
	[ "$(stat -c '%U %a' /root/keep) $(cat /root/keep)" = "root 600 keep" ] || fail "a link's target was changed"
	$S --confine patrol > p.txt 2>&1 || { cat p.txt; fail "patrol after the steps"; }
	grep "not being recorded" p.txt && fail "not recorded after the steps"
	rc-service crond status | grep -q started || fail "crond is not back"
	rc-service shentu-bot status | grep -q started || fail "the bot is not back"
	sleep 2
	timeout 5 sh wait.sh && fail "the waiting step does not wait for the bot"
	rc-service shentu-bot stop
	timeout 10 sh wait.sh || fail "the waiting step goes on after the bot ended"
	;;
links)
	echo "=== a shentu account that is a person's: refused, nothing installed"
	adduser -D -s /bin/sh shentu
	$S service install > o.txt 2>&1 && fail "installed"
	cat o.txt
	grep -q "not one Shentu can use" o.txt || fail "no reason"
	crontab -l -u root | grep -q shentu && fail "crontab changed"
	[ "$(stat -c %U "$D")" = root ] || fail "$D was given"
	deluser shentu

	echo "=== another state_dir: refused"
	sed -i 's,^state_dir = .*,state_dir = "/srv/other",' /etc/shentu/shentu.toml
	$S service install > o.txt 2>&1 && fail "installed"
	cat o.txt
	grep -q "state_dir is /srv/other" o.txt || fail "no reason"
	id shentu 2> /dev/null && fail "the account was made"
	sed -i 's,^state_dir = .*,state_dir = "/var/lib/shentu",' /etc/shentu/shentu.toml

	$S service install || fail "service install"
	T=/root/targets
	mkdir -m 0700 "$T" "$T/dir"
	for n in bot.json.tmp state.json.tmp log.jsonl bot.lock attacks.lock; do
		echo "keep $n" > "$T/$n"
		chmod 600 "$T/$n"
		ln -sf "$T/$n" "$D/$n"
	done
	ln -s "$T/dir" "$D/reports"
	ln -s "$T/new" "$D/budget.json" # no such file: writing through it would make it
	chown -h shentu:shentu "$D"/*
	state() { find "$T" | sort | while read -r p; do stat -c '%n %u %g %a %Y %s' "$p"; [ -d "$p" ] || sha256sum "$p"; done; }
	state > before.txt
	sleep 1
	echo "=== the guided setup, with the links there"
	python3 /t/openrc-wizard.py "$F"
	echo "setup ended with $?"
	state > after.txt
	diff before.txt after.txt || fail "setup changed what a link leads to"
	$S service install || fail "service install again"
	state > after.txt
	diff before.txt after.txt || fail "service install changed what a link leads to"

	echo "=== a FIFO for log.jsonl: root's budget does not wait on it"
	$S budget --tokens 1000 > /dev/null || fail "budget --tokens"
	mkfifo "$T/fifo" && ln -sf "$T/fifo" "$D/log.jsonl"
	timeout 20 $S budget < /dev/null || fail "budget, a link to a FIFO: $?"
	mv "$T/fifo" "$D/log.jsonl"
	timeout 20 $S budget < /dev/null > o.txt || fail "budget, a FIFO: $?"
	cat o.txt
	grep -q "not a regular file" o.txt || fail "why it is not known is not said"

	echo "=== the shentu account deleted: root still does not write there"
	rc-service crond stop
	deluser shentu
	ls -lan "$D" > d1.txt
	sleep 1
	$S patrol > o.txt 2>&1 && fail "patrol ran"
	cat o.txt
	grep -q "service install" o.txt || fail "what to do is not said"
	python3 /t/openrc-wizard.py "$F" > o.txt 2>&1
	tail -n 5 o.txt
	ls -lan "$D" > d2.txt
	diff d1.txt d2.txt || fail "root wrote in the folder"
	;;
switch)
	python3 /t/openrc-wizard.py "$F" > setup.txt || { cat setup.txt; fail "setup"; }
	bot() { python3 -c 'import json, sys; print(json.load(open("/var/lib/shentu/bot.json")).get(sys.argv[1]) or 0)' "$1"; }
	mine() { [ "$(stat -c '%U %a' "$1")" = "shentu 600" ] || { ls -la "$D"; fail "$1 is not the account's, 0600"; }; }
	[ "$(bot user_id)" = 1001 ] || fail "not paired: this case shows nothing"
	mkdir /root/save
	cp -p "$D/bot.json" /etc/shentu/setup.toml /etc/shentu/env /root/save/
	# The daily report where no channel is set: it cannot be sent, and the patrol
	# ends with that error. Any other end fails.
	dailynochannel() {
		$S --confine patrol --daily > p.txt 2>&1; rc=$?
		cat p.txt
		[ $rc = 1 ] && [ "$(tail -n 1 p.txt)" = "shentu: notify failed (findings are not marked as sent): no notify url configured" ] || fail "patrol ended with $rc, and not because no channel is set"
	}
	restore() { cp -p /root/save/bot.json "$D/"; cp -p /root/save/setup.toml /root/save/env /etc/shentu/; }

	echo "=== no channel in the settings files: the patrol unpairs, the daily report says how to turn the bot off"
	sed -i '/^\[notify\]/,/^url/d' /etc/shentu/setup.toml
	sed -i '/^NOTIFY_URL=/d' /etc/shentu/env
	dailynochannel
	[ "$(bot user_id)" = 0 ] || fail "still paired"
	mine "$D/bot.json"
	mine "$D/bot-off-at"
	grep -q "shentu service uninstall --bot" p.txt || fail "the command is not said"
	grep "systemctl" p.txt && fail "systemctl is named"

	echo "=== a bot with nothing to do waits: OpenRC would start one that ended again"
	rc-service crond stop # a patrol at the half hour would be one more shentu
	rc-service shentu-bot stop
	rc-service shentu-bot start || fail "start"
	sleep 5
	p=$(pidof shentu)
	[ -n "$p" ] || fail "the bot ended"
	sleep 35
	[ "$(pidof shentu)" = "$p" ] || fail "another bot: $p, then $(pidof shentu)"
	rc-service shentu-bot stop
	chown root:root "$D/bot-off-at"
	$S service install > i.txt || fail "service install"
	mine "$D/bot-off-at"

	echo "=== setup, where the account cannot write bot.lock: said, and not done as root"
	restore
	rc-service shentu-bot start || fail "start"
	chown root:root "$D/bot.lock"
	chmod 600 "$D/bot.lock"
	cp "$D/bot.json" /root/save/now.json
	python3 /t/openrc-wizard.py "$F" skip > o.txt && { cat o.txt; fail "setup ended as done"; }
	cat o.txt
	grep -q "still paired" o.txt || fail "setup does not say that the account is still paired"
	[ "$(bot user_id)" = 1001 ] && [ "$(stat -c %U "$D/bot.json")" = shentu ] || { ls -la "$D"; fail "root wrote bot.json"; }
	dailynochannel
	grep -qF '`sudo shentu bot unpair`' p.txt || fail "the daily report does not give the command"
	[ "$(bot user_id)" = 1001 ] || fail "unpaired: the command below shows nothing"
	# No patrol was chosen and cron is off: the command turns neither on, and starts no bot
	crontab -l -u root | sed '/^# BEGIN shentu patrol/,/^# END shentu patrol/d' > cron.txt
	crontab -u root cron.txt
	rc-service crond stop
	rc-update del crond default
	echo root > /root/keep
	ln -sf /root/keep "$D/surface-notice.json" && [ -L "$D/surface-notice.json" ] || fail "no link to root's file"
	sudo() { "$@"; }
	c=$(sed -n 's/^    \(sudo .*shentu bot unpair\)$/\1/p' o.txt | tail -n 1)
	echo "the command setup gave: $c"
	eval "$c" > c.txt 2>&1; rc=$?
	cat c.txt
	[ $rc = 0 ] || fail "the command setup gave ended with $rc"
	[ "$(bot user_id)" = 0 ] || fail "still paired after the command setup gave"
	grep -q "Repaired $D: .*bot.lock" c.txt || fail "the repair is not said"
	mine "$D/bot.json"
	mine "$D/bot.lock"
	crontab -l -u root | grep shentu && fail "the patrol was turned on"
	rc-service crond status && fail "cron was started"
	rc-update show default | grep crond && fail "cron is started at boot"
	[ -z "$(pidof shentu)" ] && [ ! -e /etc/init.d/shentu-bot ] || fail "a bot was started"
	[ "$(cat /root/keep)" = root ] && [ "$(stat -c %U /root/keep)" = root ] || fail "root's file behind a link was changed"
	rm "$D/surface-notice.json"

	echo "=== a bot that cannot be stopped: said, by install and by uninstall, and the new one is not said to run"
	rc-service crond stop
	restore
	$S service install --bot || fail "service install --bot"
	sleep 2
	p=$(pidof shentu)
	[ -n "$p" ] || fail "no bot"
	# OpenRC's own lock on the service, held by another
	python3 -c 'import fcntl, time; f = open("/run/openrc/exclusive/shentu-bot", "w"); fcntl.flock(f, fcntl.LOCK_EX); time.sleep(60)' &
	l=$!
	sleep 1
	$S service install --bot > o.txt 2>&1 && { cat o.txt; fail "installed over a bot that runs on"; }
	cat o.txt
	grep -q "could not be stopped, so it still runs with its earlier settings" o.txt || fail "not said"
	$S service uninstall --bot > o.txt 2>&1 && { cat o.txt; fail "uninstalled a bot that runs on"; }
	cat o.txt
	[ "$(pidof shentu)" = "$p" ] && [ -e /etc/init.d/shentu-bot ] || fail "the bot or its script is gone: this case shows nothing"
	kill "$l"
	wait "$l"

	echo "=== a lower level: another process, without the capability to change the firewall"
	grep -q '^interaction = 3' /etc/shentu/setup.toml || fail "interaction is not 3"
	caps() { sed -n 's/^CapEff:.*\(.....\)$/\1/p' "/proc/$1/status"; }
	[ "$(caps "$p")" = 83004 ] || fail "at interaction 3: $(caps "$p")"
	sed -i 's/^interaction = 3/interaction = 2/' /etc/shentu/setup.toml
	$S service install --bot || fail "service install --bot"
	sleep 2
	n=$(pidof shentu)
	[ -n "$n" ] && [ "$n" != "$p" ] || fail "the same bot: $p, then $n"
	[ "$(caps "$n")" = 80004 ] || fail "at interaction 2: $(caps "$n")"

	echo "=== setup: the bot is off and the account unpaired"
	restore
	$S service install > /dev/null || fail "service install"
	$S service install --bot || fail "service install --bot"
	python3 /t/openrc-wizard.py "$F" skip > o.txt || { cat o.txt; fail "setup"; }
	cat o.txt
	grep -q "The Telegram bot was stopped; the account paired with it can no longer operate this server" o.txt || fail "not said"
	sleep 2
	[ -z "$(pidof shentu)" ] && [ ! -e /etc/init.d/shentu-bot ] || fail "the bot is still there"
	[ "$(bot user_id)" = 0 ] && [ "$(bot totp_secret)" = 0 ] || fail "still paired"
	mine "$D/bot.json"
	grep '"tool":"bot_unpair"' "$D/log.jsonl" | grep -q '"actor":"setup"' || fail "the unpairing is not in log.jsonl"
	[ -z "$(notshentu)" ] || { notshentu; fail "state files not the account's"; }
	;;
noip6)
	ip6tables -V | grep -q legacy || fail "not ip6tables-legacy"
	ip6tables -S 2>&1 && fail "ip6tables has a filter table: this case shows nothing"
	sed -i 's/^interaction = 1/interaction = 3/' /etc/shentu/shentu.toml
	grep -q '^interaction = 3' /etc/shentu/shentu.toml || fail "interaction line"
	$S service install || fail "service install"
	ask() { printf '%s\n' "do $1" y exit | $S chat > chat.txt 2>&1 || { cat chat.txt; fail "chat"; }; cat chat.txt; }

	echo "=== IPv4: blocked, unblocked, blocked"
	ask 'block_ip {"ip":"203.0.113.9","ttl":"10m","reason":"ci","override_unverified":true}'
	ipset list shentu4 | grep -q '^203.0.113.9 timeout' || fail "not in the set"
	iptables -S INPUT 1 | grep -q -- "-j SHENTU" || { iptables -S; fail "no jump"; }
	ask 'unblock_ip {"ip":"203.0.113.9"}'
	ipset list shentu4 | grep '^203.0.113.9' && fail "still in the set"
	ask 'block_ip {"ip":"203.0.113.9","ttl":"10m","reason":"ci","override_unverified":true}'
	ipset list shentu4 | grep -q '^203.0.113.9 timeout' || fail "not in the set again"

	echo "=== IPv6: refused, with nothing left of it"
	ask 'block_ip {"ip":"2001:db8::9","ttl":"10m","reason":"ci","override_unverified":true}'
	grep -q '"blocked":"2001:db8::9"' chat.txt && fail "said to be blocked"
	grep -q "ip6tables" chat.txt || fail "no reason"
	ipset list -n | grep shentu6 && fail "the IPv6 set was left"
	ipset list shentu4 | grep -q '^203.0.113.9 timeout' || fail "the IPv4 block is gone"

	echo "=== uninstall: IPv4 and the crontab done, IPv6 said, not 0"
	$S service uninstall > un.txt 2>&1; rc=$?
	cat un.txt
	echo "uninstall ended with $rc"
	[ $rc != 0 ] || fail "IPv6 was not read, and that is not in the exit status"
	grep -q "ip6tables" un.txt || fail "IPv6 is not said"
	crontab -l -u root | grep shentu && fail "root's crontab still has the patrol"
	iptables -S | grep SHENTU && fail "the IPv4 chain or jump is there"
	ipset list -n | grep shentu && fail "a set is there"
	;;
*) fail "usage: openrc-setup-cases.sh guided|links|switch|noip6" ;;
esac
echo "all passed"
