#!/bin/sh
# The guided setup where OpenRC runs the services, in an Alpine container
# booted with OpenRC (as openrc-cases.sh's), run by oldlinux.yml's openrc
# job as root: openrc-setup-cases.sh guided|links. Telegram and the model
# are openrc-fakes.py's, on this machine; the container has no network.
#   guided  setup from the first question to the first report: nothing in
#           the state folder is root's after it, and the patrol, the bot
#           and block_ip work as the shentu account; files an earlier
#           version left to root are given back by service install
#   links   links to root's files left in the state folder, as the shentu
#           account could: setup and service install change none of them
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
	timeout 20 $S budget < /dev/null || fail "budget, a FIFO: $?"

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
*) fail "usage: openrc-setup-cases.sh guided|links" ;;
esac
echo "all passed"
