#!/bin/sh
# Install Shentu from a release archive. Usage:
#   curl -fsSL https://github.com/nt-neil/shentu/releases/latest/download/install.sh | sudo sh
# or, from an unpacked archive:  sudo ./install.sh
set -eu

main() {
	REPO="nt-neil/shentu"
	[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
	case "$(uname -s)" in
		Linux) OS=linux ;;
		Darwin) OS=darwin ;;
		FreeBSD) OS=freebsd ;;
		OpenBSD) OS=openbsd ;;
		*) echo "Shentu supports Linux, macOS, FreeBSD and OpenBSD (Windows: see INSTALL.md in the Windows zip)" >&2; exit 1 ;;
	esac
	case "$(uname -m)" in
		x86_64|amd64) ARCH=amd64 ;;
		aarch64|arm64) ARCH=arm64 ;;
		*) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
	esac
	# Linux: Shentu's services are systemd units, or where OpenRC runs the
	# services (Alpine, Gentoo), root's crontab and /etc/init.d/shentu-bot,
	# which `shentu service install` (or the guided setup) puts in. Where
	# neither runs (runit, SysV init, a container), stop here, before
	# anything is installed, unless SHENTU_NO_SERVICE=1 asks for Shentu
	# without its services.
	NO_SERVICE=""
	INIT=""
	if [ "$OS" = linux ]; then
		case "${SHENTU_NO_SERVICE:-}" in
			"" | 0 | [Nn][Oo] | [Ff][Aa][Ll][Ss][Ee]) ;;
			1 | [Yy][Ee][Ss] | [Tt][Rr][Uu][Ee]) NO_SERVICE=1 ;;
			*)
				echo "SHENTU_NO_SERVICE is \"$SHENTU_NO_SERVICE\": set it to 1, yes or true to install Shentu without its services, or leave it unset. Nothing was installed." >&2
				exit 1
				;;
		esac
		PID1=$(cat /proc/1/comm 2> /dev/null || true)
		if [ -d /run/systemd/system ]; then
			INIT=systemd
		elif [ "$PID1" = openrc-init ] || { [ "$PID1" = init ] && [ -d /run/openrc ]; }; then
			INIT=openrc
		fi
		if [ -z "$NO_SERVICE" ] && [ -z "$INIT" ]; then
			echo "This system runs neither systemd nor OpenRC, so Shentu's services (its patrols and its bot) cannot be installed here. Nothing was installed." >&2
			echo "To install Shentu without its services, run the installer again with SHENTU_NO_SERVICE=1 (for example: curl -fsSL https://github.com/$REPO/releases/latest/download/install.sh | sudo SHENTU_NO_SERVICE=1 sh), then have your own scheduler run /usr/local/bin/shentu patrol every 30 minutes and /usr/local/bin/shentu patrol --daily once a day, as root." >&2
			exit 1
		fi
	fi
	case "$OS" in
		freebsd|openbsd)
			install_bsd
			return
			;;
	esac

	# Use files next to this script only when it was run as a file from an unpacked
	# release archive; when piped into sh, $0 is "sh" and we always download.
	SRC=""
	case "$0" in
		*install.sh) [ -f "$0" ] && SRC=$(cd "$(dirname "$0")" && pwd) ;;
	esac
	if [ -n "$SRC" ] && [ -x "$SRC/shentu" ]; then
		echo "installing from $SRC"
	else
		TMP=$(mktemp -d)
		trap 'rm -rf "$TMP"' EXIT
		BASE="https://github.com/$REPO/releases/latest/download"
		A="shentu_${OS}_$ARCH.tar.gz"
		curl -fsSL -o "$TMP/shentu.tar.gz" "$BASE/$A"
		curl -fsSL -o "$TMP/checksums.txt" "$BASE/checksums.txt"
		SUM="sha256sum -c -"
		[ "$OS" = darwin ] && SUM="shasum -a 256 -c -"
		(cd "$TMP" && grep " $A\$" checksums.txt | sed "s/$A/shentu.tar.gz/" | $SUM)
		tar -xzf "$TMP/shentu.tar.gz" -C "$TMP"
		SRC="$TMP"
	fi

	if [ "$OS" = darwin ]; then
		install_darwin
		return
	fi
	install -m 0755 "$SRC/shentu" /usr/local/bin/shentu
	# RHEL-family sudo has no /usr/local/bin in secure_path, so `sudo shentu` would not be found.
	[ -e /usr/bin/shentu ] || ln -s /usr/local/bin/shentu /usr/bin/shentu
	install -d -m 0755 /etc/shentu
	install -d -m 0700 /var/lib/shentu
	[ -f /etc/shentu/shentu.toml ] || install -m 0644 "$SRC/packaging/shentu.toml" /etc/shentu/shentu.toml
	[ -f /etc/shentu/env ] || install -m 0600 /dev/null /etc/shentu/env
	if [ -n "$NO_SERVICE" ]; then
		echo "Shentu installed without its services (SHENTU_NO_SERVICE=1)."
		# Its services from an earlier install are left as they are (S-515-2).
		if [ -e /etc/systemd/system/shentu-patrol.service ] || [ -e /etc/systemd/system/shentu-bot.service ]; then
			echo "Shentu's services were already installed here and are left as they are: the patrols run the new binary from their next run, but a bot that is running keeps the old one until it is restarted: sudo systemctl restart shentu-bot"
			return
		fi
		if [ -e /etc/init.d/shentu-bot ] || grep -q "^# BEGIN shentu patrol" /etc/crontabs/root 2> /dev/null; then
			echo "Shentu's services were already installed here and are left as they are: the patrols run the new binary from their next run, but a bot that is running keeps the old one until it is restarted: sudo shentu service install --bot"
			return
		fi
		echo "Next: have your own scheduler run /usr/local/bin/shentu patrol every 30 minutes and /usr/local/bin/shentu patrol --daily once a day, as root; settings are in /etc/shentu/shentu.toml."
		return
	fi
	if [ "$INIT" = openrc ]; then
		echo "OpenRC runs Shentu's services here: the guided setup turns them on (or: sudo shentu service install, and sudo shentu service install --bot); they run as the shentu account."
		if [ -e /etc/init.d/shentu-bot ]; then
			echo "The bot runs the old binary until it is restarted: sudo shentu service install --bot"
		fi
	else
		for u in shentu-patrol.service shentu-patrol.timer shentu-daily.service shentu-daily.timer shentu-bot.service; do
			install -m 0644 "$SRC/packaging/$u" "/etc/systemd/system/$u"
		done
		systemctl daemon-reload
	fi
	# block_ip uses nftables, or iptables with ipset where nftables is not installed.
	if [ ! -x /usr/sbin/nft ] && ! { command -v iptables && command -v ipset; } > /dev/null 2>&1; then
		echo "Note: block_ip will not work here: it needs nftables, or iptables with ipset. Install nftables: sudo apt install nftables (Debian, Ubuntu) or sudo dnf install nftables (Rocky, Alma, RHEL)."
	fi

	echo "Shentu installed."
	# Piped into sh, stdin is the script itself; the guided setup reads the terminal instead.
	# SHENTU_NO_SETUP=1 skips it (for scripts and images).
	if [ -f /etc/shentu/setup.toml ]; then
		echo "Settings kept. To change them: sudo shentu setup"
	elif [ -z "${SHENTU_NO_SETUP:-}" ] && [ -r /dev/tty ] && [ -w /dev/tty ] && (exec </dev/tty) 2>/dev/null; then
		# A fresh install, or an upgrade from a version without the guided setup: steps
		# that are already done (model, notifications, patrols) are offered as "keep".
		echo "Starting the guided setup (Ctrl-C to stop; run 'sudo shentu setup' any time)..."
		/usr/local/bin/shentu setup </dev/tty >/dev/tty 2>&1 || echo "Setup did not finish. Run: sudo shentu setup"
	else
		echo "Next: sudo shentu setup   (guided: model, notifications, survey, patrols)"
	fi
}

# macOS: launchd runs shentu as root, so it goes in /usr/local/shentu/bin,
# root's alone (Homebrew may own /usr/local/bin); /usr/local/bin/shentu
# links to it for typing. Settings in /etc/shentu, state in /var/db/shentu.
# The patrol and bot daemons are installed by setup (or service install).
# Commands run with sudo are given with the full path: whoever owns
# /usr/local/bin could replace the link there.
install_darwin() {
	install -d -o root -g wheel -m 0755 /usr/local/shentu /usr/local/shentu/bin
	install -o root -g wheel -m 0755 "$SRC/shentu" /usr/local/shentu/bin/shentu
	# /usr/local/bin may be Homebrew's (user:admin 0775): made only if missing, never changed.
	[ -d /usr/local/bin ] || install -d -m 0755 /usr/local/bin
	ln -sfn /usr/local/shentu/bin/shentu /usr/local/bin/shentu
	install -d -o root -g wheel -m 0755 /etc/shentu
	install -d -o root -g wheel -m 0700 /var/db/shentu
	[ -f /etc/shentu/shentu.toml ] || install -o root -g wheel -m 0644 "$SRC/packaging/shentu.toml" /etc/shentu/shentu.toml
	[ -f /etc/shentu/env ] || install -o root -g wheel -m 0600 /dev/null /etc/shentu/env
	echo "Shentu installed in /usr/local/shentu/bin."
	if [ -f /etc/shentu/setup.toml ]; then
		echo "Settings kept. To change them: sudo /usr/local/shentu/bin/shentu setup"
		echo "If its services run, restart them for the new binary: sudo /usr/local/shentu/bin/shentu service install (and --bot)"
	elif [ -z "${SHENTU_NO_SETUP:-}" ] && [ -r /dev/tty ] && [ -w /dev/tty ] && (exec </dev/tty) 2>/dev/null; then
		echo "Starting the guided setup (Ctrl-C to stop; run 'sudo /usr/local/shentu/bin/shentu setup' any time)..."
		/usr/local/shentu/bin/shentu setup </dev/tty >/dev/tty 2>&1 || echo "Setup did not finish. Run: sudo /usr/local/shentu/bin/shentu setup"
	else
		echo "Next: sudo /usr/local/shentu/bin/shentu setup   (guided: model, notifications, survey, patrols)"
	fi
}

# FreeBSD and OpenBSD: as on macOS, shentu goes in /usr/local/shentu/bin,
# root's alone: `shentu service` (cron, rc.d, pf) runs it from there only.
# /usr/local/bin/shentu links to it for typing. Settings in /etc/shentu,
# state in /var/lib/shentu. The services are installed by
# `shentu service install` (and --bot, --pf). The base systems have no curl
# or sha256sum: fetch (FreeBSD) or ftp (OpenBSD), and sha256 -q.
install_bsd() {
	AS=sudo
	[ "$OS" = openbsd ] && AS=doas
	S=/usr/local/shentu/bin/shentu
	SRC=""
	case "$0" in
		*install.sh) [ -f "$0" ] && SRC=$(cd "$(dirname "$0")" && pwd) ;;
	esac
	if [ -n "$SRC" ] && [ -x "$SRC/shentu" ]; then
		echo "installing from $SRC"
	else
		TMP=$(mktemp -d)
		trap 'rm -rf "$TMP"' EXIT
		BASE="https://github.com/$REPO/releases/latest/download"
		A="shentu_${OS}_$ARCH.tar.gz"
		GET="fetch -q -o"
		[ "$OS" = openbsd ] && GET="ftp -V -o"
		$GET "$TMP/shentu.tar.gz" "$BASE/$A"
		$GET "$TMP/checksums.txt" "$BASE/checksums.txt"
		WANT=$(grep " $A\$" "$TMP/checksums.txt" | cut -d' ' -f1)
		GOT=$(sha256 -q "$TMP/shentu.tar.gz")
		if [ -z "$WANT" ] || [ "$GOT" != "$WANT" ]; then
			echo "$A does not match checksums.txt" >&2
			exit 1
		fi
		tar -xzf "$TMP/shentu.tar.gz" -C "$TMP"
		SRC="$TMP"
	fi
	install -d -o root -g wheel -m 0755 /usr/local/shentu /usr/local/shentu/bin
	install -o root -g wheel -m 0755 "$SRC/shentu" "$S"
	[ -d /usr/local/bin ] || install -d -m 0755 /usr/local/bin
	ln -sfn "$S" /usr/local/bin/shentu
	install -d -o root -g wheel -m 0755 /etc/shentu
	install -d -o root -g wheel -m 0700 /var/lib/shentu
	[ -f /etc/shentu/shentu.toml ] || install -o root -g wheel -m 0644 "$SRC/packaging/shentu.toml" /etc/shentu/shentu.toml
	[ -f /etc/shentu/env ] || install -o root -g wheel -m 0600 /dev/null /etc/shentu/env
	echo "Shentu installed in /usr/local/shentu/bin."
	if [ -f /etc/shentu/setup.toml ]; then
		echo "Settings kept. To change them: $AS $S setup"
		echo "If the bot service runs, restart it for the new binary: $AS $S service stop --bot, then $AS $S service start --bot"
	elif [ -z "${SHENTU_NO_SETUP:-}" ] && [ -r /dev/tty ] && [ -w /dev/tty ] && (exec </dev/tty) 2>/dev/null; then
		echo "Starting the guided setup (Ctrl-C to stop; run '$AS $S setup' any time)..."
		"$S" setup </dev/tty >/dev/tty 2>&1 || echo "Setup did not finish. Run: $AS $S setup"
	else
		echo "Next: $AS $S setup   (guided: model, notifications, survey), then $AS $S service install   (the patrols)"
	fi
}

main "$@"
