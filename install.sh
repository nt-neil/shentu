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
		*) echo "Shentu supports Linux and macOS (Windows: see INSTALL.md in the Windows zip)" >&2; exit 1 ;;
	esac
	case "$(uname -m)" in
		x86_64|amd64) ARCH=amd64 ;;
		aarch64|arm64) ARCH=arm64 ;;
		*) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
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
	for u in shentu-patrol.service shentu-patrol.timer shentu-daily.service shentu-daily.timer shentu-bot.service; do
		install -m 0644 "$SRC/packaging/$u" "/etc/systemd/system/$u"
	done
	systemctl daemon-reload
	[ -x /usr/sbin/nft ] ||
		echo "Note: nftables is not installed (/usr/sbin/nft), so block_ip will not work. Install it: sudo apt install nftables (Debian, Ubuntu) or sudo dnf install nftables (Rocky, Alma, RHEL)."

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

main "$@"
