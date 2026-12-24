package tools

import (
	"context"
	"encoding/json"
	"fmt"
)

// windowsSupported are the tools that work on Windows. Default deny: a
// tool not listed (a new Linux-only one) refuses
// on Windows rather than returning an empty, clean-looking result.
var windowsSupported = map[string]bool{
	"ssh_logins": true, "listening_ports": true, "processes": true, "accounts_audit": true,
	"package_vulns": true, "app_vulns": true, "app_code_audit": true, "site_profile": true,
	"file_changes": true, "cert_expiry": true, "log_search": true, "notify": true,
	"block_ip": true, "unblock_ip": true, // Windows Firewall rules in the Shentu group (winfirewall.go)
	"attack_attempts": true, // the patrol's attack state (IIS, #369): read the same as on Linux
}

// darwinSupported are the tools that read macOS itself; the others still
// read Linux's sources there (/proc, Linux log paths) and would come back
// empty, which must not pass for clean. The platform's own readers are
// for later.
var darwinSupported = map[string]bool{
	"attack_attempts": true, // M4: what detection kept from Homebrew's web logs (unverified)
	"package_vulns":   true, "app_vulns": true, "app_code_audit": true, "site_profile": true, "notify": true,
	"listening_ports": true, "processes": true, // M0: hostenv's darwin collector (netstat/lsof, ps)
	"accounts_audit": true,                      // M0: dscl, authorized_keys, sudoers when readable
	"file_changes":   true, "cert_expiry": true, // M0: ctime and owners on macOS; Homebrew's certbot
	"log_search": true,                     // M0: macOS's and Homebrew's text logs (not the unified log)
	"ssh_logins": true,                     // M0: sshd's events in the unified log (log show; root or the admin group)
	"block_ip":   true, "unblock_ip": true, // M3: pf, anchor com.apple/shentu (pffirewall.go)
}

// freebsdSupported are the tools with a real result on FreeBSD so far.
var freebsdSupported = map[string]bool{
	"package_vulns": true,                     // F2: pkg audit against the host's VuXML (freebsdvulns.go)
	"ssh_logins":    true,                     // F4: sshd's lines in /var/log/auth.log (unverified, as Linux's text logs)
	"block_ip":      true, "unblock_ip": true, // F4: pf, anchor "shentu" (pffirewall.go)
	"listening_ports": true, // sockstat, ps
	"attack_attempts": true, // F4: what detection kept from the default nginx and Apache logs (unverified)
}

// openbsdSupported are the tools with a real result on OpenBSD so far.
var openbsdSupported = map[string]bool{
	"ssh_logins":    true,                     // O1: sshd's lines in /var/log/authlog (unverified)
	"package_vulns": true,                     // O2: errata not installed (syspatch), packages with a newer build (openbsdvulns.go)
	"block_ip":      true, "unblock_ip": true, // O3c: pf, anchor "shentu" (pffirewall.go)
	"listening_ports": true, // fstat, netstat, ps
	"attack_attempts": true, // O3b: what detection kept from httpd's or nginx's logs in /var/www/logs (unverified)
}

// SupportedOn says whether tool name gives a real result on goos.
func SupportedOn(name, goos string) bool {
	switch goos {
	case "linux":
		return true
	case "windows":
		return windowsSupported[name]
	case "darwin":
		return darwinSupported[name]
	case "freebsd":
		return freebsdSupported[name]
	case "openbsd":
		return openbsdSupported[name]
	}
	return false
}

// unsupportedHere is whether the platform the tools run on (HostGOOS, which
// block_ip goes by too) is Windows: tests that run the tools as on Linux set
// HostGOOS, and these guards follow it.
func unsupportedHere() bool { return HostGOOS == "windows" }

// errUnsupported is what such a tool returns on Windows.
func errUnsupported(name string) error {
	return fmt.Errorf("%s is not supported on Windows yet; see site_profile (Windows facts and checks: accounts, processes, logon failures, firewall, autostart entries)", name)
}

// guardWindows replaces the Run (and Preview) of every tool not in
// windowsSupported with an error on Windows.
func guardWindows(ts []Tool) []Tool {
	if !unsupportedHere() {
		return ts
	}
	for i := range ts {
		if windowsSupported[ts[i].Name] {
			continue
		}
		name := ts[i].Name
		ts[i].Run = func(context.Context, *Env, json.RawMessage) (any, error) { return nil, errUnsupported(name) }
		if ts[i].Preview != nil {
			ts[i].Preview = func(json.RawMessage) (string, error) { return "", errUnsupported(name) }
		}
	}
	return ts
}
