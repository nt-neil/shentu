package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nt-neil/shentu/tools"
)

// TestMain runs the dispatch tests as on Linux, the platform every role is
// written for, whatever this machine is; the platform tests switch it.
func TestMain(m *testing.M) {
	if hostGOOS != runtime.GOOS { // what the program runs with, before the tests change it
		fmt.Fprintf(os.Stderr, "hostGOOS is %q, not this platform's %q\n", hostGOOS, runtime.GOOS)
		os.Exit(1)
	}
	hostGOOS = "linux"
	tools.HostGOOS = "linux"                     // block_ip as on Linux; the platform tests switch it
	tools.KeepLoginIndex = false                 // the gate's checks never read this host's journal
	tools.NFTCheck = func() error { return nil } // nft is stubbed; tools' TestNFTMissing checks the real one
	os.Exit(m.Run())
}

func onPlatform(t *testing.T, goos string) {
	old := hostGOOS
	hostGOOS = goos
	t.Cleanup(func() { hostGOOS = old })
}

// subRequestsOf are the model requests the sub-agents made.
func subRequestsOf(h *hostileModel) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, r := range h.requests {
		if strings.Contains(r, subMarker) {
			out = append(out, r)
		}
	}
	return out
}

// E, 1d: on Windows the attack role gets its tools (attack_attempts reads
// the IIS detection's state) and is asked for block proposals, which are
// kept: block_ip works there (Windows Firewall).
func TestDispatchWindowsAttack(t *testing.T) {
	onPlatform(t, "windows")
	h := &hostileModel{replies: []string{
		call("dispatch", `{"tasks":[{"role":"attack"}]}`),
		answerMsg(`{"status":"complete","findings":[],"proposals":[{"action":"propose_block_ip","ip":"203.0.113.9"}]}`),
		done,
	}}
	a, _ := dispatchAgent(t, h, nil, nil)
	a.run(context.Background(), []message{{Role: "user", Content: "go"}})
	subs := subRequestsOf(h)
	if len(subs) != 1 {
		t.Fatalf("%d sub-agent requests", len(subs))
	}
	if !strings.Contains(subs[0], `"name":"attack_attempts"`) || !strings.Contains(subs[0], `"name":"log_search"`) {
		t.Error("the Windows attack sub-agent was offered the wrong tools")
	}
	if !strings.Contains(subs[0], "propose_block_ip") {
		t.Error("the Windows sub-agent was not asked for proposals")
	}
	reps := lastReports(t, h)
	if len(reps) != 1 || len(reps[0].Proposals) != 1 || reps[0].Proposals[0].IP != "203.0.113.9" || len(reps[0].Unchecked) != 0 {
		t.Errorf("report: %+v", reps)
	}
}

// E, M4: on macOS every role runs: patrol and surface both get a
// sub-agent and report complete (closed roles: TestParseReportUncheckedWhy).
func TestDispatchMacOSRoles(t *testing.T) {
	onPlatform(t, "darwin")
	h := &hostileModel{replies: []string{
		call("dispatch", `{"tasks":[{"role":"patrol"},{"role":"surface"}]}`),
		answerMsg(`{"status":"complete","findings":[]}`),
		answerMsg(`{"status":"complete","findings":[]}`),
		done,
	}}
	a, _ := dispatchAgent(t, h, nil, nil)
	a.run(context.Background(), []message{{Role: "user", Content: "go"}})
	if subs := subRequestsOf(h); len(subs) != 2 {
		t.Fatalf("sub-agent requests: %d", len(subs))
	}
	for _, r := range lastReports(t, h) {
		if r.Status != "complete" || strings.Contains(r.Reason, "not available") {
			t.Errorf("report: %+v", r)
		}
	}
}

func TestToolsSupportedOn(t *testing.T) {
	for _, c := range []struct {
		name, goos string
		want       bool
	}{
		{"attack_attempts", "linux", true}, {"attack_attempts", "windows", true}, {"attack_attempts", "darwin", true}, {"attack_attempts", "freebsd", true}, {"attack_attempts", "openbsd", true}, // F4, O3b
		{"processes", "windows", true}, {"processes", "darwin", true}, {"listening_ports", "darwin", true}, {"listening_ports", "freebsd", true}, {"listening_ports", "openbsd", true}, {"processes", "freebsd", false}, // M0
		{"accounts_audit", "darwin", true}, {"log_search", "darwin", true}, {"package_vulns", "darwin", true}, // M0
		{"cert_expiry", "darwin", true}, {"file_changes", "darwin", true}, {"ssh_logins", "darwin", true}, // M0
		{"block_ip", "windows", true}, {"block_ip", "darwin", true}, {"block_ip", "freebsd", true}, {"block_ip", "openbsd", true}, {"block_ip", "netbsd", false}, // M3, F4, O3c: pf {"processes", "plan9", false},
	} {
		if got := tools.SupportedOn(c.name, c.goos); got != c.want {
			t.Errorf("%s on %s: %v", c.name, c.goos, got)
		}
	}
	for _, goos := range []string{"linux", "windows"} { // 1d: Windows as Linux
		for role := range subRoles {
			r, missing, open := roleFor(role, goos)
			if !open || len(missing) != 0 || len(r.tools) != len(subRoles[role].tools) || r.propose != subRoles[role].propose {
				t.Errorf("%s on %s changed: %+v, missing %v", role, goos, r, missing)
			}
		}
	}
	if r, _, _ := roleFor("attack", "darwin"); !r.propose { // M3: pf
		t.Error("no proposals on macOS, which blocks with pf")
	}
	if r, _, _ := roleFor("attack", "freebsd"); !r.propose { // F4: pf
		t.Error("no proposals on FreeBSD, which blocks with pf")
	}
	if r, _, _ := roleFor("attack", "openbsd"); !r.propose { // O3c: pf
		t.Error("no proposals on OpenBSD, which blocks with pf")
	}
	if r, _, _ := roleFor("attack", "netbsd"); r.propose {
		t.Error("proposals on NetBSD (no block_ip there)")
	}
}

// S-E3: off Linux, Windows and macOS (1d, M4) the automatic incident
// check is not made and takes no daily slot; the daily report says why.
func TestAutoDispatchOffLinux(t *testing.T) {
	for _, goos := range []string{"freebsd"} {
		t.Run(goos, func(t *testing.T) {
			onPlatform(t, goos)
			h := &hostileModel{replies: []string{done}}
			cfg, env, out := autoSetup(t, h)
			now := time.Now()
			id, err := autoIncident(context.Background(), cfg, env, []autoCandidate{l3(1)}, now)
			if err != nil || id != "" {
				t.Fatalf("dispatched: %q %v", id, err)
			}
			st := readState(t, cfg)
			if len(st.Dispatches) != 0 || len(*out) != 0 || len(h.requests) != 0 {
				t.Errorf("slots %d, sent %d, model calls %d", len(st.Dispatches), len(*out), len(h.requests))
			}
			if sec := autoIncidentSection(cfg, now); !strings.Contains(sec, "platform 1") || !strings.Contains(sec, "Linux, Windows and macOS only") {
				t.Errorf("daily: %s", sec)
			}
		})
	}
}

// 1d: on Windows the automatic incident check is made as on Linux, with
// the same caps: one per round, the incident role with its tools, and the
// same L3-only candidates.
func TestAutoDispatchWindows(t *testing.T) {
	onPlatform(t, "windows")
	h := &hostileModel{replies: []string{done}}
	cfg, env, out := autoSetup(t, h)
	now := time.Now()
	id, err := autoIncident(context.Background(), cfg, env, []autoCandidate{l3(1), l3(2)}, now)
	if err != nil || id == "" {
		t.Fatalf("not dispatched on Windows: %q %v", id, err)
	}
	st := readState(t, cfg)
	if len(st.Dispatches) != 1 || len(*out) != 1 || st.skippedSince(now.Add(-autoWindow))[autoSkipPlatform] != 0 {
		t.Errorf("slots %d, notices %d, skipped %v", len(st.Dispatches), len(*out), st.skippedSince(now.Add(-autoWindow)))
	}
	subs := subRequestsOf(h)
	if len(subs) != 1 || !strings.Contains(subs[0], `"name":"attack_attempts"`) {
		t.Errorf("incident sub-agent on Windows: %d requests", len(subs))
	}
}

// M4: on macOS the automatic incident check is made, as on Linux.
func TestAutoDispatchMacOS(t *testing.T) {
	onPlatform(t, "darwin")
	h := &hostileModel{replies: []string{done}}
	cfg, env, _ := autoSetup(t, h)
	id, err := autoIncident(context.Background(), cfg, env, []autoCandidate{l3(1)}, time.Now())
	if err != nil || id == "" {
		t.Fatalf("not dispatched: %q %v", id, err)
	}
	if st := readState(t, cfg); len(st.Dispatches) != 1 {
		t.Errorf("slots %d", len(st.Dispatches))
	}
}
