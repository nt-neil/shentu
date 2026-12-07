//go:build windows

package tools

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// TestWinFirewallLive changes this host's Windows Firewall and Task
// Scheduler: it runs on the GitHub windows runners only (windows.yml sets
// SHENTU_LIVE_FIREWALL=1), never on anyone's own machine or VM. The
// addresses are documentation ones (RFC 5737); everything it adds it
// removes again.
func TestWinFirewallLive(t *testing.T) {
	if os.Getenv("SHENTU_LIVE_FIREWALL") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("changes this host's firewall: GitHub windows runners only (SHENTU_LIVE_FIREWALL=1)")
	}
	onBlockPlatform(t, "windows")
	prevD := attackStateDir
	attackStateDir = t.TempDir() // shentu's record of its blocks (winblocks.json)
	t.Cleanup(func() { attackStateDir = prevD })
	ctx := context.Background()
	t0 := time.Now()
	step := func(what string) { t.Logf("%s: %v", what, time.Since(t0).Round(time.Second)) }
	ps := func(script string) string {
		t.Helper()
		out, err := runPowerShell(ctx, script)
		if err != nil {
			t.Fatalf("%v\n%s", err, script)
		}
		return string(out)
	}
	const foreign = "Shentu-Block-203.0.113.88"
	t.Cleanup(func() {
		RemoveWinBlocks(ctx)
		runPowerShell(ctx, "Get-NetFirewallRule -Name '"+foreign+"' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
	})
	ws, err := fwHost()
	if err != nil {
		t.Fatal(err)
	}

	// The self-lockout readers read this host: its gateway is refused.
	infra, err := winInfra()
	if err != nil || len(infra) == 0 {
		t.Fatalf("gateways and DNS servers: %v %v", infra, err)
	}
	if _, err := winSessionPeers(); err != nil {
		t.Fatalf("sessions: %v", err)
	}
	for a := range infra {
		if ip := net.ParseIP(a); ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			_, err := blockIP.Run(ctx, &Env{}, json.RawMessage(`{"ip":"`+a+`","reason":"live test"}`))
			if codeOf(err) != BlockLockout {
				t.Errorf("block of the gateway or DNS server %s: %v", a, err)
			}
			break
		}
	}

	// 1d: WinRM's listeners read on this host (5985 and 5986 at least), and
	// an address in admin_networks refused before anything is written.
	if ports, err := winRMPorts(ws); err != nil || !ports[5985] || !ports[5986] {
		t.Errorf("WinRM ports: %v %v", ports, err)
	}
	// S-374-2: a listener on a port of its own, made through WinRM, is read
	// back from the registry (the Port value where winRMPorts looks), then
	// taken out; the WinRM service is left as it was.
	const lsnAddr = "IP:127.0.0.2"
	wasRunning := strings.TrimSpace(ps("(Get-Service WinRM).Status")) == "Running"
	ps("Start-Service WinRM; New-Item -Path WSMan:\\localhost\\Listener -Transport HTTP -Address '" + lsnAddr + "' -Port 15985 -Force | Out-Null")
	t.Cleanup(func() {
		runPowerShell(ctx, "Get-ChildItem WSMan:\\localhost\\Listener | Where-Object { $_.Keys -contains 'Address="+lsnAddr+"' } | Remove-Item -Recurse -Force")
		// S-374-9: read back that the listener is gone.
		if ports, err := winRMPorts(ws); err != nil || ports[15985] {
			t.Errorf("WinRM listener on 15985 left after cleanup: %v %v", ports, err)
		}
		step("WinRM listener removed")
		if !wasRunning {
			runPowerShell(ctx, "Stop-Service WinRM -Force")
		}
	})
	if ports, err := winRMPorts(ws); err != nil || !ports[15985] {
		t.Errorf("WinRM listener on 15985 not read: %v %v", ports, err)
	}
	step("WinRM listener read")
	withAdminNets(t, "203.0.113.64/26")
	if _, err := blockIP.Run(ctx, &Env{}, json.RawMessage(`{"ip":"203.0.113.70","reason":"live test"}`)); codeOf(err) != BlockLockout || !strings.Contains(err.Error(), "admin_networks") {
		t.Errorf("block in admin_networks: %v", err)
	}
	if got := strings.TrimSpace(ps("@(Get-NetFirewallRule -Name 'Shentu-Block-203.0.113.70' -ErrorAction SilentlyContinue).Count")); got != "0" {
		t.Errorf("a rule for the admin network's address: %s", got)
	}
	SetAdminNetworks(nil)
	// 1d: the button path, as a proposal pressed in Telegram runs it: a
	// verified L2 group listing the address, RemoteBlockCheck, then
	// block_ip from a chat channel (24 h), the rule and its task made;
	// then unblocked.
	gateState(t, grp("live", "203.0.113.0/24", "L2", true, "203.0.113.79"))
	remoteLogins(t, "203.0.113.79", 0)
	bip := net.ParseIP("203.0.113.79").To4()
	if _, code, err := RemoteBlockCheck(ctx, &Env{}, bip); code != BlockOK {
		t.Fatalf("button check: %q %v", code, err)
	}
	if _, err := blockIP.Run(ctx, &Env{Remote: true}, ProposalBlockArgs(bip)); err != nil {
		t.Fatalf("block from the button: %v", err)
	}
	bid := winRuleID(bip)
	if got := strings.TrimSpace(ps("$r = Get-NetFirewallRule -Name '" + bid + "'; '{0}|{1}' -f $r.Group, $r.Action")); got != "Shentu|Block" {
		t.Errorf("the button's rule: %q", got)
	}
	if got := strings.TrimSpace(ps("@(Get-ScheduledTask -TaskPath '\\Shentu\\' -TaskName '" + bid + "' -ErrorAction SilentlyContinue).Count")); got != "1" {
		t.Errorf("the button's task: %s", got)
	}
	if _, err := winUnblock(ctx, bip); err != nil {
		t.Errorf("unblock the button's block: %v", err)
	}
	step("lockout checked")
	// A block: the rule as Windows itself reports it, and its task.
	ip := net.ParseIP("203.0.113.77").To4()
	id := winRuleID(ip)
	if _, err := winBlock(ctx, ip, time.Hour); err != nil {
		t.Fatalf("block: %v", err)
	}
	got := ps("$r = Get-NetFirewallRule -Name '" + id + "'; $f = $r | Get-NetFirewallAddressFilter; " +
		"'{0}|{1}|{2}|{3}|{4}' -f $r.Group, $r.Action, $r.Direction, $r.Enabled, ($f.RemoteAddress -join ',')")
	if strings.TrimSpace(got) != "Shentu|Block|Inbound|True|203.0.113.77" {
		t.Errorf("the rule as Windows reports it: %q", got)
	}
	if got := ps("(Get-ScheduledTask -TaskPath '\\Shentu\\' -TaskName '" + id + "').Principal.UserId"); strings.TrimSpace(got) != "SYSTEM" {
		t.Errorf("the task runs as %q", got)
	}
	step("blocked and read")
	// Again: renewed, still one rule.
	if _, err := winBlock(ctx, ip, 2*time.Hour); err != nil {
		t.Fatalf("renew: %v", err)
	}
	if n := strings.TrimSpace(ps("@(Get-NetFirewallRule -Group 'Shentu').Count")); n != "1" {
		t.Errorf("rules after renewing: %s", n)
	}

	// A rule shentu did not make, in the Shentu group, is left alone.
	const userRule = "Shentu-Block-203.0.113.89"
	ps("New-NetFirewallRule -Name '" + userRule + "' -DisplayName 'user' -Group 'Shentu' -Direction Inbound -Action Block -RemoteAddress 203.0.113.89 | Out-Null")
	t.Cleanup(func() {
		runPowerShell(ctx, "Get-NetFirewallRule -Name '"+userRule+"' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
	})
	if _, err := winUnblock(ctx, net.ParseIP("203.0.113.89").To4()); err == nil {
		t.Error("unblock of a rule shentu did not make")
	}

	// A rule of shentu's name in another group is left alone by unblock,
	// the sweep and the removal of everything.
	ps("New-NetFirewallRule -Name '" + foreign + "' -DisplayName 'not shentu' -Group 'ShentuLiveForeign' -Direction Inbound -Action Block -RemoteAddress 203.0.113.88 | Out-Null")
	if _, err := winUnblock(ctx, net.ParseIP("203.0.113.88").To4()); err == nil {
		t.Error("unblock of a rule outside the group")
	}
	if _, err := SweepWinBlocks(ctx); err != nil {
		t.Errorf("sweep: %v", err)
	}

	step("foreign rules left")
	// Unblock: rule and task gone.
	if _, err := winUnblock(ctx, ip); err != nil {
		t.Fatalf("unblock: %v", err)
	}
	if _, ok, _ := winTask(ws, id); ok {
		t.Error("the task is still there after unblock")
	}

	// The block ends by its own task, with no shentu running.
	short := net.ParseIP("203.0.113.79").To4()
	sid := winRuleID(short)
	if _, err := winBlock(ctx, short, 70*time.Second); err != nil {
		t.Fatalf("short block: %v", err)
	}
	step("short block made")
	deadline := time.Now().Add(4 * time.Minute)
	for {
		rules, err := winRules(ws)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := rules[sid]; !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the rule %s is still there 4 minutes after a 70 s block: its task did not remove it", sid)
		}
		time.Sleep(10 * time.Second)
	}

	step("short block ended by its task")
	// Removing everything (uninstall) leaves the other group's rule.
	for _, a := range []string{"203.0.113.80", "203.0.113.81"} {
		if _, err := winBlock(ctx, net.ParseIP(a).To4(), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	// A task of shentu's left with no record (a removal cut off after
	// its rule went) goes too, and then the folder.
	ps("Register-ScheduledTask -TaskPath '\\Shentu\\' -TaskName 'Shentu-Block-203.0.113.90' -Action (New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit') -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddDays(1)) | Out-Null")
	if warn, err := RemoveWinBlocks(ctx); err != nil || len(warn) != 0 {
		t.Fatalf("remove all: %v %v", warn, err)
	}
	if got := strings.TrimSpace(ps("$ts = New-Object -ComObject Schedule.Service; $ts.Connect(); try { $ts.GetFolder('\\Shentu') | Out-Null; 'there' } catch { 'gone' }")); got != "gone" {
		t.Errorf("the task folder \\Shentu\\ after uninstall: %s", got)
	}
	if n := strings.TrimSpace(ps("@(Get-NetFirewallRule -Group 'Shentu' -ErrorAction SilentlyContinue).Count")); n != "1" {
		t.Errorf("Shentu rules left: %s, want the user's one", n)
	}
	if got := strings.TrimSpace(ps("(Get-NetFirewallRule -Name '" + userRule + "').Group")); got != "Shentu" {
		t.Errorf("the user's rule in the group: %q", got)
	}
	if n := strings.TrimSpace(ps("@(Get-ScheduledTask -TaskPath '\\Shentu\\' -ErrorAction SilentlyContinue).Count")); n != "0" {
		t.Errorf("Shentu tasks left: %s", n)
	}
	if got := strings.TrimSpace(ps("(Get-NetFirewallRule -Name '" + foreign + "').Group")); got != "ShentuLiveForeign" {
		t.Errorf("the other group's rule: %q", got)
	}
	step("uninstall checked")

	// In another zone (the runner is in UTC; PowerShell is slow after the
	// change, so this comes last) the task's start keeps its offset.
	zone := strings.TrimSpace(ps("(Get-TimeZone).Id"))
	ps("Set-TimeZone -Id 'Taipei Standard Time'")
	t.Cleanup(func() { runPowerShell(ctx, "Set-TimeZone -Id "+psQuote(zone)) })
	out, err := winBlock(ctx, ip, time.Hour)
	if err != nil {
		t.Fatalf("block in Taipei time: %v", err)
	}
	until, _ := out["until"].(time.Time)
	sb := strings.TrimSpace(ps("(Get-ScheduledTask -TaskPath '\\Shentu\\' -TaskName '" + id + "').Triggers[0].StartBoundary"))
	t.Logf("the task's StartBoundary in Taipei time (the runner was %s): %s, the block ends %s", zone, sb, until.Format(time.RFC3339))
	if st, err := time.Parse(time.RFC3339, sb); err != nil || !st.Equal(until) {
		t.Errorf("the task's StartBoundary %q: %v", sb, err)
	}
	if _, err := winUnblock(ctx, ip); err != nil {
		t.Errorf("unblock: %v", err)
	}
	step("zone checked")
}
