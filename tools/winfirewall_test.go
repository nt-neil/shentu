package tools

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/nt-neil/shentu/hostenv"
)

// block_ip on Windows (winfirewall.go), on any platform: a Windows host read
// whose firewall store and task store a fake PowerShell changes as Windows
// would. Addresses are documentation ranges (RFC 5737, 3849).

type fwFake struct {
	winRead
	rules    map[string]string // the FirewallRules registry values, by rule ID
	tasks    map[string]bool   // \Shentu\<id>
	pol      hostenv.WinFirewallPolicy
	gpo      map[string]map[string]hostenv.RegValue
	rdp      map[string]hostenv.RegValue            // nil: no RDP-Tcp key
	winrm    map[string]map[string]hostenv.RegValue // WinRM's listeners by subkey; nil: no Listener key
	winrmErr error                                  // reading the Listener key fails
	events   []hostenv.WinEvent
	scripts  []string
	// write is the rule value Windows stores for a New-NetFirewallRule;
	// noTask leaves the task out (Register-ScheduledTask "succeeded").
	write  func(id, ip, desc string) string
	noTask bool
	psErr  error
	// tz writes the task's start without its offset, as a wall time in
	// that zone; taskSkew moves it off the block's end.
	tz       *time.Location
	taskSkew time.Duration
}

func (f *fwFake) RegValues(key string) (map[string]hostenv.RegValue, error) {
	switch {
	case key == keyFirewallRules:
		out := map[string]hostenv.RegValue{}
		for id, v := range f.rules {
			out[id] = hostenv.RegValue{Type: "SZ", String: v}
		}
		return out, nil
	case key == hostenv.KeyRDPTcp:
		if f.rdp == nil {
			return nil, os.ErrNotExist
		}
		return f.rdp, nil
	case strings.HasPrefix(key, hostenv.KeyWinRMListener+`\`):
		if v, ok := f.winrm[strings.TrimPrefix(key, hostenv.KeyWinRMListener+`\`)]; ok {
			return v, nil
		}
		return nil, os.ErrNotExist
	case strings.HasPrefix(key, hostenv.KeyFirewallGPO+`\`):
		if v, ok := f.gpo[strings.TrimPrefix(key, hostenv.KeyFirewallGPO+`\`)]; ok {
			return v, nil
		}
		return nil, os.ErrNotExist
	}
	return f.winRead.RegValues(key)
}

func (f *fwFake) RegSubkeys(key string) ([]string, error) {
	if key != hostenv.KeyWinRMListener {
		return f.winRead.RegSubkeys(key)
	}
	if f.winrmErr != nil {
		return nil, f.winrmErr
	}
	if f.winrm == nil {
		return nil, os.ErrNotExist
	}
	var out []string
	for k := range f.winrm {
		out = append(out, k)
	}
	return out, nil
}

func (f *fwFake) Tasks() ([]hostenv.WinTask, error) {
	var out []hostenv.WinTask
	for id := range f.tasks {
		out = append(out, hostenv.WinTask{Path: winTaskPath + id, Enabled: true})
	}
	return out, nil
}

func (f *fwFake) FirewallPolicy() (hostenv.WinFirewallPolicy, error) { return f.pol, nil }

func (f *fwFake) Events(channel, _ string, _ int) ([]hostenv.WinEvent, error) {
	if channel != "Security" {
		return nil, nil
	}
	return f.events, nil
}

// between is the text after the first open and up to the next close.
func between(s, open, close string) string {
	_, s, _ = strings.Cut(s, open)
	s, _, _ = strings.Cut(s, close)
	return s
}

func (f *fwFake) ps(_ context.Context, script string) ([]byte, error) {
	f.scripts = append(f.scripts, script)
	if f.psErr != nil {
		return nil, f.psErr
	}
	switch {
	case strings.Contains(script, "New-NetFirewallRule"):
		id := between(script, "$id = '", "'")
		ip := between(script, "-RemoteAddress '", "'")
		desc := between(script, "-Description '", "'")
		f.rules[id] = f.write(id, ip, desc)
		if !f.noTask {
			f.tasks[id] = true
			// Task Scheduler keeps the StartBoundary given; f.tz drops its
			// offset, writing the wall time in that zone instead.
			start := between(script, "$t.StartBoundary = '", "'")
			if st, err := time.Parse(time.RFC3339, start); err == nil && f.taskSkew != 0 {
				start = st.Add(f.taskSkew).Format(time.RFC3339)
			}
			if f.tz != nil || start == "" {
				tz := f.tz
				if tz == nil {
					tz = time.UTC
				}
				sec, _ := strconv.ParseInt(between(script, "FromUnixTimeSeconds(", ")"), 10, 64)
				start = time.Unix(sec, 0).Add(f.taskSkew).In(tz).Format("2006-01-02T15:04:05")
			}
			f.files[winTaskFile(id)] = "<Task><Triggers><TimeTrigger><StartBoundary>" + start + "</StartBoundary></TimeTrigger></Triggers></Task>"
		}
	case strings.Contains(script, "DeleteFolder"):
		// uninstall's last step: the tasks named as the pattern says, then
		// the folder if empty.
		if pat := between(script, "-cmatch '", "'"); pat != "" {
			re := regexp.MustCompile(pat)
			for id := range f.tasks {
				if re.MatchString(id) {
					delete(f.tasks, id)
				}
			}
		}
	case strings.Contains(script, "Get-NetFirewallRule -Group 'Shentu'"):
		for id, v := range f.rules {
			if parseWinRule(v).one("EmbedCtxt") == winFwGroup {
				delete(f.rules, id)
			}
		}
		f.tasks = map[string]bool{}
	default:
		id := between(script, "Get-NetFirewallRule -Name '", "'")
		if parseWinRule(f.rules[id]).one("EmbedCtxt") == winFwGroup {
			delete(f.rules, id)
		}
		delete(f.tasks, id)
	}
	return nil, nil
}

func storedRule(id, ip, desc string) string {
	ra := "RA4"
	if net.ParseIP(ip).To4() == nil {
		ra = "RA6"
	}
	return "v2.31|Action=Block|Active=TRUE|Dir=In|" + ra + "=" + ip + "|Name=Shentu block " + ip + "|Desc=" + desc + "|EmbedCtxt=Shentu|"
}

// onWinFirewall makes the host a Windows one with the firewall on and no
// session, gateway or DNS server among the test addresses.
func onWinFirewall(t *testing.T) *fwFake {
	t.Helper()
	f := &fwFake{winRead: newWinRead(), rules: map[string]string{}, tasks: map[string]bool{}, write: storedRule,
		pol: hostenv.WinFirewallPolicy{Active: []string{"Public"}, Profiles: map[string]hostenv.WinFirewallProfile{"Public": {Enabled: true}}}}
	onBlockPlatform(t, "windows")
	prevH, prevP, prevI, prevC := hostSource, runPowerShell, winInfra, winConns
	prevJ, prevT := sshdJournal, textLogins
	t.Cleanup(func() {
		hostSource, runPowerShell, winInfra, winConns = prevH, prevP, prevI, prevC
		sshdJournal, textLogins = prevJ, prevT
	})
	hostSource = func() hostenv.Source { return f }
	runPowerShell = f.ps
	winInfra = func() (map[string]bool, error) { return map[string]bool{"192.0.2.1": true, "192.0.2.53": true}, nil }
	winConns = func() ([]hostenv.WinSocket, error) { return nil, nil }
	sshdJournal = func(context.Context, time.Time, time.Time, string) (SSHSource, error) {
		t.Error("journalctl asked on Windows")
		return SSHSource{}, errors.New("no journald")
	}
	textLogins = func(*Env, string) (int, []string, []string) {
		t.Error("text auth logs read on Windows")
		return 0, nil, nil
	}
	t.Setenv("SSH_CLIENT", "")
	prevD := attackStateDir
	t.Cleanup(func() { attackStateDir = prevD })
	attackStateDir = t.TempDir()
	return f
}

func runBlock(t *testing.T, args string) (any, error) {
	t.Helper()
	return blockIP.Run(context.Background(), &Env{}, json.RawMessage(args))
}

// Self-lockout, one row each: loopback, this host's own address, its
// default gateway, its DNS server, an RDP session (default and moved
// port), an SSH session, the operator's SSH_CLIENT. Nothing is written.
func TestWinBlockLockout(t *testing.T) {
	own := ""
	for a := range ownAddrs() {
		if ip := net.ParseIP(a); ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			own = a
			break
		}
	}
	rows := []struct {
		name, ip, want string
		set            func(*fwFake)
	}{
		{"loopback v4", "127.0.0.1", "loopback", nil},
		{"loopback v6", "::1", "loopback", nil},
		{"own address", own, "own addresses", nil},
		{"default gateway", "192.0.2.1", "default gateway or DNS", nil},
		{"DNS server", "192.0.2.53", "default gateway or DNS", nil},
		{"RDP session", "198.51.100.7", "SSH, RDP or WinRM session", func(f *fwFake) {
			winConns = func() ([]hostenv.WinSocket, error) {
				return []hostenv.WinSocket{{Proto: "tcp", Addr: "10.0.0.5", Port: 3389, State: "ESTABLISHED", Remote: "198.51.100.7"}}, nil
			}
		}},
		{"RDP on its own port", "198.51.100.9", "SSH, RDP or WinRM session", func(f *fwFake) {
			f.rdp = map[string]hostenv.RegValue{"PortNumber": {Type: "DWORD", Int: 4489}}
			winConns = func() ([]hostenv.WinSocket, error) {
				return []hostenv.WinSocket{{Proto: "tcp", Addr: "10.0.0.5", Port: 4489, State: "ESTABLISHED", Remote: "198.51.100.9"}}, nil
			}
		}},
		{"SSH session", "198.51.100.8", "SSH, RDP or WinRM session", func(f *fwFake) {
			winConns = func() ([]hostenv.WinSocket, error) {
				return []hostenv.WinSocket{{Proto: "tcp6", Addr: "::", Port: 22, State: "ESTABLISHED", Remote: "198.51.100.8"}}, nil
			}
		}},
		{"WinRM session (5985)", "198.51.100.11", "SSH, RDP or WinRM session", func(f *fwFake) {
			winConns = func() ([]hostenv.WinSocket, error) {
				return []hostenv.WinSocket{{Proto: "tcp", Addr: "10.0.0.5", Port: 5985, State: "ESTABLISHED", Remote: "198.51.100.11"}}, nil
			}
		}},
		{"WinRM over HTTPS (5986)", "198.51.100.12", "SSH, RDP or WinRM session", func(f *fwFake) {
			winConns = func() ([]hostenv.WinSocket, error) {
				return []hostenv.WinSocket{{Proto: "tcp6", Addr: "::", Port: 5986, State: "ESTABLISHED", Remote: "::ffff:198.51.100.12"}}, nil
			}
		}},
		{"WinRM listener on its own port", "198.51.100.13", "SSH, RDP or WinRM session", func(f *fwFake) {
			f.winrm = map[string]map[string]hostenv.RegValue{"*+HTTPS": {"Port": {Type: "DWORD", Int: 8443}}, "*+HTTP": {}}
			winConns = func() ([]hostenv.WinSocket, error) {
				return []hostenv.WinSocket{{Proto: "tcp", Addr: "10.0.0.5", Port: 8443, State: "ESTABLISHED", Remote: "198.51.100.13"}}, nil
			}
		}},
		{"WinRM listeners unreadable", "203.0.113.77", "admin_networks", func(f *fwFake) {
			f.winrmErr = errors.New("Access is denied.")
		}},
		{"operator's SSH_CLIENT", "198.51.100.10", "SSH, RDP or WinRM session", func(*fwFake) { os.Setenv("SSH_CLIENT", "198.51.100.10 50000 22") }},
		{"gateways unreadable", "203.0.113.77", "gateway or DNS server", func(*fwFake) {
			winInfra = func() (map[string]bool, error) { return nil, errors.New("denied") }
		}},
		{"connections unreadable", "203.0.113.77", "the IP may be the operator's", func(*fwFake) {
			winConns = func() ([]hostenv.WinSocket, error) { return nil, errors.New("denied") }
		}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			if r.ip == "" {
				t.Skip("no address of its own on this machine")
			}
			f := onWinFirewall(t)
			if r.set != nil {
				r.set(f)
			}
			_, err := runBlock(t, `{"ip":"`+r.ip+`","reason":"test"}`)
			if err == nil || !strings.Contains(err.Error(), r.want) {
				t.Errorf("block %s: %v, want %q", r.ip, err, r.want)
			}
			if len(f.scripts) != 0 || len(f.rules) != 0 {
				t.Errorf("block %s changed the firewall: %v", r.ip, f.scripts)
			}
		})
	}
	// An established connection to another port, or one not established, is no session.
	f := onWinFirewall(t)
	winConns = func() ([]hostenv.WinSocket, error) {
		return []hostenv.WinSocket{{Proto: "tcp", Port: 443, State: "ESTABLISHED", Remote: "203.0.113.77"}, {Proto: "tcp", Port: 22, State: "TIME_WAIT", Remote: "203.0.113.77"}}, nil
	}
	if _, err := runBlock(t, `{"ip":"203.0.113.77","reason":"test"}`); err != nil || len(f.rules) != 1 {
		t.Errorf("no session: %v, rules %v", err, f.rules)
	}
}

// A block writes one rule in the Shentu group and its expiry task, reads
// both back, and the login gate reads the Security log (not journalctl,
// not text logs).
func TestWinBlockWritesAndReadsBack(t *testing.T) {
	f := onWinFirewall(t)
	f.events = []hostenv.WinEvent{{Channel: "Security", ID: 4625, Time: time.Now().UTC().Format(time.RFC3339Nano), Data: map[string]string{"IpAddress": "203.0.113.77", "TargetUserName": "administrator"}}}
	out, err := runBlock(t, `{"ip":"203.0.113.77","ttl":"2h","reason":"test"}`)
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	id := "Shentu-Block-203.0.113.77"
	if m["rule"] != id || m["expiry_task"] != `\Shentu\`+id || m["group"] != "Shentu" {
		t.Errorf("result %v", m)
	}
	until := m["until"].(time.Time)
	if d := time.Until(until); d < 119*time.Minute || d > 2*time.Hour {
		t.Errorf("until %v", until)
	}
	if !f.tasks[id] || len(f.rules) != 1 {
		t.Errorf("rules %v tasks %v", f.rules, f.tasks)
	}
	s := f.scripts[0]
	for _, want := range []string{"-Group 'Shentu'", "-Direction Inbound", "-Action Block", "-RemoteAddress '203.0.113.77'", "-Profile Any",
		"-TaskPath '\\Shentu\\'", "-StartWhenAvailable", "-UserId 'SYSTEM'", "FromUnixTimeSeconds(", "exists outside the Shentu group"} {
		if !strings.Contains(s, want) {
			t.Errorf("block script lacks %q", want)
		}
	}
	// The task's command removes this rule only, and only in the group.
	enc := between(s, "-EncodedCommand ", "'")
	b, _ := base64.StdEncoding.DecodeString(enc)
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	if task := string(utf16.Decode(u)); task != winRemoveScript(id) {
		t.Errorf("the task runs %q", task)
	}
	// IPv6: the colons are dashes in the ID.
	if _, err := runBlock(t, `{"ip":"2001:db8::7","reason":"test"}`); err != nil || !f.tasks["Shentu-Block-2001-db8--7"] {
		t.Errorf("IPv6: %v %v", err, f.tasks)
	}
}

// A rule that does not read back as written, or a missing task, is taken
// out again and the block fails.
func TestWinBlockReadBackMismatch(t *testing.T) {
	rows := []struct {
		name, want string
		set        func(*fwFake)
	}{
		{"narrowed to a port", "narrows the block", func(f *fwFake) {
			f.write = func(id, ip, desc string) string { return storedRule(id, ip, desc) + "LPort=22|" }
		}},
		{"another address", "not 203.0.113.77 alone", func(f *fwFake) {
			f.write = func(id, _, desc string) string { return storedRule(id, "203.0.113.78", desc) }
		}},
		{"disabled", "not enabled", func(f *fwFake) {
			f.write = func(id, ip, desc string) string {
				return strings.Replace(storedRule(id, ip, desc), "Active=TRUE", "Active=FALSE", 1)
			}
		}},
		{"some profiles only", "profiles", func(f *fwFake) {
			f.write = func(id, ip, desc string) string { return storedRule(id, ip, desc) + "Profile=Public|" }
		}},
		{"no expiry task", "that ends the block is not there", func(f *fwFake) { f.noTask = true }},
		{"not stored", "not in the firewall store", func(f *fwFake) {
			f.write = func(id, ip, desc string) string { return "" }
			f.rules = map[string]string{}
		}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			f := onWinFirewall(t)
			r.set(f)
			if r.name == "not stored" {
				w := f.ps
				runPowerShell = func(ctx context.Context, s string) ([]byte, error) {
					out, err := w(ctx, s)
					delete(f.rules, "Shentu-Block-203.0.113.77")
					return out, err
				}
			}
			_, err := runBlock(t, `{"ip":"203.0.113.77","reason":"test"}`)
			if err == nil || !strings.Contains(err.Error(), r.want) || !strings.Contains(err.Error(), "removed again") {
				t.Errorf("%v, want %q", err, r.want)
			}
			if len(f.rules) != 0 || len(f.tasks) != 0 {
				t.Errorf("left behind: rules %v tasks %v", f.rules, f.tasks)
			}
		})
	}
}

// Firewall off for a profile in force, or group policy that ignores local
// rules: refused before anything is written.
func TestWinBlockFirewallNotEnforced(t *testing.T) {
	f := onWinFirewall(t)
	f.pol.Profiles["Public"] = hostenv.WinFirewallProfile{Enabled: false}
	if _, err := runBlock(t, `{"ip":"203.0.113.77","reason":"test"}`); err == nil || !strings.Contains(err.Error(), "off for the Public profile") {
		t.Errorf("firewall off: %v", err)
	}
	f = onWinFirewall(t)
	f.gpo = map[string]map[string]hostenv.RegValue{"PublicProfile": {"AllowLocalPolicyMerge": {Type: "DWORD", Int: 0}}}
	if _, err := runBlock(t, `{"ip":"203.0.113.77","reason":"test"}`); err == nil || !strings.Contains(err.Error(), "AllowLocalPolicyMerge") {
		t.Errorf("no local merge: %v", err)
	}
	if len(f.scripts) != 0 {
		t.Errorf("wrote: %v", f.scripts)
	}
	f = onWinFirewall(t)
	f.gpo = map[string]map[string]hostenv.RegValue{"DomainProfile": {"AllowLocalPolicyMerge": {Type: "DWORD", Int: 0}}}
	if _, err := runBlock(t, `{"ip":"203.0.113.77","reason":"test"}`); err != nil {
		t.Errorf("a profile not in force does not matter: %v", err)
	}
}

// A rule of shentu's name outside the Shentu group is never changed or removed.
func TestWinFirewallForeignRuleLeftAlone(t *testing.T) {
	f := onWinFirewall(t)
	id := "Shentu-Block-203.0.113.77"
	foreign := strings.Replace(storedRule(id, "203.0.113.77", "admin's"), "EmbedCtxt=Shentu", "EmbedCtxt=Admin", 1)
	f.rules[id] = foreign
	if _, err := runBlock(t, `{"ip":"203.0.113.77","reason":"test"}`); err == nil || !strings.Contains(err.Error(), "outside the Shentu group") {
		t.Errorf("block: %v", err)
	}
	if _, err := unblockIP.Run(context.Background(), &Env{}, json.RawMessage(`{"ip":"203.0.113.77"}`)); err == nil || !strings.Contains(err.Error(), "not in the Shentu group") {
		t.Errorf("unblock: %v", err)
	}
	if removed, err := SweepWinBlocks(context.Background()); err != nil || len(removed) != 0 {
		t.Errorf("sweep: %v %v", removed, err)
	}
	if len(f.scripts) != 0 || f.rules[id] != foreign {
		t.Errorf("touched: %v %q", f.scripts, f.rules[id])
	}
	if !strings.Contains(winRemoveScript(id), "is not in the Shentu group: left alone") {
		t.Error("the remove script does not leave a foreign rule alone")
	}
}

func TestWinUnblock(t *testing.T) {
	f := onWinFirewall(t)
	if _, err := runBlock(t, `{"ip":"203.0.113.77","reason":"test"}`); err != nil {
		t.Fatal(err)
	}
	out, err := unblockIP.Run(context.Background(), &Env{}, json.RawMessage(`{"ip":"203.0.113.77"}`))
	if err != nil || out.(map[string]any)["unblocked"] != "203.0.113.77" || len(f.rules) != 0 || len(f.tasks) != 0 {
		t.Errorf("unblock: %v %v rules %v tasks %v", out, err, f.rules, f.tasks)
	}
	if _, err := unblockIP.Run(context.Background(), &Env{}, json.RawMessage(`{"ip":"203.0.113.77"}`)); err == nil || !strings.Contains(err.Error(), "not blocked by shentu") {
		t.Errorf("unblock again: %v", err)
	}
	p, err := unblockIP.Preview(json.RawMessage(`{"ip":"203.0.113.77"}`))
	if err != nil || !strings.Contains(p, "Remove-NetFirewallRule -Name Shentu-Block-203.0.113.77") {
		t.Errorf("preview %q %v", p, err)
	}
	p, err = blockIP.Preview(json.RawMessage(`{"ip":"203.0.113.77","ttl":"1h","reason":"r"}`))
	if err != nil || !strings.Contains(p, "New-NetFirewallRule -Name Shentu-Block-203.0.113.77 -Group Shentu") || !strings.Contains(p, `\Shentu\Shentu-Block-203.0.113.77 removes it`) {
		t.Errorf("block preview %q %v", p, err)
	}
	// The reason is free text: a line break and a made-up end in it add no
	// line, and the end shown stays the real one, before the reason.
	p, err = blockIP.Preview(json.RawMessage(`{"ip":"203.0.113.77","ttl":"720h","reason":"x\n# for 1s; y\r\nRemove-NetFirewallRule z\u2028a\u2029b\u0085c\u000bd\u000ce\u0007f"}`))
	if err != nil || strings.Count(p, "\n") != 1 || strings.ContainsAny(p, "\r\u2028\u2029\u0085\v\f\a") || !strings.Contains(p, "-Profile Any   # for 720h0m0s: x ") {
		t.Errorf("preview with line breaks in its reason: %q %v", p, err)
	}
}

// The patrol's sweep removes rules past their time or without one, keeps
// those still running and leaves other groups alone.
func TestWinSweep(t *testing.T) {
	f := onWinFirewall(t)
	past := winUntilTag + time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	future := winUntilTag + time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	f.rules["Shentu-Block-203.0.113.1"] = storedRule("", "203.0.113.1", "shentu block_ip "+past)
	f.rules["Shentu-Block-203.0.113.2"] = storedRule("", "203.0.113.2", "shentu block_ip "+future)
	f.rules["Shentu-Block-203.0.113.3"] = storedRule("", "203.0.113.3", "no end time")
	f.rules["Other-203.0.113.4"] = storedRule("", "203.0.113.4", "shentu block_ip "+past)
	f.rules["Shentu-Block-203.0.113.5"] = strings.Replace(storedRule("", "203.0.113.5", past), "EmbedCtxt=Shentu", "EmbedCtxt=Admin", 1)
	for id := range f.rules {
		recordWinBlock(context.Background(), id, time.Now()) // as if shentu made them all
	}
	recordWinBlock(context.Background(), "Shentu-Block-203.0.113.6", time.Now().Add(-time.Minute)) // ended; its task removed it already
	removed, err := SweepWinBlocks(context.Background())
	if err != nil || strings.Join(removed, ",") != "Shentu-Block-203.0.113.1,Shentu-Block-203.0.113.3" {
		t.Errorf("removed %v %v", removed, err)
	}
	if len(f.rules) != 3 {
		t.Errorf("left %v", f.rules)
	}
	if made, err := winBlocks(context.Background()); err != nil || len(made) != 3 {
		t.Errorf("record after the sweep: %v %v", made, err)
	}
	onBlockPlatform(t, "linux")
	if removed, err := SweepWinBlocks(context.Background()); removed != nil || err != nil {
		t.Errorf("on Linux: %v %v", removed, err)
	}
}

func TestRemoveWinBlocks(t *testing.T) {
	f := onWinFirewall(t)
	for _, ip := range []string{"203.0.113.77", "203.0.113.78"} {
		if _, err := runBlock(t, `{"ip":"`+ip+`","reason":"test"}`); err != nil {
			t.Fatal(err)
		}
	}
	f.rules["Admin-1"] = strings.Replace(storedRule("", "203.0.113.4", ""), "EmbedCtxt=Shentu", "EmbedCtxt=Admin", 1)
	if _, err := RemoveWinBlocks(context.Background()); err != nil || len(f.rules) != 1 || f.rules["Admin-1"] == "" || len(f.tasks) != 0 {
		t.Errorf("%v rules %v tasks %v", err, f.rules, f.tasks)
	}
}

// From a chat channel the Windows block goes through the same gate as on
// Linux: no override, and only verified evidence (here the Security log).
func TestWinBlockRemoteGate(t *testing.T) {
	f := onWinFirewall(t)
	env := &Env{Remote: true}
	args := json.RawMessage(`{"ip":"203.0.113.77","reason":"test","override_unverified":true}`)
	if err := RemoteRefused(env, "block_ip", args); err == nil {
		t.Error("override from a chat channel")
	}
	if _, err := blockIP.Run(context.Background(), env, json.RawMessage(`{"ip":"203.0.113.77","reason":"test"}`)); err == nil || !strings.Contains(err.Error(), "from a chat channel") {
		t.Errorf("no evidence: %v", err)
	}
	f.events = []hostenv.WinEvent{{Channel: "Security", ID: 4625, Time: time.Now().UTC().Format(time.RFC3339Nano), Data: map[string]string{"IpAddress": "203.0.113.77"}}}
	if _, err := blockIP.Run(context.Background(), env, json.RawMessage(`{"ip":"203.0.113.77","reason":"test"}`)); err != nil {
		t.Errorf("Security log logons: %v", err)
	}
	// More events than are read: not complete, refused (as on Linux).
	f.events = make([]hostenv.WinEvent, hostenv.MaxEvents)
	for i := range f.events {
		f.events[i] = hostenv.WinEvent{Channel: "Security", ID: 4625, Time: time.Now().UTC().Format(time.RFC3339Nano), Data: map[string]string{"IpAddress": "203.0.113.78"}}
	}
	if _, err := blockIP.Run(context.Background(), &Env{}, json.RawMessage(`{"ip":"203.0.113.78","reason":"test"}`)); err == nil || !strings.Contains(err.Error(), "could not be read in full") {
		t.Errorf("cut Security log: %v", err)
	}
}

func TestPSQuoteAndEncode(t *testing.T) {
	if psQuote("it's") != "'it''s'" {
		t.Error(psQuote("it's"))
	}
	// "A" in UTF-16LE is 41 00.
	if psEncode("A") != base64.StdEncoding.EncodeToString([]byte{0x41, 0}) {
		t.Error(psEncode("A"))
	}
}

// A script that ends exits 0 (PowerShell would give 1 after an error the
// script caught itself); an uncaught one prints its message and exits 1.
func TestPSWrap(t *testing.T) {
	w := psWrap("Do-Thing")
	if !strings.HasSuffix(w, "}\nexit 0\n") || !strings.Contains(w, "[Console]::Error.WriteLine($_.Exception.Message)\nexit 1") ||
		!strings.HasPrefix(w, "$ProgressPreference = 'SilentlyContinue'") {
		t.Errorf("%q", w)
	}
}

// #366 review 1.

// N-366-1: PowerShell cut off after the rule (a context that ran out):
// the rule is taken out again with a context of its own; if that fails
// too, the error names the rule left behind.
func TestWinBlockCutOffUndone(t *testing.T) {
	for _, undoFails := range []bool{false, true} {
		f := onWinFirewall(t)
		f.noTask = true
		w := f.ps
		var undoCtxErr error = errors.New("no undo")
		runPowerShell = func(ctx context.Context, s string) ([]byte, error) {
			if strings.Contains(s, "New-NetFirewallRule") {
				w(ctx, s)
				return nil, context.DeadlineExceeded
			}
			undoCtxErr = ctx.Err()
			if undoFails {
				return nil, errors.New("access denied")
			}
			return w(ctx, s)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // the caller's context is gone by the time the undo runs
		_, err := blockIP.Run(ctx, &Env{}, json.RawMessage(`{"ip":"203.0.113.77","reason":"test"}`))
		if undoCtxErr != nil {
			t.Errorf("undo fails %v: the undo ran with %v", undoFails, undoCtxErr)
		}
		switch {
		case !undoFails && (err == nil || len(f.rules) != 0):
			t.Errorf("rule left after a cut-off block: %v %v", err, f.rules)
		case undoFails && (err == nil || !strings.Contains(err.Error(), "left behind") || !strings.Contains(err.Error(), "Shentu-Block-203.0.113.77")):
			t.Errorf("a failed undo must name the rule left behind: %v", err)
		}
	}
}

// N-366-2: the Security log's address in any spelling is the address.
func TestWinGateAddressForms(t *testing.T) {
	for _, r := range []struct{ logged, ask string }{
		{"::ffff:203.0.113.77", "203.0.113.77"}, {"2001:DB8::77", "2001:db8::77"}, {"2001:db8:0:0:0:0:0:77", "2001:db8::77"},
	} {
		f := onWinFirewall(t)
		f.events = []hostenv.WinEvent{{Channel: "Security", ID: 4625, Time: time.Now().UTC().Format(time.RFC3339Nano), Data: map[string]string{"IpAddress": r.logged}}}
		if _, err := blockIP.Run(context.Background(), &Env{Remote: true}, json.RawMessage(`{"ip":"`+r.ask+`","reason":"test"}`)); err != nil {
			t.Errorf("logged %s, asked %s: %v", r.logged, r.ask, err)
		}
	}
	f := onWinFirewall(t)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	f.events = []hostenv.WinEvent{{Channel: "Security", ID: 4625, Time: now, Data: map[string]string{"IpAddress": "::ffff:203.0.113.77"}},
		{Channel: "Security", ID: 4625, Time: now, Data: map[string]string{"IpAddress": "203.0.113.77"}}}
	r, err := winLogonSummary(time.Now().Add(-time.Hour), "")
	if s, _ := r["sources"].([]SSHSource); err != nil || len(s) != 1 || s[0].IP != "203.0.113.77" || s[0].Failed != 2 {
		t.Errorf("one address, one row: %+v %v", r["sources"], err)
	}
}

// S-366-1: only Windows' own auditing writes the events the gate reads.
func TestWinLogonXPathProvider(t *testing.T) {
	if x := logonXPath(time.Now().Add(-time.Hour), time.Now()); !strings.Contains(x, "Provider[@Name='Microsoft-Windows-Security-Auditing']") {
		t.Error(x)
	}
}

// S-366-2, S-366-11: the task's start is written with its offset and read
// back against the block's end; a start off by more than a minute, or
// without an offset (a wall time, off by an hour once a year at the end of
// daylight saving), undoes the block.
func TestWinBlockTaskStartReadBack(t *testing.T) {
	f := onWinFirewall(t)
	if _, err := runBlock(t, `{"ip":"203.0.113.77","ttl":"3h","reason":"test"}`); err != nil {
		t.Fatal(err)
	}
	sb := between(f.scripts[0], "$t.StartBoundary = '", "'")
	if st, err := time.Parse(time.RFC3339, sb); err != nil || !strings.HasSuffix(sb, "+00:00") || st.Sub(time.Now().Add(3*time.Hour)).Abs() > time.Minute {
		t.Errorf("the task's start as written: %q %v", sb, err)
	}
	if !strings.Contains(f.files[winTaskFile("Shentu-Block-203.0.113.77")], sb) {
		t.Errorf("task file %q", f.files[winTaskFile("Shentu-Block-203.0.113.77")])
	}
	f = onWinFirewall(t)
	f.taskSkew = 2 * time.Minute
	if _, err := runBlock(t, `{"ip":"203.0.113.77","ttl":"3h","reason":"test"}`); err == nil || !strings.Contains(err.Error(), "starts at") || len(f.rules) != 0 {
		t.Errorf("a task two minutes off: %v rules %v", err, f.rules)
	}
	for _, zone := range []string{"UTC", "America/New_York"} {
		loc, err := time.LoadLocation(zone)
		if err != nil {
			t.Skip(err)
		}
		f = onWinFirewall(t)
		f.tz = loc
		if _, err := runBlock(t, `{"ip":"203.0.113.77","ttl":"3h","reason":"test"}`); err == nil || !strings.Contains(err.Error(), "no time zone offset") || len(f.rules) != 0 {
			t.Errorf("%s, a start without its offset: %v rules %v", zone, err, f.rules)
		}
	}
}

// S-366-3: a block shorter than a minute is refused on Windows (its task
// could be due before it is made).
func TestWinBlockMinimumTTL(t *testing.T) {
	f := onWinFirewall(t)
	if _, err := runBlock(t, `{"ip":"203.0.113.77","ttl":"30s","reason":"test"}`); err == nil || !strings.Contains(err.Error(), "at least 1m") || len(f.scripts) != 0 {
		t.Errorf("30s: %v", err)
	}
	if _, err := runBlock(t, `{"ip":"203.0.113.77","ttl":"1m","reason":"test"}`); err != nil {
		t.Errorf("1m: %v", err)
	}
}

// S-366-5: only the rules shentu made (the name and its own record of
// them) are removed: a rule the user put in the Shentu group, even under
// shentu's name, is left by unblock, the sweep and uninstall.
func TestWinUserRuleInGroupLeftAlone(t *testing.T) {
	f := onWinFirewall(t)
	if _, err := runBlock(t, `{"ip":"203.0.113.70","reason":"test"}`); err != nil {
		t.Fatal(err)
	}
	past := winUntilTag + time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	f.rules["UserRule-InShentuGroup"] = "v2.31|Action=Allow|Active=TRUE|Dir=In|LPort=3389|Name=y|EmbedCtxt=Shentu|"
	f.rules["Shentu-Block-203.0.113.71"] = storedRule("", "203.0.113.71", "shentu block_ip "+past) // shentu's name, not made by it
	if _, err := unblockIP.Run(context.Background(), &Env{}, json.RawMessage(`{"ip":"203.0.113.71"}`)); err == nil {
		t.Error("unblock of a rule shentu did not make")
	}
	if removed, err := SweepWinBlocks(context.Background()); err != nil || len(removed) != 0 {
		t.Errorf("sweep: %v %v", removed, err)
	}
	if _, err := RemoveWinBlocks(context.Background()); err != nil {
		t.Errorf("remove all: %v", err)
	}
	if _, ok := f.rules["Shentu-Block-203.0.113.70"]; ok {
		t.Error("shentu's own block was not removed")
	}
	if f.rules["UserRule-InShentuGroup"] == "" || f.rules["Shentu-Block-203.0.113.71"] == "" {
		t.Errorf("user rules removed: %v", f.rules)
	}
}

// S-374-4: canAct reads WinFirewallReady, the same check winBlock makes, so
// a profile off or group policy not merging local rules offers no buttons.
func TestWinFirewallReadyExported(t *testing.T) {
	f := onWinFirewall(t)
	if err := WinFirewallReady(); err != nil {
		t.Fatalf("on: %v", err)
	}
	f.pol.Profiles["Public"] = hostenv.WinFirewallProfile{Enabled: false}
	if err := WinFirewallReady(); err == nil || !strings.Contains(err.Error(), "off for the Public profile") {
		t.Errorf("profile off: %v", err)
	}
	f = onWinFirewall(t)
	f.gpo = map[string]map[string]hostenv.RegValue{"PublicProfile": {"AllowLocalPolicyMerge": {Type: "DWORD", Int: 0}}}
	if err := WinFirewallReady(); err == nil || !strings.Contains(err.Error(), "AllowLocalPolicyMerge") {
		t.Errorf("no local merge: %v", err)
	}
}
