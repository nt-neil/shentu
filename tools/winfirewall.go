package tools

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/nt-neil/shentu/hostenv"
)

// block_ip on Windows: one Windows Firewall rule per address, in the rule
// group "Shentu" and named winRulePrefix plus the address, so shentu never
// adds to, changes or removes a rule outside that group. Windows Firewall
// rules do not expire, so every block gets a one-time Task Scheduler task
// (\Shentu\<rule>) that removes its rule at the end of the block, run as
// SYSTEM and started when it can if the host was off: the block ends even
// if shentu stops, crashes or is removed. The patrol removes rules past
// their time too (SweepWinBlocks), and `shentu service uninstall` removes
// the rules shentu made (RemoveWinBlocks). Every change is read back from
// the registry (the rule) and the task store (the task and its start); a
// block that does not read back as written, or whose PowerShell failed or
// was cut off, is undone and reported as failed. Only rules both named
// winRulePrefix and recorded in shentu's state (winBlocksFile) are ever
// removed: a rule the user put in the Shentu group stays.
const (
	winFwGroup       = "Shentu"
	winRulePrefix    = "Shentu-Block-"
	winTaskPath      = `\Shentu\`
	keyFirewallRules = hostenv.KeyFirewallPolicy + `\FirewallRules`
	winUntilTag      = "until="
)

// winRuleID is the rule's Name (its ID in the firewall store, and the
// task's name): an IPv6 address's colons become dashes.
func winRuleID(ip net.IP) string { return winRulePrefix + strings.ReplaceAll(ip.String(), ":", "-") }

// runPowerShell runs script with Windows PowerShell, passed encoded so no
// value is ever parsed as a command line; tests replace it.
var runPowerShell = func(ctx context.Context, script string) ([]byte, error) {
	exe, err := powershellExe()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", psEncode(psWrap(script)))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = "PowerShell gave no message"
		}
		return out, fmt.Errorf("%v: %s", err, msg)
	}
	return out, nil
}

// psWrap silences the progress stream and turns an error into one plain
// line on stderr and exit code 1: under -EncodedCommand PowerShell writes
// both as CLIXML, which would mix with what a script prints. A script that
// ends is exit code 0: PowerShell would give 1 for an error a script
// caught itself (removing an absent task folder, at uninstall).
func psWrap(script string) string {
	return "$ProgressPreference = 'SilentlyContinue'\ntry {\n" + script + "\n} catch {\n[Console]::Error.WriteLine($_.Exception.Message)\nexit 1\n}\nexit 0\n"
}

func powershellExe() (string, error) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		return "", errors.New("SystemRoot is not set, so Windows PowerShell cannot be found")
	}
	return filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), nil
}

// psEncode is -EncodedCommand's form: base64 of the script in UTF-16LE.
func psEncode(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// psQuote is a PowerShell single-quoted literal.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// winRemoveScript removes rule id and its task, and leaves a rule of that
// name outside the Shentu group alone (an error).
func winRemoveScript(id string) string {
	return `$ErrorActionPreference = 'Stop'
$r = Get-NetFirewallRule -Name ` + psQuote(id) + ` -ErrorAction SilentlyContinue
if ($r) {
	if ($r.Group -ne ` + psQuote(winFwGroup) + `) { throw ('the firewall rule ' + ` + psQuote(id) + ` + ' is not in the Shentu group: left alone') }
	$r | Remove-NetFirewallRule
}
$t = Get-ScheduledTask -TaskPath ` + psQuote(winTaskPath) + ` -TaskName ` + psQuote(id) + ` -ErrorAction SilentlyContinue
if ($t) { $t | Unregister-ScheduledTask -Confirm:$false }
`
}

// winBlockScript adds (or renews) the rule blocking ip until until and its
// expiry task; a task that cannot be made takes the rule back out.
func winBlockScript(id string, ip net.IP, until time.Time) string {
	expire := psEncode(winRemoveScript(id))
	return `$ErrorActionPreference = 'Stop'
$id = ` + psQuote(id) + `
$old = Get-NetFirewallRule -Name $id -ErrorAction SilentlyContinue
if ($old) {
	if ($old.Group -ne ` + psQuote(winFwGroup) + `) { throw ('a firewall rule named ' + $id + ' exists outside the Shentu group: left alone') }
	$old | Remove-NetFirewallRule
}
try {
	New-NetFirewallRule -Name $id -DisplayName ` + psQuote("Shentu block "+ip.String()) + ` -Group ` + psQuote(winFwGroup) + ` -Direction Inbound -Action Block -RemoteAddress ` + psQuote(ip.String()) + ` -Profile Any -Enabled True -Description ` + psQuote("shentu block_ip "+winUntilTag+until.UTC().Format(time.RFC3339)) + ` | Out-Null
	$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
	$a = New-ScheduledTaskAction -Execute $ps -Argument ` + psQuote("-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "+expire) + `
	$t = New-ScheduledTaskTrigger -Once -At ([DateTimeOffset]::FromUnixTimeSeconds(` + fmt.Sprint(until.Unix()) + `).LocalDateTime)
	$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
	$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
	Register-ScheduledTask -TaskPath ` + psQuote(winTaskPath) + ` -TaskName $id -Action $a -Trigger $t -Settings $s -Principal $p -Force | Out-Null
} catch {
	Get-NetFirewallRule -Name $id -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq ` + psQuote(winFwGroup) + ` } | Remove-NetFirewallRule
	throw
}
`
}

// winDropTaskFolderScript removes the task folder \Shentu\ when it is
// empty (Task Scheduler refuses a folder that still holds a task).
const winDropTaskFolderScript = `$ts = New-Object -ComObject Schedule.Service
$ts.Connect()
try { $ts.GetFolder('\').DeleteFolder('Shentu', 0) } catch { }
`

// winBlocksFile, in shentu's state directory, records the rules shentu
// made and their ends: unblock, the sweep and uninstall remove a rule only
// when it is named winRulePrefix and recorded here. A block is recorded
// before its rule is written, so a block cut off midway is still shentu's.
const winBlocksFile = "winblocks.json"

var winBlocksMu sync.Mutex

func winBlocksPath() (string, error) {
	if attackStateDir == "" {
		return "", errors.New("shentu's state directory is not set, so the blocks shentu made cannot be recorded")
	}
	return filepath.Join(attackStateDir, winBlocksFile), nil
}

// loadWinBlocks reads the record (none yet: empty); held winBlocksMu.
func loadWinBlocks() (map[string]time.Time, error) {
	p, err := winBlocksPath()
	if err != nil {
		return nil, err
	}
	m := map[string]time.Time{}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &m)
	}
	if err != nil {
		return nil, fmt.Errorf("shentu's record of its blocks (%s) could not be read: %v", p, err)
	}
	return m, nil
}

func saveWinBlocks(m map[string]time.Time) error {
	p, err := winBlocksPath()
	if err != nil {
		return err
	}
	b, _ := json.Marshal(m)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("shentu's record of its blocks could not be written: %v", err)
	}
	if err := os.Rename(tmp, p); err != nil {
		return fmt.Errorf("shentu's record of its blocks could not be written: %v", err)
	}
	return nil
}

// recordWinBlock and forgetWinBlock change one entry of the record.
func recordWinBlock(id string, until time.Time) error {
	winBlocksMu.Lock()
	defer winBlocksMu.Unlock()
	m, err := loadWinBlocks()
	if err != nil {
		return err
	}
	m[id] = until
	return saveWinBlocks(m)
}

func forgetWinBlock(id string) error {
	winBlocksMu.Lock()
	defer winBlocksMu.Unlock()
	m, err := loadWinBlocks()
	if err != nil {
		return err
	}
	if _, ok := m[id]; !ok {
		return nil
	}
	delete(m, id)
	return saveWinBlocks(m)
}

func winBlocks() (map[string]time.Time, error) {
	winBlocksMu.Lock()
	defer winBlocksMu.Unlock()
	return loadWinBlocks()
}

// fwHost is the host as a WinSource (the registry, the firewall
// policy, the task store).
func fwHost() (hostenv.WinSource, error) {
	ws, ok := hostSource().(hostenv.WinSource)
	if !ok {
		return nil, errors.New("the Windows registry and firewall cannot be read here")
	}
	return ws, nil
}

// winRule is one rule of the firewall store, parsed from its registry
// value ("v2.31|Action=Block|Active=TRUE|Dir=In|RA4=…|Name=…|EmbedCtxt=…|").
type winRule map[string][]string

func parseWinRule(s string) winRule {
	r := winRule{}
	for i, f := range strings.Split(s, "|") {
		if i == 0 || f == "" {
			continue // the version
		}
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			r["?"] = append(r["?"], f)
			continue
		}
		r[k] = append(r[k], v)
	}
	return r
}

func (r winRule) one(k string) string {
	if len(r[k]) == 1 {
		return r[k][0]
	}
	return ""
}

// until is the end of the block its description holds.
func (r winRule) until() (time.Time, bool) {
	_, v, ok := strings.Cut(r.one("Desc"), winUntilTag)
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(v))
	return t, err == nil
}

// winRules reads the local firewall store: every rule, by its ID.
func winRules(ws hostenv.WinSource) (map[string]winRule, error) {
	vals, err := ws.RegValues(keyFirewallRules)
	if err != nil {
		return nil, fmt.Errorf("the firewall rules could not be read (%s)", errText(err))
	}
	out := make(map[string]winRule, len(vals))
	for id, v := range vals {
		s := v.Raw
		if s == "" {
			s = v.String
		}
		out[id] = parseWinRule(s)
	}
	return out, nil
}

// winRuleKeys are what a Shentu block rule may hold: anything else
// (a protocol, a port, a program, a local address, an interface) narrows
// the block, so the rule is not what was written.
var winRuleKeys = map[string]bool{"Action": true, "Active": true, "Dir": true, "RA4": true, "RA6": true, "Name": true, "Desc": true, "EmbedCtxt": true, "Profile": true}

// winCheckRule says how rule r is not a block of ip until until in the
// Shentu group, on every profile; "" when it is.
func winCheckRule(r winRule, ip net.IP, until time.Time) string {
	for k := range r {
		if !winRuleKeys[k] {
			return "it holds " + k + ", which narrows the block"
		}
	}
	switch {
	case r.one("EmbedCtxt") != winFwGroup:
		return "it is not in the Shentu group"
	case r.one("Action") != "Block":
		return "its action is not Block"
	case r.one("Dir") != "In":
		return "it is not an inbound rule"
	case r.one("Active") != "TRUE":
		return "it is not enabled"
	}
	addrs := append(append([]string{}, r["RA4"]...), r["RA6"]...)
	if len(addrs) != 1 || !net.ParseIP(addrs[0]).Equal(ip) {
		return fmt.Sprintf("its remote addresses are %v, not %s alone", addrs, ip)
	}
	if p := r["Profile"]; len(p) > 0 {
		has := map[string]bool{}
		for _, v := range p {
			has[v] = true
		}
		if !has["Domain"] || !has["Private"] || !has["Public"] {
			return fmt.Sprintf("it applies to the profiles %v only", p)
		}
	}
	if t, ok := r.until(); !ok || !t.Equal(until.UTC().Truncate(time.Second)) {
		return "its end time is not the one written"
	}
	return ""
}

// winFirewallReady refuses a block Windows Firewall would not enforce:
// a profile in force with the firewall off, or group policy that ignores
// local rules (AllowLocalPolicyMerge 0).
func winFirewallReady(ws hostenv.WinSource) error {
	pol, err := ws.FirewallPolicy()
	if err != nil {
		return fmt.Errorf("the Windows Firewall state could not be read (%s)", errText(err))
	}
	if len(pol.Active) == 0 {
		return errors.New("no Windows Firewall profile is in force")
	}
	gpo := map[string]string{"Domain": "DomainProfile", "Private": "PrivateProfile", "Public": "PublicProfile"}
	for _, p := range pol.Active {
		if !pol.Profiles[p].Enabled {
			return fmt.Errorf("Windows Firewall is off for the %s profile in force, so a block rule would do nothing", p)
		}
		v, err := ws.RegValues(hostenv.KeyFirewallGPO + `\` + gpo[p])
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("the firewall's group policy for the %s profile could not be read (%s)", p, errText(err))
		}
		if m, ok := v["AllowLocalPolicyMerge"]; ok && m.Int == 0 {
			return fmt.Errorf("group policy ignores local firewall rules on the %s profile (AllowLocalPolicyMerge is 0), so a block rule would do nothing", p)
		}
	}
	return nil
}

// winTask finds the task \Shentu\<id>.
func winTask(ws hostenv.WinSource, id string) (hostenv.WinTask, bool, error) {
	tasks, err := ws.Tasks() // a list cut at MaxTasks may still hold it
	for _, t := range tasks {
		if strings.EqualFold(t.Path, winTaskPath+id) {
			if t.Err != "" {
				return t, true, fmt.Errorf("the task %s could not be read (%s)", t.Path, t.Err)
			}
			return t, true, nil
		}
	}
	if err != nil {
		return hostenv.WinTask{}, false, fmt.Errorf("the scheduled tasks could not be read (%s)", errText(err))
	}
	return hostenv.WinTask{}, false, nil
}

// winBlock blocks ip until now+ttl: the rule, its expiry task, both read
// back. A block that does not read back is taken out again.
func winBlock(ctx context.Context, ip net.IP, ttl time.Duration) (map[string]any, error) {
	ws, err := fwHost()
	if err != nil {
		return nil, coded(BlockStateError, fmt.Errorf("refusing to block %s: %v", ip, err))
	}
	if err := winFirewallReady(ws); err != nil {
		return nil, coded(BlockStateError, fmt.Errorf("refusing to block %s: %v", ip, err))
	}
	id := winRuleID(ip)
	rules, err := winRules(ws)
	if err != nil {
		return nil, coded(BlockStateError, fmt.Errorf("refusing to block %s: %v", ip, err))
	}
	if r, ok := rules[id]; ok && r.one("EmbedCtxt") != winFwGroup {
		return nil, coded(BlockStateError, fmt.Errorf("refusing to block %s: a firewall rule named %s exists outside the Shentu group, and shentu leaves it alone", ip, id))
	}
	until := time.Now().Add(ttl).UTC().Truncate(time.Second)
	if err := recordWinBlock(id, until); err != nil {
		return nil, coded(BlockStateError, fmt.Errorf("refusing to block %s: %v", ip, err))
	}
	if _, err := runPowerShell(ctx, winBlockScript(id, ip, until)); err != nil {
		return nil, coded(BlockStateError, fmt.Errorf("adding the Windows Firewall rule %s failed (%v); %s", id, err, winUndo(ctx, id)))
	}
	if why := winReadBack(ws, id, ip, until); why != "" {
		return nil, coded(BlockStateError, fmt.Errorf("the block of %s did not read back as written (%s); %s", ip, why, winUndo(ctx, id)))
	}
	return map[string]any{"blocked": ip.String(), "until": until, "undo": "unblock_ip " + ip.String(),
		"rule": id, "group": winFwGroup, "expiry_task": winTaskPath + id}, nil
}

// winUndoTimeout bounds the undo of a failed block.
const winUndoTimeout = 30 * time.Second

// winUndo takes rule id and its task out again after a block failed or was
// cut off midway (the rule may be there without its task), with a context
// of its own: the caller's may be what ran out. It says what came of it.
func winUndo(ctx context.Context, id string) string {
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), winUndoTimeout)
	defer cancel()
	if _, err := runPowerShell(uctx, winRemoveScript(id)); err != nil {
		return fmt.Sprintf("taking it out again failed too (%v): the rule may be left behind, with no task to end it: remove the firewall rule %s and the task %s%s by hand", err, id, winTaskPath, id)
	}
	if err := forgetWinBlock(id); err != nil {
		return "it was removed again (" + err.Error() + ")"
	}
	return "it was removed again"
}

// winReadBack says how rule id and its task are not as winBlock wrote
// them; "" when they are.
func winReadBack(ws hostenv.WinSource, id string, ip net.IP, until time.Time) string {
	rules, err := winRules(ws)
	if err != nil {
		return err.Error()
	}
	r, ok := rules[id]
	if !ok {
		return "the rule " + id + " is not in the firewall store"
	}
	if why := winCheckRule(r, ip, until); why != "" {
		return "the rule " + id + ": " + why
	}
	t, ok, err := winTask(ws, id)
	switch {
	case err != nil:
		return err.Error()
	case !ok:
		return "the task " + winTaskPath + id + " that ends the block is not there"
	case !t.Enabled:
		return "the task " + winTaskPath + id + " that ends the block is disabled"
	}
	start, err := winTaskStart(ws, id)
	if err != nil {
		return err.Error()
	}
	if d := start.Sub(until); d > time.Minute || d < -time.Minute {
		return fmt.Sprintf("the task %s%s starts at %s, not at the block's end %s", winTaskPath, id, start.UTC().Format(time.RFC3339), until.Format(time.RFC3339))
	}
	return ""
}

var reStartBoundary = regexp.MustCompile(`<StartBoundary>([^<]+)</StartBoundary>`)

// winTaskStart reads the task's start (StartBoundary) from its file: with
// an offset, or in the host's own zone, as Task Scheduler writes a time
// given in local time.
func winTaskStart(ws hostenv.WinSource, id string) (time.Time, error) {
	b, err := ws.ReadFile(winTaskFile(id))
	if err != nil {
		return time.Time{}, fmt.Errorf("the task %s%s could not be read (%s)", winTaskPath, id, errText(err))
	}
	m := reStartBoundary.FindStringSubmatch(hostenv.DecodeText(b))
	if m == nil {
		return time.Time{}, fmt.Errorf("the task %s%s has no start time", winTaskPath, id)
	}
	s := strings.TrimSpace(m[1])
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	t, err := time.ParseInLocation("2006-01-02T15:04:05", s, winTaskLoc())
	if err != nil {
		return time.Time{}, fmt.Errorf("the task %s%s's start %q could not be read", winTaskPath, id, s)
	}
	return t, nil
}

// winUnblock removes the block of ip (its rule and task) and reads it
// back; a rule of its name outside the Shentu group is left alone.
func winUnblock(ctx context.Context, ip net.IP) (map[string]any, error) {
	ws, err := fwHost()
	if err != nil {
		return nil, err
	}
	id := winRuleID(ip)
	rules, err := winRules(ws)
	if err != nil {
		return nil, err
	}
	r, ok := rules[id]
	if !ok {
		return nil, fmt.Errorf("%s is not blocked by shentu (no firewall rule %s)", ip, id)
	}
	if r.one("EmbedCtxt") != winFwGroup {
		return nil, fmt.Errorf("the firewall rule %s is not in the Shentu group: left alone", id)
	}
	made, err := winBlocks()
	if err != nil {
		return nil, err
	}
	if _, ok := made[id]; !ok {
		return nil, fmt.Errorf("the firewall rule %s was not made by shentu's block_ip (it is not in shentu's record): left alone", id)
	}
	if _, err := runPowerShell(ctx, winRemoveScript(id)); err != nil {
		return nil, fmt.Errorf("removing the Windows Firewall rule %s: %v", id, err)
	}
	if rules, err = winRules(ws); err != nil {
		return nil, err
	}
	if _, ok := rules[id]; ok {
		return nil, fmt.Errorf("the firewall rule %s is still there after removing it", id)
	}
	if err := forgetWinBlock(id); err != nil {
		return map[string]any{"unblocked": ip.String(), "note": err.Error()}, nil
	}
	if _, ok, err := winTask(ws, id); err != nil || ok {
		return map[string]any{"unblocked": ip.String(), "note": "the task " + winTaskPath + id + " may still be there; it only removes this rule, which is gone"}, nil
	}
	return map[string]any{"unblocked": ip.String()}, nil
}

// SweepWinBlocks removes the Shentu block rules whose time has passed, or
// whose end time cannot be read: the second line after each block's own
// task. It returns the rules removed. Windows only; elsewhere nothing.
func SweepWinBlocks(ctx context.Context) ([]string, error) {
	if HostGOOS != "windows" {
		return nil, nil
	}
	ws, err := fwHost()
	if err != nil {
		return nil, err
	}
	rules, err := winRules(ws)
	if err != nil {
		return nil, err
	}
	made, err := winBlocks()
	if err != nil {
		return nil, err
	}
	var ids []string
	for id := range made {
		if _, ok := rules[id]; !ok {
			forgetWinBlock(id) // gone already (its task ran)
		}
	}
	for id, r := range rules {
		if _, ok := made[id]; !ok || !strings.HasPrefix(id, winRulePrefix) || r.one("EmbedCtxt") != winFwGroup {
			continue
		}
		if t, ok := r.until(); ok && time.Now().Before(t) {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var removed []string
	var errs []error
	for _, id := range ids {
		if _, err := runPowerShell(ctx, winRemoveScript(id)); err != nil {
			errs = append(errs, fmt.Errorf("%s: %v", id, err))
			continue
		}
		if err := forgetWinBlock(id); err != nil {
			errs = append(errs, err)
		}
		removed = append(removed, id)
	}
	return removed, errors.Join(errs...)
}

// RemoveWinBlocks removes every block shentu made, rule and task, and
// reads back that none is left (shentu service uninstall). Rules it did
// not make stay, in the Shentu group or not.
func RemoveWinBlocks(ctx context.Context) error {
	made, err := winBlocks()
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(made))
	for id := range made {
		if strings.HasPrefix(id, winRulePrefix) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	var errs []error
	for _, id := range ids {
		if _, err := runPowerShell(ctx, winRemoveScript(id)); err != nil {
			errs = append(errs, fmt.Errorf("%s: %v", id, err))
			continue
		}
		if err := forgetWinBlock(id); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	runPowerShell(ctx, winDropTaskFolderScript) // an empty folder left is harmless
	ws, err := fwHost()
	if err != nil {
		return err
	}
	rules, err := winRules(ws)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, ok := rules[id]; ok {
			return fmt.Errorf("the firewall rule %s that shentu made is still there", id)
		}
	}
	return nil
}

// winInfra and winConns read the host (tests replace them). They call
// hostenv directly, not through hostSource: they are read for an action on
// this machine, right before it, and a recording of another host has
// nothing to give them (TestNoHostReadsBypass does not scan hostenv).
var (
	winInfra = hostenv.WinGatewaysDNS
	winConns = hostenv.WinTCPConnections
)

// winSessionPeers are the addresses with an established SSH (port 22) or
// RDP (its configured port) connection to this host: blocking them may
// cut off the operator.
func winSessionPeers() (map[string]bool, error) {
	ws, err := fwHost()
	if err != nil {
		return nil, err
	}
	rdp := 3389
	v, err := ws.RegValues(hostenv.KeyRDPTcp)
	switch {
	case err == nil:
		if p, ok := v["PortNumber"]; ok && p.Int > 0 && p.Int < 65536 {
			rdp = int(p.Int)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("the RDP port could not be read (%s), so active RDP sessions are not known", errText(err))
	}
	conns, err := winConns()
	if err != nil {
		return nil, fmt.Errorf("the TCP connection table could not be read (%s), so active SSH and RDP sessions are not known", errText(err))
	}
	peers := map[string]bool{}
	for _, c := range conns {
		if c.State == "ESTABLISHED" && (c.Port == 22 || c.Port == rdp) && c.Remote != "" {
			if ip := net.ParseIP(c.Remote); ip != nil {
				peers[normIP(ip)] = true
			}
		}
	}
	if c := os.Getenv("SSH_CLIENT"); c != "" {
		peers[strings.Fields(c)[0]] = true
	}
	return peers, nil
}

// winTaskLoc is the host's zone, the one a task's StartBoundary is
// written in (tests set it).
var winTaskLoc = func() *time.Location { return time.Local }

// winTaskFile is the task store's file of the task \Shentu\<id>.
func winTaskFile(id string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return root + `\System32\Tasks\Shentu\` + id
}
