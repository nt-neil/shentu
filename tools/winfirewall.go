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
	"github.com/nt-neil/shentu/internal/osutil"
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
	cmd.WaitDelay = 2 * time.Second // a child left holding its output does not keep Wait (and a held record) waiting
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
	$t.StartBoundary = ` + psQuote(winStartBoundary(until)) + `
	$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
	$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
	Register-ScheduledTask -TaskPath ` + psQuote(winTaskPath) + ` -TaskName $id -Action $a -Trigger $t -Settings $s -Principal $p -Force | Out-Null
} catch {
	Get-NetFirewallRule -Name $id -ErrorAction SilentlyContinue | Where-Object { $_.Group -eq ` + psQuote(winFwGroup) + ` } | Remove-NetFirewallRule
	throw
}
`
}

// winDropTaskFolderScript removes shentu's block tasks left in \Shentu\
// (a removal cut off after the rule went), then the folder when it is
// empty (Task Scheduler refuses a folder that still holds a task).
var winDropTaskFolderScript = `Get-ScheduledTask -TaskPath ` + psQuote(winTaskPath) + ` -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -cmatch '` + reWinBlockID.String() + `' } | Unregister-ScheduledTask -Confirm:$false
$ts = New-Object -ComObject Schedule.Service
$ts.Connect()
try { $ts.GetFolder('\').DeleteFolder('Shentu', 0) } catch { }
`

// winBlocksFile, in shentu's state directory, records the rules shentu
// made and their ends: unblock, the sweep and uninstall remove a rule only
// when it is named winRulePrefix and recorded here. A block is recorded
// before its rule is written, so a block cut off midway is still shentu's.
// Two processes change it, the patrol service (the sweep) and ShentuBot
// (block_ip): every change holds the lock file winBlocksLock, across
// processes, from reading the record to writing it back.
const (
	winBlocksFile = "winblocks.json"
	winBlocksLock = "winblocks.lock"
)

// winBlocksMu keeps this process's own changes in turn (the file lock is
// held per open file, not per process).
var winBlocksMu sync.Mutex

// winBlocksHeld, when set (tests), runs while the record is held, between
// reading it and writing it back.
var winBlocksHeld func()

// winBlocksLockWait is the longest a change waits for the other process's
// (the sweep holds the record while it removes a rule, winSweepRemoveTimeout);
// past it the change is refused.
var winBlocksLockWait = 30 * time.Second

// winSweepRemoveTimeout bounds the sweep's PowerShell for one rule, run
// while it holds the record; winSweepYield is the pause between two rules,
// over twice the 50ms a waiting process takes between tries.
const (
	winSweepRemoveTimeout = 20 * time.Second
	winSweepYield         = 150 * time.Millisecond
)

func winBlocksPath() (string, error) {
	if attackStateDir == "" {
		return "", errors.New("shentu's state directory is not set, so the blocks shentu made cannot be recorded")
	}
	return filepath.Join(attackStateDir, winBlocksFile), nil
}

// reWinBlockID is the form of the names shentu gives its rules
// (winRuleID); a name in the record not of this form is never passed to
// PowerShell, whose -Name and -TaskName take wildcards.
var reWinBlockID = regexp.MustCompile(`^` + regexp.QuoteMeta(winRulePrefix) + `[0-9a-f.-]+$`)

func winBlockID(id string) bool { return reWinBlockID.MatchString(id) }

// withWinBlocks runs change on the record, held against this process's
// other changes and the other process's; it writes the record back when
// change says so.
func withWinBlocks(ctx context.Context, change func(map[string]time.Time) bool) error {
	winBlocksMu.Lock()
	defer winBlocksMu.Unlock()
	p, err := winBlocksPath()
	if err != nil {
		return err
	}
	lf, err := osutil.OpenNoFollow(filepath.Join(filepath.Dir(p), winBlocksLock), os.O_RDWR|os.O_CREATE, 0o600, false)
	if err != nil {
		return fmt.Errorf("shentu's record of its blocks could not be locked: %v", err)
	}
	defer lf.Close()
	deadline := time.Now().Add(winBlocksLockWait)
	for {
		err := osutil.TryLock(lf)
		if err == nil {
			break
		}
		if !errors.Is(err, osutil.ErrWouldBlock) {
			return fmt.Errorf("shentu's record of its blocks could not be locked: %v", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("shentu's record of its blocks is held by another shentu process (the patrol service or ShentuBot) for over %v: refused, try again", winBlocksLockWait)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for shentu's record of its blocks, held by another shentu process: %v", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	defer osutil.Unlock(lf)
	m, err := loadWinBlocks(p)
	if err != nil {
		return err
	}
	if winBlocksHeld != nil {
		winBlocksHeld()
	}
	if !change(m) {
		return nil
	}
	return saveWinBlocks(p, m)
}

// loadWinBlocks reads the record (none yet: empty).
func loadWinBlocks(p string) (map[string]time.Time, error) {
	m := map[string]time.Time{}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, fmt.Errorf("shentu's record of its blocks (%s) could not be read: %v", p, err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("shentu's record of its blocks (%s) is damaged (%v): block_ip, unblock_ip, the patrol's sweep and uninstall stop until it is repaired; each block still ends by its own task. To repair it, list shentu's rules (Get-NetFirewallRule -Group Shentu | Where-Object Name -like 'Shentu-Block-*') and write the file as a JSON object of each rule's name and its end, from the until= in its description: {\"Shentu-Block-203.0.113.5\":\"2026-12-05T10:00:00Z\"}; or move the file aside, and those rules then end only by their tasks", p, err)
	}
	return m, nil
}

// saveWinBlocks writes the record through a file of its own (CreateTemp)
// renamed over it.
func saveWinBlocks(p string, m map[string]time.Time) error {
	b, _ := json.Marshal(m)
	f, err := os.CreateTemp(filepath.Dir(p), winBlocksFile+".*.tmp")
	if err != nil {
		return fmt.Errorf("shentu's record of its blocks could not be written: %v", err)
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), p)
	}
	if err != nil {
		os.Remove(f.Name())
		return fmt.Errorf("shentu's record of its blocks could not be written: %v", err)
	}
	return nil
}

// recordWinBlock and forgetWinBlock change one entry of the record.
func recordWinBlock(ctx context.Context, id string, until time.Time) error {
	return withWinBlocks(ctx, func(m map[string]time.Time) bool {
		m[id] = until
		return true
	})
}

func forgetWinBlock(ctx context.Context, id string) error {
	return withWinBlocks(ctx, func(m map[string]time.Time) bool {
		_, ok := m[id]
		delete(m, id)
		return ok
	})
}

func winBlocks(ctx context.Context) (map[string]time.Time, error) {
	var out map[string]time.Time
	err := withWinBlocks(ctx, func(m map[string]time.Time) bool {
		out = m
		return false
	})
	return out, err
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

// WinFirewallReady is winFirewallReady on this host: whether a block rule
// would be in force (a profile on, local rules merged), for canAct.
func WinFirewallReady() error {
	ws, err := fwHost()
	if err != nil {
		return err
	}
	return winFirewallReady(ws)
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
	if err := recordWinBlock(ctx, id, until); err != nil {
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
	if err := forgetWinBlock(uctx, id); err != nil {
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

// winTaskStart reads the task's start (StartBoundary) from its file, with
// the offset winBlockScript writes.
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
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("the task %s%s's start %q has no time zone offset, or could not be read", winTaskPath, id, s)
	}
	return t, nil
}

// winStartBoundary is a task's start as written: the time with its offset
// (UTC), so Task Scheduler starts it then whatever the host's zone, and
// it reads back as one time (a wall time is two once a year).
func winStartBoundary(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05") + "+00:00" }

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
	made, err := winBlocks(ctx)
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
	if err := forgetWinBlock(ctx, id); err != nil {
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
	made, err := winBlocks(ctx)
	if err != nil {
		return nil, err
	}
	// A record whose rule is gone and whose time has passed is forgotten
	// (its task ran, or a removal was cut off after the rule went: its task
	// is removed with it below). One whose time has not passed may be a
	// block another process recorded after the rules were read, its rule
	// not written yet. A name not of shentu's form, or one whose task is
	// gone too (the task store read in full), is forgotten here, with no
	// PowerShell.
	now := time.Now()
	tasks, terr := ws.Tasks()
	task := map[string]bool{}
	for _, t := range tasks {
		task[strings.ToLower(t.Path)] = true
	}
	var ids []string
	if err := withWinBlocks(ctx, func(m map[string]time.Time) bool {
		gone := false
		for id, until := range m {
			if _, ok := rules[id]; ok || !now.After(until) {
				continue
			}
			if winBlockID(id) && (terr != nil || task[strings.ToLower(winTaskPath+id)]) {
				ids = append(ids, id)
			} else {
				delete(m, id)
				gone = true
			}
		}
		return gone
	}); err != nil {
		return nil, err
	}
	for id, r := range rules {
		if _, ok := made[id]; !ok || !winBlockID(id) || r.one("EmbedCtxt") != winFwGroup {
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
	for i, id := range ids {
		// Between two rules the record is let go for winSweepYield, so
		// the other process, trying every 50ms, gets its turn.
		if i > 0 {
			select {
			case <-ctx.Done():
				return removed, errors.Join(append(errs, ctx.Err())...)
			case <-time.After(winSweepYield):
			}
		}
		// Held from reading its record again to forgetting it: a block
		// renewed since the rules were read (its record ends in the
		// future) or unblocked meanwhile is left to its process.
		gone := false
		var perr error
		err := withWinBlocks(ctx, func(m map[string]time.Time) bool {
			if until, ok := m[id]; !ok || time.Now().Before(until) {
				return false
			}
			rctx, cancel := context.WithTimeout(ctx, winSweepRemoveTimeout)
			defer cancel()
			if _, perr = runPowerShell(rctx, winRemoveScript(id)); perr != nil {
				return false
			}
			delete(m, id)
			gone = true
			return true
		})
		switch {
		case perr != nil:
			errs = append(errs, fmt.Errorf("%s: %v", id, perr))
		case err != nil:
			errs = append(errs, err)
		}
		if _, ok := rules[id]; gone && ok {
			removed = append(removed, id)
		}
	}
	return removed, errors.Join(errs...)
}

// RemoveWinBlocks removes every block shentu made, rule and task, and
// reads back that none is left (shentu service uninstall). Rules it did
// not make stay, in the Shentu group or not: a recorded rule now in
// another group is skipped, with a warning (returned).
func RemoveWinBlocks(ctx context.Context) ([]string, error) {
	made, err := winBlocks(ctx)
	if err != nil {
		return nil, err
	}
	ws, err := fwHost()
	if err != nil {
		return nil, err
	}
	rules, err := winRules(ws)
	if err != nil {
		return nil, err
	}
	var ids, warn []string
	for id := range made {
		if !winBlockID(id) {
			continue
		}
		if r, ok := rules[id]; ok && r.one("EmbedCtxt") != winFwGroup {
			warn = append(warn, fmt.Sprintf("the firewall rule %s is in the group %q, not Shentu: left alone", id, r.one("EmbedCtxt")))
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	sort.Strings(warn)
	var errs []error
	for _, id := range ids {
		if _, err := runPowerShell(ctx, winRemoveScript(id)); err != nil {
			errs = append(errs, fmt.Errorf("%s: %v", id, err))
			continue
		}
		if err := forgetWinBlock(ctx, id); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return warn, errors.Join(errs...)
	}
	runPowerShell(ctx, winDropTaskFolderScript) // an empty folder left is harmless
	if rules, err = winRules(ws); err != nil {
		return warn, err
	}
	for _, id := range ids {
		if _, ok := rules[id]; ok {
			return warn, fmt.Errorf("the firewall rule %s that shentu made is still there", id)
		}
	}
	return warn, nil
}

// winInfra and winConns read the host (tests replace them). They call
// hostenv directly, not through hostSource: they are read for an action on
// this machine, right before it, and a recording of another host has
// nothing to give them (TestNoHostReadsBypass does not scan hostenv).
var (
	winInfra = hostenv.WinGatewaysDNS
	winConns = hostenv.WinTCPConnections
)

// winRMPorts are the ports WinRM may listen on: 5985 and 5986 always, and
// each listener's own Port (a listener "<address>+HTTP" without one is
// on 5985, "+HTTPS" on 5986). No listener key: WinRM is not set up, the
// defaults only. Any other failure to read them is an error.
func winRMPorts(ws hostenv.WinSource) (map[int]bool, error) {
	ports := map[int]bool{5985: true, 5986: true}
	ls, err := ws.RegSubkeys(hostenv.KeyWinRMListener)
	if errors.Is(err, fs.ErrNotExist) {
		return ports, nil
	}
	if err != nil {
		return nil, err
	}
	for _, l := range ls {
		v, err := ws.RegValues(hostenv.KeyWinRMListener + `\` + l)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if p, ok := v["Port"]; ok && p.Int > 0 && p.Int < 65536 {
			ports[int(p.Int)] = true
		}
	}
	return ports, nil
}

// winSessionPeers are the addresses with an established SSH (port 22),
// RDP (its configured port) or WinRM (5985, 5986 and its listeners'
// ports) connection to this host: blocking them may cut off the operator.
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
	winrm, err := winRMPorts(ws)
	if err != nil {
		return nil, fmt.Errorf("WinRM's listeners could not be read from %s (%s), so active WinRM sessions are not known; run shentu as an administrator, or add your management network to [tools] admin_networks", hostenv.KeyWinRMListener, errText(err))
	}
	conns, err := winConns()
	if err != nil {
		return nil, fmt.Errorf("the TCP connection table could not be read (%s), so active SSH, RDP and WinRM sessions are not known", errText(err))
	}
	peers := map[string]bool{}
	for _, c := range conns {
		if c.State == "ESTABLISHED" && (c.Port == 22 || c.Port == rdp || winrm[c.Port]) && c.Remote != "" {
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

// winTaskFile is the task store's file of the task \Shentu\<id>.
func winTaskFile(id string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return root + `\System32\Tasks\Shentu\` + id
}
