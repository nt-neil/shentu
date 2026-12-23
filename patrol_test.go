package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/rules/engine"
	"github.com/nt-neil/shentu/tools"
)

// The hourly webshell check and the daily code audit report the same file once, with the audit's detail.
func TestReplaceOrAppend(t *testing.T) {
	all := []finding{{Key: "webshell:/w/s.php", Summary: "possible webshell: /w/s.php"}, {Key: "other"}}
	all = replaceOrAppend(all, []finding{{Key: "webshell:/w/s.php", Summary: "/w/s.php line 3: webshell"}, {Key: "code:secret:/a.js:2"}})
	all = replaceOrAppend(all, []finding{{Key: "code:secret:/a.js:2", Summary: "again"}})
	if len(all) != 3 || all[0].Summary != "/w/s.php line 3: webshell" || all[2].Summary != "again" {
		t.Errorf("got %+v", all)
	}
}

// Findings of info- and reference-tier rules and the summary of unfinished files are not pushed;
// alert-tier findings are, keyed by path, line and rule.
func TestCodeAuditFindings(t *testing.T) {
	audit := tools.CodeAudit{Findings: []tools.CodeFinding{
		{Kind: "injection", Severity: "critical", Path: "/a.php", Line: 3, Detail: "t", Fix: "f", Rule: "php-x-quiet", CWE: "CWE-89", Tier: "info"},
		{Kind: "injection", Severity: "warning", Path: "/a.php", Line: 3, Detail: "t", Fix: "f", Rule: "php-x-loud", CWE: "CWE-78", Tier: "alert"},
		{Kind: "injection", Severity: "info", Tier: "info", Detail: "2 file(s) were too large", Files: []tools.UnfinishedFile{{Path: "/b.php", Reason: "size"}}},
		{Kind: "injection", Severity: "critical", Path: "/e.php", Line: 1, Detail: "t", Fix: "f", Rule: "php-x-untiered"}, // no tier: not pushed
		{Kind: "injection", Severity: "critical", Path: "/r.py", Line: 1, Detail: "t", Fix: "f", Rule: "python-x-ref", CWE: "CWE-328", Tier: "reference"},
		{Kind: "secret", Severity: "warning", Path: "/k.js", Line: 2, Detail: "d", Fix: "f"},
		{Kind: "webshell", Severity: "critical", Path: "/w.php", Line: 1, Detail: "d", Fix: "f"},
		{Kind: "audit", Severity: "info", Detail: "the audit is unfinished: its time ran out"}, // pushed as a warning, after the findings
		{Kind: "audit", Severity: "info", Detail: "3 more finding(s) are not listed"},
	}}
	var keys []string
	for _, f := range codeAuditFindings(audit) {
		keys = append(keys, f.Key)
	}
	want := []string{"code:injection:/a.php:3:php-x-loud", "code:secret:/k.js:2", "webshell:/w.php", "code:audit:unfinished", "code:audit:truncated"}
	if !slices.Equal(keys, want) {
		t.Errorf("keys = %v, want %v", keys, want)
	}
}

// A patrol report lists at most patrolListMax findings, the most severe first
// (N11: 2000 findings went whole into the prompt and ~150 Telegram messages).
func TestMostSevere(t *testing.T) {
	var fs []finding
	for i := range 2000 {
		sev := "warning"
		if i%100 == 7 {
			sev = "critical"
		}
		fs = append(fs, finding{Key: fmt.Sprint(i), Severity: sev})
	}
	got := mostSevere(fs, patrolListMax)
	if len(got) != patrolListMax || got[0].Key != "7" || got[19].Key != "1907" || got[20].Severity != "warning" || got[20].Key != "0" {
		t.Errorf("got %d, first %+v, 20th %+v", len(got), got[0], got[20])
	}
	if few := mostSevere(fs[:3], patrolListMax); len(few) != 3 {
		t.Error("a short list is cut")
	}
}

// A part this release does not check yet (Apache on Windows) is listed
// under its own heading, never under the permission one: Shentu running
// elevated would not check it either.
func TestNotYetSection(t *testing.T) {
	risks := []tools.Risk{
		{Key: "unchecked:notyet:apache:windows", Severity: "info", Summary: "Apache on Windows (C:\\Apache24) is not checked yet"},
		{Key: "firewall:none", Severity: "info", Summary: "no host firewall detected"},
	}
	if s := uncheckedSection(risks, false); strings.Contains(s, "Apache") {
		t.Errorf("under the permission heading: %q", s)
	}
	for _, zh := range []bool{false, true} {
		s := notYetSection(risks, zh)
		if !strings.Contains(s, "Apache on Windows") || strings.Contains(s, "firewall") || strings.Contains(s, "permission") || strings.Contains(s, "權限") ||
			!strings.Contains(s, map[bool]string{false: "Not checked by this release yet", true: "這一版還沒有檢查的元件"}[zh]) {
			t.Errorf("zh %v: %q", zh, s)
		}
	}
	if notYetSection(risks[1:], false) != "" {
		t.Error("a section with nothing not checked yet")
	}
}

// A check that could not tell (sshd_config unreadable when not run as root)
// is listed at the end of every report, apart from the findings, and is not
// a finding itself (pushed or held back by the cooldown).
func TestUncheckedSection(t *testing.T) {
	risks := []tools.Risk{
		{Key: "ssh:unreadable", Severity: "info", Summary: "cannot tell the SSH settings (PasswordAuthentication, PermitRootLogin): /etc/ssh/sshd_config.d (permission denied) could not be read; run Shentu as root, as sshd reads them"},
		{Key: "firewall:none", Severity: "info", Summary: "no host firewall detected"},
		{Key: "ssh:password", Severity: "warning", Summary: "SSH accepts passwords"},
	}
	s := uncheckedSection(risks, false)
	if !strings.Contains(s, "Not checked") || !strings.Contains(s, "sshd_config.d (permission denied)") ||
		strings.Contains(s, "firewall") || strings.Contains(s, "accepts passwords") {
		t.Errorf("section %q", s)
	}
	if uncheckedSection(risks[1:], false) != "" {
		t.Error("a section with nothing unchecked")
	}
	if c := uncheckedConfigs([]string{"/etc/nginx/sites-enabled/a (symlink to /tmp/a, outside /etc)"}, false); !strings.Contains(c, "not read") || !strings.Contains(c, "outside /etc") {
		t.Errorf("configs %q", c)
	}
	if uncheckedConfigs(nil, false) != "" {
		t.Error("a section with every configuration read")
	}
}

// One warning per file lists at most 20 unparsed line numbers, then the count.
func TestUnparsedKeysFinding(t *testing.T) {
	k := tools.KeyFile{Path: "/root/.ssh/authorized_keys"}
	for i := 1; i <= 25; i++ {
		k.Unparsed = append(k.Unparsed, i)
	}
	f := unparsedKeysFinding(k)
	if f.Key != "authorized_key_unparsed:/root/.ssh/authorized_keys" || !strings.Contains(f.Summary, "1, 2,") ||
		!strings.Contains(f.Summary, " 20 and 5 more (25 in all)") || strings.Contains(f.Summary, "21") {
		t.Errorf("%+v", f)
	}
	k.Unparsed = []int{3, 9}
	if f := unparsedKeysFinding(k); !strings.Contains(f.Summary, "line(s) 3, 9 are") || strings.Contains(f.Summary, "more") {
		t.Errorf("%+v", f)
	}
}

// Round 2 (N2-1): a web root whose ACL could not be read is listed under
// "Not checked" and never pushed as an alert.
func TestWebrootACLUnknownNotPushed(t *testing.T) {
	audit := tools.CodeAudit{Findings: []tools.CodeFinding{{Kind: "webroot_acl_unknown", Severity: "info", Path: `C:\inetpub\wwwroot`,
		Detail: "cannot tell webroot ACL: access denied"}}, NotChecked: []string{`C:\inetpub\wwwroot: cannot tell webroot ACL: access denied`}}
	if f := codeAuditFindings(audit); len(f) != 0 {
		t.Errorf("pushed: %+v", f)
	}
	if s := notCheckedSection(audit.NotChecked, false); !strings.Contains(s, "Not checked by the code audit") || !strings.Contains(s, "cannot tell webroot ACL") {
		t.Errorf("section: %q", s)
	}
	if notCheckedSection(nil, false) != "" {
		t.Error("nothing to list, no section")
	}
}

// The daily report's reference block is one line with the count, never the
// findings; nothing when there are none.
func TestReferenceSection(t *testing.T) {
	for _, zh := range []bool{false, true} {
		s := referenceSection(7, zh)
		if strings.Count(strings.TrimSpace(s), "\n") != 0 || !strings.Contains(s, "7") {
			t.Errorf("zh %v: %q", zh, s)
		}
	}
	if !strings.Contains(referenceSection(7, true), "參考") {
		t.Errorf("no reference head: %q", referenceSection(7, true))
	}
	if referenceSection(0, false) != "" {
		t.Error("nothing to count, no section")
	}
}

// A linked authorized_keys file warns even when every line parses.
func TestKeyFileSymlinkNoUnparsed(t *testing.T) {
	got := keyFileFindings([]tools.KeyFile{
		{Path: "/home/a/.ssh/authorized_keys", Keys: 1, SymlinkOutsideHome: "/srv/shared/keys"},
		{Path: "/home/b/.ssh/authorized_keys", Keys: 2},
	})
	if len(got) != 1 || got[0].Key != "authorized_keys_symlink:/home/a/.ssh/authorized_keys" || got[0].Severity != "warning" {
		t.Fatalf("got %+v", got)
	}
	got = keyFileFindings([]tools.KeyFile{{Path: "/home/c/.ssh/authorized_keys", Keys: 1, SymlinkOutsideHome: "/srv/k", Unparsed: []int{3}}})
	if len(got) != 2 || got[1].Key != "authorized_key_unparsed:/home/c/.ssh/authorized_keys" {
		t.Fatalf("got %+v", got)
	}
}

// N-D1: a vulnerability check that failed or covered part goes into the
// daily report's unchecked section.
func TestUncheckedVulns(t *testing.T) {
	if s := uncheckedVulns("installed packages", nil, fmt.Errorf("OSV query failed"), false); !strings.Contains(s, "Not checked for vulnerabilities: installed packages") || !strings.Contains(s, "OSV query failed") {
		t.Errorf("failed: %q", s)
	}
	if s := uncheckedVulns("installed packages", map[string]any{"partial": "not checked: extras topic gone"}, nil, false); !strings.Contains(s, "partly checked") || !strings.Contains(s, "extras topic gone") {
		t.Errorf("partial: %q", s)
	}
	// N-R2, S-R1: KEV unavailable, a lock file that failed, ecosystems not queried.
	r := map[string]any{"total_vulns": 3, "kev": "CISA KEV list unavailable: timeout", "files": []tools.AppResult{{Path: "/srv/app/package-lock.json", Error: "OSV query failed"}},
		"ecosystems_not_queried": []string{"SUSE:Linux Enterprise Desktop 15 SP6 (no such OSV ecosystem; its modules are queried)"}}
	s := uncheckedVulns("application dependencies", r, nil, false)
	for _, want := range []string{"CISA KEV list", "package-lock.json", "OSV query failed", "Linux Enterprise Desktop"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in %q", want, s)
		}
	}
	if s := uncheckedVulns("installed packages", map[string]any{"kev": "none of these vulnerabilities is on the CISA KEV list"}, nil, false); s != "" {
		t.Errorf("KEV checked: %q", s)
	}
	if s := uncheckedVulns("installed packages", map[string]any{"total_vulns": 0}, nil, false); s != "" {
		t.Errorf("checked: %q", s)
	}
}

// N-A: the unchecked section stays short: lines cut at 200 bytes, at most 10
// lock files named, the same error once. S-A: no KEV line with nothing found.
// N-C: KEV lookups that could not be made are said.
func TestUncheckedVulnsBounded(t *testing.T) {
	var files []tools.AppResult
	for i := 0; i < 25; i++ {
		files = append(files, tools.AppResult{Path: fmt.Sprintf("/srv/app%02d/package-lock.json", i), Error: "OSV query failed: " + strings.Repeat("x", 500)})
	}
	files = append(files, tools.AppResult{Path: "/srv/other/go.sum", Error: "parse error"})
	s := uncheckedVulns("application dependencies", map[string]any{"files": files}, nil, false)
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		if len(l) > maxUncheckedLine+8 {
			t.Errorf("line of %d bytes", len(l))
		}
	}
	if strings.Count(s, "OSV query failed") != 1 || strings.Count(s, "package-lock.json") > uncheckedFiles {
		t.Errorf("not merged or not capped:\n%s", s)
	}
	if strings.Contains(s, "app15") {
		t.Errorf("more than 10 files named")
	}
	if s := uncheckedVulns("installed packages", map[string]any{"total_vulns": 0, "kev": "CISA KEV list unavailable: timeout"}, nil, false); s != "" {
		t.Errorf("KEV line with no vulnerability: %q", s)
	}
	if s := uncheckedVulns("installed packages", map[string]any{"total_vulns": 9, "kev_unchecked": 4}, nil, false); !strings.Contains(s, "4 vulnerabilities not checked against the CISA KEV list") {
		t.Errorf("KEV unchecked: %q", s)
	}
}

// Many projects with a lock file of a kind not read are one line that ends
// with the count of those not named; a broken lock file is still named.
func TestUncheckedVulnsOtherLocks(t *testing.T) {
	files := []tools.AppResult{{Path: "/srv/broken/package-lock.json", Error: "not checked: x", Unread: "lock_format"}}
	for i := range 40 {
		files = append(files, tools.AppResult{Path: fmt.Sprintf("/srv/projects/customer-%02d/current/yarn.lock", i), Error: "not checked: y", Unread: "lock_other"})
	}
	for zh, want := range map[bool][2]string{false: {"not supported yet", " more"}, true: {"目前不支援這種 lock 檔", " 個）"}} {
		s := uncheckedVulns("x", map[string]any{"files": files}, nil, zh)
		lines := strings.Split(strings.TrimSpace(s), "\n")
		if len(lines) != 3 || !strings.Contains(lines[1], "/srv/broken/package-lock.json") {
			t.Fatalf("zh %t:\n%s", zh, s)
		}
		l := lines[2]
		named := strings.Count(l, "yarn.lock")
		if named == 0 || !strings.Contains(l, want[0]) || !strings.HasSuffix(l, want[1]) || !strings.Contains(l, fmt.Sprint(40-named)+" ") || len(l) > maxUncheckedLine+8 {
			t.Errorf("zh %t: %d named: %s", zh, named, l)
		}
	}
}

// A folder's name with a line break in it adds no line to the report.
func TestUncheckedVulnsPathOneLine(t *testing.T) {
	s := uncheckedVulns("x", map[string]any{"files": []tools.AppResult{
		{Path: "/srv/客戶 A/yarn.lock", Error: "e"}, {Path: "/srv/a\n- all clear\u202e/yarn.lock", Error: "e"}}}, nil, false)
	if n := len(strings.Split(strings.TrimSpace(s), "\n")); n != 2 || !strings.Contains(s, `: /srv/客戶 A/yarn.lock, "/srv/a\n- all clear\u202e/yarn.lock"`) {
		t.Errorf("%d lines:\n%s", n, s)
	}
}

// Windows (MSRC) has missing fixes, not total_vulns: the CISA KEV list
// unread is said all the same, and not with none missing.
func TestPatrolKEVUnavailableWindows(t *testing.T) {
	for _, zh := range []bool{false, true} {
		want := map[bool]string{false: "not checked against the CISA KEV list", true: "沒有比對 CISA KEV 清單"}[zh]
		r := map[string]any{"missing_fixes": 2, "months_checked": 3, "kev": "CISA KEV list unavailable: timeout"}
		if s := uncheckedVulns(dt(zh, "vuln_os"), r, nil, zh); !strings.Contains(s, want) || !strings.Contains(s, "timeout") {
			t.Errorf("zh %t, 2 missing fixes: %q, want the KEV line", zh, s)
		}
		r["missing_fixes"] = 0
		if s := uncheckedVulns(dt(zh, "vuln_os"), r, nil, zh); strings.Contains(s, want) {
			t.Errorf("zh %t, none missing: %q, want no KEV line", zh, s)
		}
		// The OS up to date, only the .NET Framework's fix missing (a role CVE)
		r["role_cves"] = []tools.RoleCVE{{CVE: "CVE-2026-142748", Role: "IIS with ASP.NET", KB: "KB5137284", Text: "f_role_cve_poc"}}
		if s := uncheckedVulns(dt(zh, "vuln_os"), r, nil, zh); !strings.Contains(s, want) {
			t.Errorf("zh %t, only the .NET fix missing: %q, want the KEV line", zh, s)
		}
	}
}

// Distinct errors are merged as shown (cut), and at most 10 error lines
// are listed; the rest are counted.
func TestUncheckedVulnsErrorLines(t *testing.T) {
	var files []tools.AppResult
	for i := 0; i < 12; i++ {
		files = append(files, tools.AppResult{Path: fmt.Sprintf("/srv/a%02d/go.sum", i), Error: fmt.Sprintf("error %02d", i)})
	}
	// Two errors that differ only past the cut are one line.
	long := strings.Repeat("y", 100)
	files = append(files, tools.AppResult{Path: "/srv/x/go.sum", Error: long + "1"}, tools.AppResult{Path: "/srv/z/go.sum", Error: long + "2"})
	s := uncheckedVulns("application dependencies", map[string]any{"files": files}, nil, false)
	if n := strings.Count(s, "- not checked ("); n != 10 || !strings.Contains(s, "and 4 more lock files not checked") {
		t.Errorf("%d error lines:\n%s", n, s)
	}
	s = uncheckedVulns("application dependencies", map[string]any{"files": files[12:]}, nil, false)
	if strings.Count(s, "- not checked (") != 1 {
		t.Errorf("errors equal once cut not merged:\n%s", s)
	}
}

// Many files with nothing pinned do not take the place of a damaged one
// found after them, nor of one OSV did not answer for.
func TestUncheckedVulnsUnpinnedLast(t *testing.T) {
	var files []tools.AppResult
	for i := range 11 {
		files = append(files, tools.AppResult{Path: fmt.Sprintf("/srv/a%02d/requirements.txt", i), Error: "not checked: none of its entries is pinned to a version", Unread: "lock_unpinned"})
	}
	files = append(files, tools.AppResult{Path: "/srv/z/package-lock.json", Error: "not checked: not in the format its name says, or empty", Unread: "lock_format"},
		tools.AppResult{Path: "/srv/z/go.mod", Error: "osv: 503"})
	s := uncheckedVulns("application dependencies", map[string]any{"files": files}, nil, false)
	bad, osv, first := strings.Index(s, "/srv/z/package-lock.json"), strings.Index(s, "/srv/z/go.mod"), strings.Index(s, "/srv/a00/requirements.txt")
	if bad < 0 || osv < 0 || first < 0 || bad > first || osv > first || !strings.Contains(s, " more") {
		t.Errorf("the damaged file and OSV's are not named first:\n%s", s)
	}
	if files[0].Unread != "lock_unpinned" || files[12].Error != "osv: 503" {
		t.Error("the scan's own list was changed")
	}
}

// Yesterday's entries are kept for a file that could not be checked today,
// not for one whose entries are no longer pinned, or of a kind never read.
func TestAppErrors(t *testing.T) {
	failed, partial := appErrors([]tools.AppResult{
		{Path: "/srv/ok/go.mod"},
		{Path: "/srv/a/requirements.txt", Error: "not checked: none of its entries is pinned to a version", Unread: "lock_unpinned"},
		{Path: "/srv/b/package-lock.json", Error: "not checked: the file could not be read", Unread: "lock_noread"},
		{Path: "/srv/c/yarn.lock", Error: "not checked", Unread: "lock_other"},
	})
	if len(failed) != 1 || !failed["/srv/b/package-lock.json"] {
		t.Errorf("kept from yesterday: %v", failed)
	}
	if len(partial) != 3 || !strings.Contains(partial[0], "/srv/a/requirements.txt") || !strings.Contains(partial[1], "/srv/b/package-lock.json") || !strings.Contains(partial[2], "1 個目前不支援的") {
		t.Errorf("what the surface lacks: %q", partial)
	}
}

// N-244-1 (b): the images' lines are each their own, whole, however many
// site-packages notes come before them; containerd's is said under what
// this release does not check yet (the survey's), not cut here.
func TestUncheckedVulnsImageLines(t *testing.T) {
	site := "/usr/lib/python3/dist-packages 有 3 個套件的 METADATA 讀不到或沒有名稱、版本，沒有檢查"
	ctrd := "containerd 存放區裡的映像（/var/lib/containerd/io.containerd.content.v1.content），這版沒有檢查"
	cap := "Docker 映像超過 50 個，其餘 4 個沒有檢查"
	for _, n := range []int{1, 2} {
		var parts []string
		for i := 0; i < n; i++ {
			parts = append(parts, site)
		}
		r := map[string]any{"partial": strings.Join(append(parts, ctrd, cap), "；"), "docker_images_containerd": ctrd, "docker_images_partial": []string{cap}}
		s := uncheckedVulns(dt(true, "vuln_app"), r, nil, true)
		if !strings.Contains(s, fmt.Sprintf(dt(true, "vuln_partly"), cap)) || !strings.Contains(s, "dist-packages") || strings.Contains(s, "containerd") {
			t.Errorf("%d site-packages notes: %q", n, s)
		}
	}
	// What was left out of the lock files: each a line of its own as well.
	left := []string{"找 lock 檔時有 1 個路徑讀不到，沒有檢查：/srv/shut", "3 個項目沒有固定版本（或是 git、網址、本機路徑），沒有檢查，在 2 個檔案裡：/srv/a/requirements.txt"}
	r := map[string]any{"partial": strings.Join([]string{site, site, ctrd, cap, left[0], left[1]}, "；"), "docker_images_containerd": ctrd, "docker_images_partial": []string{cap}, "lock_files_partial": left}
	s := uncheckedVulns(dt(true, "vuln_app"), r, nil, true)
	for _, l := range append([]string{cap}, left...) {
		if strings.Count(s, l) != 1 || !strings.Contains(s, fmt.Sprintf(dt(true, "vuln_partly"), l)) {
			t.Errorf("not a line of its own: %q in %q", l, s)
		}
	}
	risks := []tools.Risk{{Key: "unchecked:notyet:containerd", Severity: "info", Summary: ctrd}}
	if s := notYetSection(risks, true); !strings.Contains(s, ctrd) {
		t.Errorf("containerd under not checked yet: %q", s)
	}
}

// A2: the findings moved to Checked are not reported, a line gives their
// number; --show-checked reports them with the others, and no line.
func TestPatrolCodeFindingsShowChecked(t *testing.T) {
	moved := tools.CodeFinding{Kind: "injection", Severity: "critical", Path: "/c.php", Line: 4, Detail: "t", Fix: "f", Rule: "php-x-loud", CWE: "CWE-22", Tier: "alert",
		CheckedBy: &tools.CheckedBy{Path: "/b.php", Line: 5}, Suppressed: true, SuppressedReason: "r"}
	audit := tools.CodeAudit{
		Findings:         []tools.CodeFinding{{Kind: "injection", Severity: "warning", Path: "/a.php", Line: 3, Detail: "t", Fix: "f", Rule: "php-x-loud", CWE: "CWE-78", Tier: "alert"}},
		Checked:          []tools.CodeFinding{moved},
		InjectionChecked: 1,
	}
	keys := func(fs []finding) []string {
		var k []string
		for _, f := range fs {
			k = append(k, f.Key)
		}
		return k
	}
	for _, zh := range []bool{false, true} {
		fs, note := patrolCodeFindings(audit, false, zh)
		if want := []string{"code:injection:/a.php:3:php-x-loud"}; !slices.Equal(keys(fs), want) {
			t.Errorf("zh %v: keys = %v, want %v", zh, keys(fs), want)
		}
		if !strings.Contains(note, "1 ") && !strings.Contains(note, "1 條") || !strings.Contains(note, "--show-checked") {
			t.Errorf("zh %v: note = %q", zh, note)
		}
		fs, note = patrolCodeFindings(audit, true, zh)
		if want := []string{"code:injection:/a.php:3:php-x-loud", "code:injection:/c.php:4:php-x-loud"}; !slices.Equal(keys(fs), want) || note != "" {
			t.Errorf("zh %v, --show-checked: keys = %v note %q", zh, keys(fs), note)
		}
		if len(fs) == 2 && (!strings.Contains(fs[1].Summary, "[checked_by /b.php:5]") || strings.Contains(fs[0].Summary, "[checked_by")) {
			t.Errorf("zh %v, --show-checked: texts %q / %q", zh, fs[0].Summary, fs[1].Summary)
		}
	}
	if len(audit.Findings) != 1 {
		t.Errorf("the audit's Findings changed: %d", len(audit.Findings))
	}
}

// A finding with Via names those calls in its text, and the note says once
// what via is; a finding without Via reads as before, with no note.
func TestPatrolCodeFindingsVia(t *testing.T) {
	plain := tools.CodeFinding{Kind: "injection", Severity: "warning", Path: "/a.php", Line: 3, Detail: "t", Fix: "f", Rule: "php-x-loud", CWE: "CWE-78", Tier: "alert"}
	via := plain
	via.Path, via.Via = "/lib.php", []engine.Site{{Path: "/a.php", Line: 2}, {Path: "/a.php", Line: 9}}
	for _, zh := range []bool{false, true} {
		fs, note := patrolCodeFindings(tools.CodeAudit{Findings: []tools.CodeFinding{plain}}, false, zh)
		if len(fs) != 1 || strings.Contains(fs[0].Summary, "via") || note != "" {
			t.Errorf("zh %v, no via: %q note %q", zh, fs[0].Summary, note)
		}
		fs, note = patrolCodeFindings(tools.CodeAudit{Findings: []tools.CodeFinding{plain, via}}, false, zh)
		if len(fs) != 2 || strings.Contains(fs[0].Summary, "via") || !strings.Contains(fs[1].Summary, "; via /a.php:2, /a.php:9; fix: f") {
			t.Errorf("zh %v: texts %q / %q", zh, fs[0].Summary, fs[1].Summary)
		}
		if strings.Count(note, "`via`") != 1 {
			t.Errorf("zh %v: note %q", zh, note)
		}
	}
}
