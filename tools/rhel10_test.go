package tools

import (
	"slices"
	"strings"
	"testing"

	"github.com/nt-neil/shentu/hostenv"
)

// rhel10Host is a RHEL host of version ver: openssl from 10.0, bash.
func rhel10Host(ver string) dirHost {
	osr := "NAME=\"Red Hat Enterprise Linux\"\nVERSION=\"" + ver + " (Coughlan)\"\nID=\"rhel\"\nID_LIKE=\"centos fedora\"\nVERSION_ID=\"" + ver + "\"\n"
	return dirHost{scriptHost{memHost: memHost{"/etc/os-release": osr}, cmds: map[string]hostenv.CmdResult{
		strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", hostenv.RpmQueryFormat}, " "): {Stdout: []byte(
			"openssl\t1:3.2.2-16.el10\tx86_64\n" +
				"bash\t0:5.2.26-6.el10\tx86_64\n")},
		strings.Join([]string{"/usr/bin/rpm", "-qa", "--qf", rpmSourceQF}, " "): {Stdout: []byte(
			"openssl\tx86_64\topenssl-3.2.2-16.el10.src.rpm\n" +
				"bash\tx86_64\tbash-5.2.26-6.el10.src.rpm\n")},
	}}}
}

// RHEL 10: a package is asked in every minor release's advisories, the
// host's own, an earlier one's and a later one's, and what each answers is
// reported.
func TestPackageVulnsRHEL10(t *testing.T) {
	const eco = "Red Hat:enterprise_linux:10."
	for id, minor := range map[string]string{"RHSA-2098:1000": "0", "RHSA-2098:1002": "2", "RHSA-2098:1003": "3"} { // made up
		rhel7Hits["openssl@"+eco+minor] = []string{id}
		rhel7Fixed[id] = [2]string{"openssl", "1:3.5.1-" + minor + ".el10_" + minor}
		t.Cleanup(func() { delete(rhel7Hits, "openssl@"+eco+minor); delete(rhel7Fixed, id) })
	}
	out, asked, err := rhel7Run(t, rhel10Host("10.2"), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"0", "1", "2", "3", "4", "10"} {
		if !slices.Contains(asked, "bash@"+eco+m) {
			t.Errorf("not asked: bash@%s%s", eco, m)
		}
	}
	if out["ecosystem"] != eco+"2" {
		t.Errorf("ecosystem %v, want the host's own release first", out["ecosystem"])
	}
	if n, _ := out["total_vulns"].(int); n != 3 {
		t.Errorf("total_vulns = %v, want 3 (10.0's, 10.2's and 10.3's)", out["total_vulns"])
	}
	if out["ecosystems_note"] != hostenv.RHEL10EUSNote {
		t.Errorf("ecosystems_note = %v, want extended support's fixes said not looked up", out["ecosystems_note"])
	}
	if out["fix_only_extended_support"] != nil || out["end_of_support"] != nil {
		t.Errorf("RHEL 10 said to be out of support: %v %v", out["fix_only_extended_support"], out["end_of_support"])
	}

	if p, _ := out["partial"].(string); strings.Contains(p, "module") {
		t.Errorf("partial = %q: RHEL 10 has no module streams to read", p)
	}

	// Records not read: said without module streams, which RHEL 10 has not.
	old := maxRHELRecords
	maxRHELRecords = 0
	t.Cleanup(func() { maxRHELRecords = old })
	out, _, err = rhel7Run(t, rhel10Host("10.2"), false)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := out["partial"].(string); !strings.Contains(p, "3 Red Hat advisories kept without their record read") || strings.Contains(p, "module") {
		t.Errorf("partial = %q", p)
	}
}
