package main

import (
	"bufio"
	"context"
	"strings"
	"testing"
)

// S-449-2: on a Unix with no service install yet, setup says so in both
// languages and names no command that is not there.
func TestUnsupportedServicesNote(t *testing.T) {
	for _, n := range []platformNote{unsupportedServices("netbsd"), unsupportedBlock("netbsd")} {
		if n.en == "" || n.zh == "" || !strings.Contains(n.en, "netbsd") || !strings.Contains(n.zh, "netbsd") {
			t.Errorf("%+v", n)
		}
		for _, bad := range []string{"service install", "systemctl", "rc.d", "doas", "sudo"} {
			if strings.Contains(n.en+n.zh, bad) {
				t.Errorf("%q in %+v", bad, n)
			}
		}
	}
	if !strings.Contains(unsupportedServices("netbsd").en, "not supported") {
		t.Error(unsupportedServices("netbsd").en)
	}
}

// S-457-1: where setup installs no patrol, step 5 says so and asks nothing
// (the answer waiting on the input is not read).
func TestPatrolStepUnsupportedAsksNothing(t *testing.T) {
	prev := patrolsUnsupported
	patrolsUnsupported = unsupportedServices("netbsd")
	defer func() { patrolsUnsupported = prev }()
	for _, zh := range []bool{false, true} {
		in := bufio.NewReader(strings.NewReader("y\n"))
		out := stdoutOf(t, func() { (&wiz{zh: zh}).patrolStep(context.Background(), in, &Config{}) })
		n := unsupportedServices("netbsd")
		want := n.en
		if zh {
			want = n.zh
		}
		if !strings.Contains(out, want) || strings.Contains(out, "30") {
			t.Errorf("zh %v: %q", zh, out)
		}
		if rest, _ := in.ReadString('\n'); rest != "y\n" {
			t.Errorf("zh %v: the input was read (%q left)", zh, rest)
		}
	}
}
