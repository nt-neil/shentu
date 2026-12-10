package main

import (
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
