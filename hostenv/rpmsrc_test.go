package hostenv

import (
	"maps"
	"slices"
	"testing"
)

func TestParseRpmSources(t *testing.T) {
	got, bad := ParseRpmSources([]byte("glibc-common\tx86_64\tglibc-2.34-60.el9.src.rpm\t(none)\n" +
		"python3-libs\tx86_64\tpython3.9-3.9.18-3.el9_4.1.src.rpm\t(none)\n" +
		"kernel-core\tx86_64\tkernel-5.14.0-427.13.1.el9_4.nosrc.rpm\t(none)\n" +
		"pam_ssh_agent_auth\tx86_64\topenssh-8.7p1-45.el9.src.rpm\t(none)\n" +
		"gpg-pubkey\t(none)\t(none)\t(none)\n" +
		"nodejs\tx86_64\tnodejs-18.20.2-2.module+el9.4.0+21731+46b5c8a7.src.rpm\tnodejs:18:9040020240501:rhel9\n" +
		"npm\tx86_64\tnodejs-18.20.2-2.module+el9.4.0+21731+46b5c8a7.src.rpm\tnodejs:18:9040020240501:rhel9\n" +
		"odd\tnoarch\tnodash.src.rpm\tbad:label\n" +
		"odd2\tnoarch\tname--1.src.rpm\t(none)\n" +
		"short\tx86_64\tshort-1-1.src.rpm\n"))
	want := map[string]RpmSource{
		"glibc-common\tx86_64":       {"glibc", "2.34-60.el9", ""},
		"python3-libs\tx86_64":       {"python3.9", "3.9.18-3.el9_4.1", ""},
		"kernel-core\tx86_64":        {"kernel", "5.14.0-427.13.1.el9_4", ""},
		"pam_ssh_agent_auth\tx86_64": {"openssh", "8.7p1-45.el9", ""},
		"nodejs\tx86_64":             {"nodejs", "18.20.2-2.module+el9.4.0+21731+46b5c8a7", "nodejs:18"},
		"npm\tx86_64":                {"nodejs", "18.20.2-2.module+el9.4.0+21731+46b5c8a7", "nodejs:18"},
	}
	if !maps.Equal(got, want) || !slices.Equal(bad, []string{"odd", "odd2"}) {
		t.Errorf("got %q %q, want %q [odd odd2]", got, bad, want)
	}
	if RpmSourceFormat != "%{NAME}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\n" {
		t.Errorf("RpmSourceFormat %q: tools/rpmsrc_test.go spells it out", RpmSourceFormat)
	}
}
