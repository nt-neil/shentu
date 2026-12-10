package hostenv

import (
	"maps"
	"testing"
)

func TestParseRpmSources(t *testing.T) {
	got := ParseRpmSources([]byte("glibc-common\tx86_64\tglibc-2.34-60.el9.src.rpm\n" +
		"python3-libs\tx86_64\tpython3.9-3.9.18-3.el9_4.1.src.rpm\n" +
		"kernel-core\tx86_64\tkernel-5.14.0-427.13.1.el9_4.nosrc.rpm\n" +
		"gpg-pubkey\t(none)\t(none)\n" +
		"odd\tnoarch\tnodash.src.rpm\n" +
		"short\tx86_64\n"))
	want := map[string]string{
		"glibc-common\tx86_64": "glibc",
		"python3-libs\tx86_64": "python3.9",
		"kernel-core\tx86_64":  "kernel",
	}
	if !maps.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if RpmSourceFormat != "%{NAME}\t%{ARCH}\t%{SOURCERPM}\n" {
		t.Errorf("RpmSourceFormat %q: tools/rpmsrc_test.go spells it out", RpmSourceFormat)
	}
}
