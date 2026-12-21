package tools

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// S-516r2-1: Alpine's php83-apache2 installs /usr/lib/apache2/mod_php83.so
// (pkgs.alpinelinux.org, v3.20 to edge); it is PHP's Apache module, so the
// module's CVEs are on its version line.
func TestPHPModuleAlpine(t *testing.T) {
	h := newPHPHost(t)
	h.bin("/usr/bin/php83", "8.3.37")
	if r := phpRisks(context.Background()); len(r) != 1 || strings.Contains(r[0].Summary, "CVE-2026-151113") {
		t.Errorf("php83 alone: %v", r)
	}
	h.bin("/usr/lib/apache2/mod_php83.so", "8.3.37")
	r := phpRisks(context.Background())
	if len(r) != 1 || !strings.Contains(r[0].Summary, "CVE-2026-151113 and CVE-2026-150630") || !strings.Contains(r[0].Summary, "/usr/lib/apache2/mod_php83.so") {
		t.Errorf("with mod_php83.so: %v", r)
	}
	h = newPHPHost(t)
	h.bin("/usr/lib/apache2/mod_php84.so", "8.4.29")
	if r := phpRisks(context.Background()); len(r) != 0 {
		t.Errorf("fixed mod_php84.so: %v", r)
	}
	// other modules in that folder are not PHP's
	for _, n := range []string{"mod_php.so.debug", "mod_phpx.so", "mod_rewrite.so"} {
		if phpModName.MatchString(n) {
			t.Errorf("%s taken for PHP's module", n)
		}
	}
	for _, n := range []string{"mod_php83.so", "mod_php.so", "libphp8.3.so", "libphp.so"} {
		if !phpModName.MatchString(n) {
			t.Errorf("%s not taken for PHP's module", n)
		}
	}
}

// S-516r2-1: on Windows PHP's Apache module is the php8apache2_4.dll that
// LoadModule php_module names (php7_module, php7apache2_4.dll before PHP 8);
// its version is the PHP folder's.
func TestPHPModuleWindows(t *testing.T) {
	const conf = `C:\Apache24\conf\httpd.conf`
	setup := func(lines, version string) *phpWinHost {
		h := newPHPWinHost(t)
		h.file(conf, "ServerRoot \"C:/Apache24\"\n"+lines)
		h.file(`C:\php\php8apache2_4.dll`, "MZ\x00stub\x00")
		h.file(`C:\php\php7apache2_4.dll`, "MZ\x00stub\x00")
		h.file(`C:\php\php8ts.dll`, "MZ\x00X-Powered-By: PHP/"+version+"\x00")
		h.confs = []string{conf}
		return h
	}
	for _, c := range []struct {
		name, lines string
		want        []string
	}{
		{"PHP 8", "LoadModule php_module \"C:/php/php8apache2_4.dll\"\n", []string{`C:\php\php8apache2_4.dll`}},
		{"PHP 7", "LoadModule php7_module \"C:/php/php7apache2_4.dll\"\n", []string{`C:\php\php7apache2_4.dll`}},
		{"case", "loadmodule php_module C:/PHP/PHP8APACHE2_4.DLL\n", []string{`C:\PHP\PHP8APACHE2_4.DLL`}},
		{"twice", "LoadModule php_module \"C:/php/php8apache2_4.dll\"\nLoadModule php_module \"C:/php/php8apache2_4.dll\"\n", []string{`C:\php\php8apache2_4.dll`}},
		{"commented", "#LoadModule php_module \"C:/php/php8apache2_4.dll\"\n", nil},
		{"missing", "LoadModule php_module \"C:/php8/php8apache2_4.dll\"\n", nil},
		{"another module", "LoadModule rewrite_module modules/mod_rewrite.so\nLoadModule php_module \"C:/php/other.dll\"\n", nil},
	} {
		setup(c.lines, "8.3.37")
		if _, _, _, mods := phpApacheCGI(conf); !slices.Equal(mods, c.want) {
			t.Errorf("%s: %q, want %q", c.name, mods, c.want)
		}
	}
	setup("LoadModule php_module \"C:/php/php8apache2_4.dll\"\n", "8.3.37")
	r := phpRisks(context.Background())
	if len(r) != 1 || !strings.Contains(r[0].Summary, "CVE-2026-151113 and CVE-2026-150630") ||
		!strings.Contains(r[0].Summary, `C:\php\php8apache2_4.dll: loaded by Apache as its module from `+conf) {
		t.Errorf("Windows module 8.3.37: %v", r)
	}
	setup("LoadModule php_module \"C:/php/php8apache2_4.dll\"\n", "8.3.38")
	if r := phpRisks(context.Background()); len(r) != 0 {
		t.Errorf("Windows module 8.3.38: %v", r)
	}
}
