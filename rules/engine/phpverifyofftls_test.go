package engine

import (
	"testing"

	"github.com/nt-neil/shentu/rules"
)

// TestPHPVerifyOffTLSOptionsVariable pins how php-verify-off-tls reads options kept in a variable,
// as its provenance's known limits describe them: written out in the same function and then passed
// by name (read), passed in as a parameter (not read), or read from configuration, also when a
// name holding false may be set again (not reported). Options set one index at a time and a class
// property are not read (known limits); false written out and then set to true by index is still
// reported (a known false positive).
func TestPHPVerifyOffTLSOptionsVariable(t *testing.T) {
	rs, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(rs)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, code string
		want       bool
	}{
		{"curl_setopt_array, array written out in the function", `<?php
function fetch($url) {
    $ch = curl_init($url);
    $opts = array(CURLOPT_RETURNTRANSFER => true, CURLOPT_SSL_VERIFYPEER => false);
    curl_setopt_array($ch, $opts);
    return curl_exec($ch);
}
`, true},
		{"stream_context_create, array written out in the function", `<?php
function fetch($url) {
    $opts = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]];
    $ctx = stream_context_create($opts);
    return file_get_contents($url, false, $ctx);
}
`, true},
		{"curl_setopt, the value written out in the function", `<?php
function fetch($url) {
    $ch = curl_init($url);
    $verify = false;
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, $verify);
    return curl_exec($ch);
}
`, true},
		{"curl_setopt, a default of false the configuration may turn on", `<?php
function fetch($url, $config) {
    $ch = curl_init($url);
    $verify = false;
    if (!empty($config['verify_ssl'])) {
        $verify = true;
    }
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, $verify);
    return curl_exec($ch);
}
`, false},
		{"curl_setopt, the configuration's value with false as its default", `<?php
function fetch($url, $config) {
    $ch = curl_init($url);
    $verify = $config['verify_ssl'] ?? false;
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, $verify);
    return curl_exec($ch);
}
`, false},
		{"curl_setopt_array, options set one index at a time (a known limit)", `<?php
function fetch($url) {
    $ch = curl_init($url);
    $opts = array();
    $opts[CURLOPT_SSL_VERIFYPEER] = false;
    curl_setopt_array($ch, $opts);
    return curl_exec($ch);
}
`, false},
		{"curl_setopt_array, false written out then set to true by index (a known false positive)", `<?php
function fetch($url) {
    $ch = curl_init($url);
    $opts = array(CURLOPT_SSL_VERIFYPEER => false);
    $opts[CURLOPT_SSL_VERIFYPEER] = true;
    curl_setopt_array($ch, $opts);
    return curl_exec($ch);
}
`, true},
		{"stream_context_create, options kept in a class property", `<?php
class Client {
    private $opts = ['ssl' => ['verify_peer' => false]];
    public function fetch($url) {
        return file_get_contents($url, false, stream_context_create($this->opts));
    }
}
`, false},
		{"curl_setopt_array, array passed in as a parameter", `<?php
function open($url, $opts) {
    $ch = curl_init($url);
    curl_setopt_array($ch, $opts);
    return curl_exec($ch);
}
function fetch($url) {
    return open($url, array(CURLOPT_SSL_VERIFYPEER => false));
}
`, false},
		{"stream_context_create, array passed in as a parameter", `<?php
function open($url, $opts) {
    return file_get_contents($url, false, stream_context_create($opts));
}
function fetch($url) {
    return open($url, ['ssl' => ['verify_peer' => false]]);
}
`, false},
		{"stream_context_create, the switch read from configuration", `<?php
function fetch($url, $config) {
    $opts = ['ssl' => ['verify_peer' => $config['verify_ssl']]];
    return file_get_contents($url, false, stream_context_create($opts));
}
`, false},
		{"curl_setopt_array, the switch read from configuration", `<?php
function fetch($url) {
    $ch = curl_init($url);
    curl_setopt_array($ch, array(CURLOPT_SSL_VERIFYPEER => get_option('verify_ssl')));
    return curl_exec($ch);
}
`, false},
	}
	for _, c := range cases {
		fs, err := e.Scan("php", "probe.php", []byte(c.code))
		if err != nil {
			t.Fatal(err)
		}
		got := false
		for _, f := range fs {
			got = got || f.RuleID == "php-verify-off-tls"
		}
		if got != c.want {
			t.Errorf("%s: reported %v, want %v", c.name, got, c.want)
		}
	}
}
