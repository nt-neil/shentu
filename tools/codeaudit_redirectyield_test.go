package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A line both PHP open-redirect rules report through $this->redirect( is
// listed once in app_code_audit's JSON, as php-open-redirect-redirect's
// (php-open-redirect-redirect-response yields_to it); a line only the
// response rule reports stays its.
func TestAppCodeAuditRedirectListedOnce(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	src := "<?php\nclass Admin {\n    public function go() {\n        $this->redirect($_GET['next']);\n    }\n    public function back() {\n        $this->redirect(wp_validate_redirect($_GET['back']));\n    }\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "admin.php"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(AppCodeAudit(context.Background(), []string{dir}, nil))
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Findings []struct {
			Kind, Rule string
			Line       int
		}
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	got := map[int][]string{}
	for _, f := range out.Findings {
		if f.Kind == "injection" && strings.HasPrefix(f.Rule, "php-open-redirect-") {
			got[f.Line] = append(got[f.Line], f.Rule)
		}
	}
	if r := got[4]; len(r) != 1 || r[0] != "php-open-redirect-redirect" {
		t.Errorf("line 4: %v, want [php-open-redirect-redirect]", r)
	}
	if r := got[7]; len(r) != 1 || r[0] != "php-open-redirect-redirect-response" {
		t.Errorf("line 7: %v, want [php-open-redirect-redirect-response]", r)
	}
}
