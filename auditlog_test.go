package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A log.jsonl that cannot be written is found (the patrol's report and
// `shentu usage` say it), and checking one that can adds nothing to it.
func TestAuditLogCheck(t *testing.T) {
	d := t.TempDir()
	if err := auditLogCheck(d); err != nil {
		t.Fatal(err)
	}
	l := newAuditLog(d)
	l.write(logEntry{Actor: "setup", Tool: "x", OK: true})
	if err := auditLogCheck(d); err != nil || l.said {
		t.Fatalf("%v, said %v", err, l.said)
	}
	bad := t.TempDir()
	if err := os.Mkdir(filepath.Join(bad, "log.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := auditLogCheck(bad); err == nil {
		t.Error("a log that cannot be written passed")
	}
	l = newAuditLog(bad)
	l.write(logEntry{Actor: "setup", Tool: "x", OK: true})
	if !l.said {
		t.Error("the entry was lost and nothing said so")
	}
}
