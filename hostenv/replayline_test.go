package hostenv

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode"
)

// S-483-2: a request the fixture lacks is said on one line: its argv's
// control characters (dpkg-query's -f format) escaped, still ErrNotRecorded.
func TestReplayNotRecordedOneLine(t *testing.T) {
	rp, err := LoadReplay("testdata/linux/debian12-root")
	if err != nil {
		t.Fatal(err)
	}
	_, err = rp.Run(context.Background(), []string{"/usr/bin/dpkg-query", "-W", "-f", "${Package}\t${Built-Using}\n", "x\x01y"})
	if !errors.Is(err, ErrNotRecorded) {
		t.Fatalf("err %v, want ErrNotRecorded", err)
	}
	if strings.ContainsFunc(err.Error(), unicode.IsControl) || !strings.Contains(err.Error(), `${Package}\t${Built-Using}\n x\x01y`) {
		t.Errorf("err %q", err.Error())
	}
	if got := oneLine("plain path"); got != "plain path" {
		t.Errorf("oneLine changed %q", got)
	}
}
