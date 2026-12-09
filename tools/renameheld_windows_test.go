package tools

import (
	"fmt"
	"syscall"
	"testing"
)

// Only a sharing violation and access denied are taken as the file held a
// moment (S-419-2), wrapped as os.Rename wraps them.
func TestRenameHeld(t *testing.T) {
	for e, want := range map[syscall.Errno]bool{32: true, syscall.ERROR_ACCESS_DENIED: true, syscall.ERROR_FILE_NOT_FOUND: false, 112: false} {
		if got := renameHeld(fmt.Errorf("rename a b: %w", e)); got != want {
			t.Errorf("errno %d: %v", e, got)
		}
	}
}
