//go:build !windows

package tools

// renameHeld: rename(2) does not fail for a file another program has open.
func renameHeld(error) bool { return false }
