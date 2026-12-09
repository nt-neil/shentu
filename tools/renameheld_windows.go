package tools

import (
	"errors"
	"syscall"
)

// renameHeld: MoveFileEx failed as another program has the file open a
// moment (ERROR_SHARING_VIOLATION 32, ERROR_ACCESS_DENIED 5), only these.
func renameHeld(err error) bool {
	var e syscall.Errno
	return errors.As(err, &e) && (e == 32 || e == syscall.ERROR_ACCESS_DENIED)
}
