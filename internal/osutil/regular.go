package osutil

import (
	"fmt"
	"os"
)

// OpenRegular opens path to read, for a process with more rights than who
// owns its folder: not through a link, not waiting on a FIFO, and only a
// regular file of at most max bytes; anything else is an error.
func OpenRegular(path string, max int64) (*os.File, error) {
	f, err := OpenNoFollow(path, os.O_RDONLY, 0, true)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	switch {
	case err != nil:
	case !st.Mode().IsRegular():
		err = fmt.Errorf("%q is not a regular file", path)
	case st.Size() > max:
		err = fmt.Errorf("%q is larger than %d bytes", path, max)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
