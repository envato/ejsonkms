//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openDecryptOutput opens path for decrypt -o to write to, creating it with
// mode 0600 if it does not exist. It refuses a symbolic link at path rather
// than following it, and does not wait for a reader if path is a named pipe.
func openDecryptOutput(path string) (*os.File, error) {
	target, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	switch {
	case errors.Is(err, syscall.ELOOP):
		return nil, fmt.Errorf("%s is a symbolic link; decrypt does not write secrets through a link, so name the file it points to", path)
	case errors.Is(err, syscall.ENXIO):
		return nil, notRegularFileError(path)
	}
	return target, err
}

// oNoFollow is the open flag that refuses a symbolic link at the path.
const oNoFollow = syscall.O_NOFOLLOW

// isSymlinkRefusal reports whether err means an open failed because
// oNoFollow met a symbolic link at the path.
func isSymlinkRefusal(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}

// hasUnixPermissions is true where files have Unix permission bits, which
// decrypt checks before writing secrets into an existing file.
const hasUnixPermissions = true

// fileOwner returns the ID of the user who owns the file info describes.
func fileOwner(info os.FileInfo) (uid int, ok bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(stat.Uid), true
}
