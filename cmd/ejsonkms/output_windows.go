//go:build windows

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// openDecryptOutput opens path for decrypt --private -o to write to,
// creating it if it does not exist, and reports whether it created it.
// Windows has no Unix permission bits to apply, so a new file's access is
// whatever its directory gives it, and no flag to refuse a symbolic link, so
// a link at path is followed.
func openDecryptOutput(path string) (target *os.File, created bool, err error) {
	target, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		return target, true, nil
	}
	if errors.Is(err, fs.ErrExist) {
		target, err = os.OpenFile(path, os.O_WRONLY, 0)
	}
	return target, false, err
}

// hasUnixPermissions is false on Windows, whose files have no Unix
// permission bits to check.
const hasUnixPermissions = false

// fileOwner reports no owner: Windows files have no Unix user ID to check.
func fileOwner(os.FileInfo) (uid int, ok bool) {
	return 0, false
}

// fileLinks reports no link count: on Windows, os.FileInfo does not carry
// one, so decrypt --private does not check for other hard links.
func fileLinks(os.FileInfo) (links uint64, ok bool) {
	return 0, false
}

// duplicateDescriptor refuses: Windows has no file descriptor paths such as
// /dev/stdout to write through.
func duplicateDescriptor(_ int, name string) (*os.File, error) {
	return nil, fmt.Errorf("%s: file descriptor paths are not supported on Windows", name)
}
