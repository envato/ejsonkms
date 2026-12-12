//go:build unix

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// openDecryptOutput opens path for decrypt --private -o to write to,
// creating it with mode 0600 if it does not exist, and reports whether it
// created it. It refuses a symbolic link at path rather than following it,
// and does not wait for a reader if path is a named pipe.
func openDecryptOutput(path string) (target *os.File, created bool, err error) {
	const flags = os.O_WRONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	target, err = os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		return target, true, nil
	}
	if errors.Is(err, fs.ErrExist) {
		target, err = os.OpenFile(path, flags, 0)
	}
	switch {
	case errors.Is(err, syscall.ELOOP):
		return nil, false, fmt.Errorf("%s is a symbolic link; decrypt does not write secrets through a link, so name the file it points to", path)
	case errors.Is(err, syscall.ENXIO):
		return nil, false, notRegularFileError(path)
	}
	return target, false, err
}

// hasUnixPermissions is true where files have Unix permission bits.
const hasUnixPermissions = true

// fileOwner returns the ID of the user who owns the file info describes.
func fileOwner(info os.FileInfo) (uid int, ok bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(stat.Uid), true
}

// fileLinks returns the number of hard links to the file info describes.
func fileLinks(info os.FileInfo) (links uint64, ok bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(stat.Nlink), true
}

// duplicateDescriptor returns a new file for a duplicate of file descriptor
// fd, named name. Writes to it share fd's offset and flags, and closing it
// leaves fd open.
func duplicateDescriptor(fd int, name string) (*os.File, error) {
	dup, err := syscall.Dup(fd)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return os.NewFile(uintptr(dup), name), nil
}
