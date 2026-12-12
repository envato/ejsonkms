//go:build windows

package main

import "os"

// openDecryptOutput opens path for decrypt -o to write to, creating it if it
// does not exist. Windows has no Unix permission bits or symbolic link flag
// to apply, so the file's access is whatever its directory gives it.
func openDecryptOutput(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
}

// oNoFollow is zero on Windows, which has no open flag that refuses a
// symbolic link.
const oNoFollow = 0

// isSymlinkRefusal always reports false, since oNoFollow is zero on Windows.
func isSymlinkRefusal(error) bool {
	return false
}

// hasUnixPermissions is false on Windows, whose files have no Unix
// permission bits to check.
const hasUnixPermissions = false

// fileOwner reports no owner: Windows files have no Unix user ID to check.
func fileOwner(os.FileInfo) (uid int, ok bool) {
	return 0, false
}
