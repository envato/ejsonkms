//go:build unix

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	. "github.com/smartystreets/goconvey/convey"
)

func TestDecryptActionToNamedPipe(t *testing.T) {
	Convey("decryptAction with private to a named pipe", t, func() {
		_, restore := setupFakeLibrary()
		defer restore()

		path := writeEjsonFile(t, map[string]any{"_public_key": "a"})
		pipe := filepath.Join(t.TempDir(), "secrets.pipe")
		So(syscall.Mkfifo(pipe, 0o600), ShouldBeNil)

		Convey("refuses it without waiting for a reader", func() {
			err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: pipe, private: true})
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, pipe+" is not a regular file")
		})

		Convey("refuses it when a reader is waiting, writing nothing", func() {
			reader, err := os.OpenFile(pipe, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			So(err, ShouldBeNil)
			defer reader.Close()

			err = decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: pipe, private: true})
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, pipe+" is not a regular file")

			buf := make([]byte, 64)
			n, _ := reader.Read(buf)
			So(n, ShouldEqual, 0)
		})
	})
}

func TestDecryptActionDefaultMode(t *testing.T) {
	Convey("decryptAction without private", t, func() {
		_, restore := setupFakeLibrary()
		defer restore()

		path := writeEjsonFile(t, map[string]any{"_public_key": "a"})
		outFile := filepath.Join(t.TempDir(), "decrypted.json")

		Convey("creates a new file with mode 0666 less the umask, as os.Create does", func() {
			umask := syscall.Umask(0o022)
			defer syscall.Umask(umask)

			So(decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: outFile}), ShouldBeNil)

			info, err := os.Stat(outFile)
			So(err, ShouldBeNil)
			So(info.Mode().Perm(), ShouldEqual, os.FileMode(0o644))
		})
	})
}
