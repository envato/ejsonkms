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
	Convey("decryptAction to a named pipe", t, func() {
		_, restore := setupFakeLibrary()
		defer restore()

		path := writeEjsonFile(t, map[string]any{"_public_key": "a"})
		pipe := filepath.Join(t.TempDir(), "secrets.pipe")
		So(syscall.Mkfifo(pipe, 0o600), ShouldBeNil)

		Convey("refuses it without waiting for a reader", func() {
			err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: pipe})
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, pipe+" is not a regular file")
		})

		Convey("refuses it when a reader is waiting, writing nothing", func() {
			reader, err := os.OpenFile(pipe, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			So(err, ShouldBeNil)
			defer reader.Close()

			err = decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: pipe})
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, pipe+" is not a regular file")

			buf := make([]byte, 64)
			n, _ := reader.Read(buf)
			So(n, ShouldEqual, 0)
		})
	})
}
