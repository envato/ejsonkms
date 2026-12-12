//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/envato/ejsonkms"
	"github.com/kami-zh/go-capturer"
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
			done := make(chan error, 1)
			go func() {
				done <- decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: pipe, private: true})
			}()
			var err error
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("decrypt waited for a reader on the named pipe")
			}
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

func TestDecryptActionPrivateNewFile(t *testing.T) {
	Convey("decryptAction with private and no file at the output path, under umask 0", t, func() {
		fake, restore := setupFakeLibrary()
		defer restore()
		umask := syscall.Umask(0)
		defer syscall.Umask(umask)

		path := writeEjsonFile(t, map[string]any{"_public_key": "a"})
		outFile := filepath.Join(t.TempDir(), "decrypted.json")
		err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: outFile, private: true})

		Convey("creates the file with mode 0600, readable only by its owner", func() {
			So(err, ShouldBeNil)
			contents, readErr := os.ReadFile(outFile)
			So(readErr, ShouldBeNil)
			So(string(contents), ShouldEqual, string(fake.decrypted))
			info, statErr := os.Stat(outFile)
			So(statErr, ShouldBeNil)
			So(info.Mode().Perm(), ShouldEqual, os.FileMode(0o600))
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

func TestKeygenActionForceSymlink(t *testing.T) {
	Convey("keygenAction with force and a symlink at the output path", t, func() {
		_, restore := setupFakeLibrary()
		defer restore()

		dir := t.TempDir()
		target := filepath.Join(dir, "target.ejson")
		So(os.WriteFile(target, []byte("old keys\n"), 0o600), ShouldBeNil)
		link := filepath.Join(dir, "secrets.ejson")
		So(os.Symlink(target, link), ShouldBeNil)

		var err error
		capturer.CaptureStdout(func() {
			err = keygenAction(nil, keygenOptions{kmsKeyID: "alias/test", outFile: link, force: true})
		})

		Convey("writes through the link to its target, keeping the link", func() {
			So(err, ShouldBeNil)
			contents, readErr := os.ReadFile(target)
			So(readErr, ShouldBeNil)
			So(string(contents), ShouldContainSubstring, `"_public_key"`)
			info, statErr := os.Lstat(link)
			So(statErr, ShouldBeNil)
			So(info.Mode()&os.ModeSymlink, ShouldNotEqual, 0)
		})
	})
}

func TestKeygenActionOutputReplacedDuringKMS(t *testing.T) {
	Convey("keygenAction when a symlink to /dev/null is pointed at an existing file during the KMS call", t, func() {
		fake, restore := setupFakeLibrary()
		defer restore()

		dir := t.TempDir()
		existing := filepath.Join(dir, "existing.ejson")
		So(os.WriteFile(existing, []byte("existing secrets\n"), 0o600), ShouldBeNil)
		link := filepath.Join(dir, "secrets.ejson")
		So(os.Symlink(os.DevNull, link), ShouldBeNil)

		fakeKeygen := generateKeys
		generateKeys = func(kmsKeyID, awsRegion string) (ejsonkms.EjsonKmsKeys, error) {
			So(os.Remove(link), ShouldBeNil)
			So(os.Symlink(existing, link), ShouldBeNil)
			return fakeKeygen(kmsKeyID, awsRegion)
		}

		var err error
		capturer.CaptureStdout(func() {
			err = keygenAction(nil, keygenOptions{kmsKeyID: "alias/test", outFile: link})
		})

		Convey("refuses the existing file and leaves it unchanged", func() {
			So(fake.keygenCalls, ShouldHaveLength, 1)
			So(errors.Is(err, errOutputExists), ShouldBeTrue)
			contents, readErr := os.ReadFile(existing)
			So(readErr, ShouldBeNil)
			So(string(contents), ShouldEqual, "existing secrets\n")
		})
	})
}

func TestCheckDecryptOutputNewFileWithoutPrivateMode(t *testing.T) {
	Convey("checkDecryptOutput on a file decrypt has just created whose mode is not 0600", t, func() {
		path := filepath.Join(t.TempDir(), "decrypted.json")
		target, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
		So(err, ShouldBeNil)
		defer target.Close()
		So(os.Chmod(path, 0o755), ShouldBeNil)

		_, err = checkDecryptOutput(target, path, true)

		Convey("says the filesystem does not keep Unix permissions, rather than asking for the file to be deleted", func() {
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldEqual, path+", which decrypt just created, has mode 0755 instead of 0600, so its filesystem does not keep Unix permissions and --private cannot keep it private")
		})
	})
}

func TestDescriptorOutputAppends(t *testing.T) {
	Convey("writing to a file descriptor path whose descriptor appends to a file", t, func() {
		_, restore := setupFakeLibrary()
		defer restore()

		backingPath := filepath.Join(t.TempDir(), "secrets.ejson")
		So(os.WriteFile(backingPath, []byte("existing secrets\n"), 0o600), ShouldBeNil)
		backing, err := os.OpenFile(backingPath, os.O_WRONLY|os.O_APPEND, 0)
		So(err, ShouldBeNil)
		defer backing.Close()
		descriptorPath := fmt.Sprintf("/dev/fd/%d", backing.Fd())

		Convey("keygen adds to the file, without truncating it, and leaves the descriptor open", func() {
			var err error
			capturer.CaptureStdout(func() {
				err = keygenAction(nil, keygenOptions{kmsKeyID: "alias/test", outFile: descriptorPath})
			})
			So(err, ShouldBeNil)
			_, err = backing.WriteString("more\n")
			So(err, ShouldBeNil)

			contents, err := os.ReadFile(backingPath)
			So(err, ShouldBeNil)
			So(string(contents), ShouldStartWith, "existing secrets\n{")
			So(string(contents), ShouldContainSubstring, `"_public_key"`)
			So(string(contents), ShouldEndWith, "}\nmore\n")
		})

		Convey("keygen adds to the file when the descriptor path is spelled with extra slashes or . segments", func() {
			number := strings.TrimPrefix(descriptorPath, "/dev/fd/")
			var err error
			capturer.CaptureStdout(func() {
				err = keygenAction(nil, keygenOptions{kmsKeyID: "alias/test", outFile: "/dev//fd/./" + number})
			})
			So(err, ShouldBeNil)
			contents, err := os.ReadFile(backingPath)
			So(err, ShouldBeNil)
			So(string(contents), ShouldStartWith, "existing secrets\n{")
		})

		Convey("decrypt adds to the file, without truncating it", func() {
			path := writeEjsonFile(t, map[string]any{"_public_key": strings.Repeat("a", 64)})
			So(decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: descriptorPath}), ShouldBeNil)

			contents, err := os.ReadFile(backingPath)
			So(err, ShouldBeNil)
			So(string(contents), ShouldStartWith, "existing secrets\n{")
		})
	})
}

func TestDescriptorOutputNotOpen(t *testing.T) {
	Convey("an -o descriptor path whose descriptor is not open", t, func() {
		fake, restore := setupFakeLibrary()
		defer restore()

		closed, err := os.Create(filepath.Join(t.TempDir(), "closed"))
		So(err, ShouldBeNil)
		descriptorPath := fmt.Sprintf("/dev/fd/%d", closed.Fd())
		So(closed.Close(), ShouldBeNil)
		path := writeEjsonFile(t, map[string]any{"_public_key": "a"})

		Convey("is refused before decrypt calls KMS", func() {
			err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: descriptorPath})
			So(err, ShouldNotBeNil)
			So(fake.decryptCalls, ShouldBeEmpty)
		})

		Convey("is refused before keygen calls KMS", func() {
			err := keygenAction(nil, keygenOptions{kmsKeyID: "alias/test", outFile: descriptorPath})
			So(err, ShouldNotBeNil)
			So(fake.keygenCalls, ShouldBeEmpty)
		})
	})
}

func TestDecryptActionPrivateDevices(t *testing.T) {
	Convey("decryptAction with private to a device", t, func() {
		_, restore := setupFakeLibrary()
		defer restore()
		path := writeEjsonFile(t, map[string]any{"_public_key": "a"})

		Convey("refuses a device other than /dev/null", func() {
			err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: "/dev/zero", private: true})
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldEqual, "/dev/zero is not a regular file; decrypt --private writes secrets only to a regular file or /dev/null")
		})
	})
}

func TestDecryptActionPrivateNewFileOwnedByAnotherUser(t *testing.T) {
	Convey("decryptAction with private, when the file it creates turns out to belong to another user", t, func() {
		_, restore := setupFakeLibrary()
		defer restore()
		original := geteuid
		defer func() { geteuid = original }()
		geteuid = func() int { return os.Geteuid() + 1 }

		path := writeEjsonFile(t, map[string]any{"_public_key": "a"})
		outFile := filepath.Join(t.TempDir(), "decrypted.json")
		err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: outFile, private: true})

		Convey("says the filesystem does not keep owners, and removes the file", func() {
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldEqual, fmt.Sprintf("%s, which decrypt just created, belongs to user %d instead of you, so its filesystem does not keep file owners and --private cannot keep it private; decrypt removed it", outFile, os.Geteuid()))
			_, statErr := os.Lstat(outFile)
			So(os.IsNotExist(statErr), ShouldBeTrue)
		})
	})
}
