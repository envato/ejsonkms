package ejsonkms

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kami-zh/go-capturer"
	. "github.com/smartystreets/goconvey/convey"
)

// readEnvironment returns the environment section of the EJSON file at path,
// as stored on disk.
func readEnvironment(path string) map[string]string {
	contents, err := os.ReadFile(path)
	So(err, ShouldBeNil)
	var file struct {
		Environment map[string]string `json:"environment"`
	}
	So(json.Unmarshal(contents, &file), ShouldBeNil)
	return file.Environment
}

func TestEncryptAction(t *testing.T) {
	Convey("EncryptAction", t, func() {
		pub, privEnc := mockWrappedKeypair(t)
		plaintextFile := func() string {
			return writeEjsonFile(t, map[string]any{
				"_public_key":      pub,
				"_private_key_enc": privEnc,
				"environment":      map[string]string{"my_secret": "secret123"},
			})
		}

		Convey("rejects a call with no file", func() {
			err := EncryptAction(nil)
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldEqual, "at least one file path must be given")
		})

		Convey("encrypts every file given and reports each one", func() {
			first, second := plaintextFile(), plaintextFile()
			var err error
			out := capturer.CaptureStdout(func() { err = EncryptAction([]string{first, second}) })
			So(err, ShouldBeNil)

			So(strings.HasPrefix(readEnvironment(first)["my_secret"], "EJ["), ShouldBeTrue)
			So(strings.HasPrefix(readEnvironment(second)["my_secret"], "EJ["), ShouldBeTrue)
			So(out, ShouldContainSubstring, " bytes to "+first+".\n")
			So(out, ShouldContainSubstring, " bytes to "+second+".\n")
		})

		Convey("returns the first error and leaves later files unencrypted", func() {
			missing := filepath.Join(t.TempDir(), "missing.ejson")
			later := plaintextFile()
			var err error
			capturer.CaptureStdout(func() { err = EncryptAction([]string{missing, later}) })
			So(err, ShouldNotBeNil)

			So(readEnvironment(later)["my_secret"], ShouldEqual, "secret123")
		})
	})
}

func TestDecryptAction(t *testing.T) {
	Convey("DecryptAction with a mocked KMS client", t, func() {
		_, restore := setupMockKMS()
		defer restore()

		pub, privEnc := mockWrappedKeypair(t)
		path := writeEncryptedEjsonFile(t, pub, privEnc, map[string]string{"my_secret": "secret123"})
		outFile := filepath.Join(t.TempDir(), "decrypted.json")

		Convey("rejects a call without exactly one file", func() {
			So(DecryptAction(nil, "us-east-1", ""), ShouldNotBeNil)
			So(DecryptAction([]string{path, path}, "us-east-1", ""), ShouldNotBeNil)
		})

		Convey("writes the decrypted file to stdout", func() {
			want, err := Decrypt(path, "us-east-1")
			So(err, ShouldBeNil)
			out := capturer.CaptureStdout(func() { err = DecryptAction([]string{path}, "us-east-1", "") })
			So(err, ShouldBeNil)
			So(out, ShouldEqual, string(want))
			So(out, ShouldContainSubstring, `"my_secret":"secret123"`)
		})

		Convey("creates a new output file readable only by its owner", func() {
			So(DecryptAction([]string{path}, "us-east-1", outFile), ShouldBeNil)

			contents, err := os.ReadFile(outFile)
			So(err, ShouldBeNil)
			So(string(contents), ShouldContainSubstring, `"my_secret":"secret123"`)
			info, err := os.Stat(outFile)
			So(err, ShouldBeNil)
			So(info.Mode().Perm()&0o077, ShouldEqual, 0)
		})

		Convey("replaces an existing output file and keeps its permissions", func() {
			So(os.WriteFile(outFile, []byte("old contents that are longer than nothing"), 0o600), ShouldBeNil)
			So(os.Chmod(outFile, 0o640), ShouldBeNil)

			So(DecryptAction([]string{path}, "us-east-1", outFile), ShouldBeNil)

			contents, err := os.ReadFile(outFile)
			So(err, ShouldBeNil)
			So(string(contents), ShouldNotContainSubstring, "old contents")
			So(string(contents), ShouldContainSubstring, `"my_secret":"secret123"`)
			info, err := os.Stat(outFile)
			So(err, ShouldBeNil)
			So(info.Mode().Perm(), ShouldEqual, os.FileMode(0o640))
		})

		Convey("creates no output file when decryption fails", func() {
			err := DecryptAction([]string{"testdata/test_no_private_key.ejson"}, "us-east-1", outFile)
			So(err, ShouldNotBeNil)
			_, statErr := os.Stat(outFile)
			So(os.IsNotExist(statErr), ShouldBeTrue)
		})
	})
}

func TestKeygenAction(t *testing.T) {
	Convey("KeygenAction with a mocked KMS client", t, func() {
		mock, restore := setupMockKMS()
		defer restore()

		outFile := filepath.Join(t.TempDir(), "secrets.ejson")

		// keygen runs KeygenAction and returns what it wrote to stdout and
		// stderr, and its error.
		keygen := func(outFile string, printPrivateKey, force bool) (stdout, stderr string, err error) {
			stderr = capturer.CaptureStderr(func() {
				stdout = capturer.CaptureStdout(func() {
					err = KeygenAction(nil, "alias/test", "us-east-1", outFile, printPrivateKey, force)
				})
			})
			return stdout, stderr, err
		}

		// assertKeyFile checks that contents is an EJSON document ending in a
		// newline, with exactly two fields: a hex public key, and the private
		// key as the mock KMS encrypted it.
		assertKeyFile := func(contents string) {
			So(strings.HasSuffix(contents, "}\n"), ShouldBeTrue)
			var file map[string]string
			So(json.Unmarshal([]byte(contents), &file), ShouldBeNil)
			So(len(file), ShouldEqual, 2)
			So(hexKey.MatchString(file["_public_key"]), ShouldBeTrue)
			wrapped := base64.StdEncoding.EncodeToString(mock.encryptCalls[0].Plaintext)
			So(file["_private_key_enc"], ShouldEqual, wrapped)
		}

		Convey("writes only the EJSON file when given an output file", func() {
			stdout, stderr, err := keygen(outFile, false, false)
			So(err, ShouldBeNil)

			So(len(mock.encryptCalls), ShouldEqual, 1)
			So(*mock.encryptCalls[0].KeyId, ShouldEqual, "alias/test")

			contents, err := os.ReadFile(outFile)
			So(err, ShouldBeNil)
			assertKeyFile(string(contents))
			So(stdout, ShouldBeEmpty)
			So(stderr, ShouldBeEmpty)
		})

		Convey("writes only the EJSON document to stdout when no output file is given", func() {
			stdout, stderr, err := keygen("", false, false)
			So(err, ShouldBeNil)
			assertKeyFile(stdout)
			So(stderr, ShouldBeEmpty)
		})

		Convey("prints the plaintext private key to stderr, with a warning, only when asked", func() {
			stdout, stderr, err := keygen("", true, false)
			So(err, ShouldBeNil)
			privateKey := string(mock.encryptCalls[0].Plaintext)

			assertKeyFile(stdout)
			So(stdout, ShouldNotContainSubstring, privateKey)
			So(stderr, ShouldContainSubstring, "Warning: ")
			So(stderr, ShouldContainSubstring, "Private Key: "+privateKey+"\n")
		})

		Convey("returns a KMS failure and creates no output file", func() {
			mock.encryptErr = errors.New("boom")
			err := KeygenAction(nil, "alias/test", "us-east-1", outFile, false, false)
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "boom")
			_, statErr := os.Stat(outFile)
			So(os.IsNotExist(statErr), ShouldBeTrue)
		})

		Convey("with an existing output file", func() {
			So(os.WriteFile(outFile, []byte("existing secrets\n"), 0o644), ShouldBeNil)

			Convey("refuses to replace it, before calling KMS", func() {
				stdout, _, err := keygen(outFile, false, false)
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, outFile+" already exists")
				So(err.Error(), ShouldContainSubstring, "--force")
				So(len(mock.encryptCalls), ShouldEqual, 0)
				So(stdout, ShouldBeEmpty)

				contents, readErr := os.ReadFile(outFile)
				So(readErr, ShouldBeNil)
				So(string(contents), ShouldEqual, "existing secrets\n")
			})

			Convey("replaces it when forced", func() {
				_, _, err := keygen(outFile, false, true)
				So(err, ShouldBeNil)

				contents, readErr := os.ReadFile(outFile)
				So(readErr, ShouldBeNil)
				assertKeyFile(string(contents))
			})
		})
	})
}

func TestEnv(t *testing.T) {
	Convey("Env with a mocked KMS client", t, func() {
		_, restore := setupMockKMS()
		defer restore()

		pub, privEnc := mockWrappedKeypair(t)
		path := writeEncryptedEjsonFile(t, pub, privEnc, map[string]string{"my_secret": "secret123"})

		Convey("should return decrypted values as shell exports", func() {
			var err error
			out := capturer.CaptureStdout(func() { err = EnvAction(path, "us-east-1", false) })
			So(err, ShouldBeNil)
			So(out, ShouldEqual, "export my_secret=secret123\n")
		})

		Convey("leaves out the export keyword when quiet", func() {
			var err error
			out := capturer.CaptureStdout(func() { err = EnvAction(path, "us-east-1", true) })
			So(err, ShouldBeNil)
			So(out, ShouldEqual, "my_secret=secret123\n")
		})

		Convey("prints nothing and succeeds when the file has no environment section", func() {
			noEnv := writeEjsonFile(t, map[string]any{"_public_key": pub, "_private_key_enc": privEnc})
			var err error
			out := capturer.CaptureStdout(func() { err = EnvAction(noEnv, "us-east-1", false) })
			So(err, ShouldBeNil)
			So(out, ShouldBeEmpty)
		})

		Convey("prints nothing and succeeds when environment is not an object", func() {
			notMap := writeEjsonFile(t, map[string]any{"_public_key": pub, "_private_key_enc": privEnc, "environment": 42})
			var err error
			out := capturer.CaptureStdout(func() { err = EnvAction(notMap, "us-east-1", false) })
			So(err, ShouldBeNil)
			So(out, ShouldBeEmpty)
		})

		Convey("rejects a key that is not a valid shell variable name", func() {
			badKey := writeEncryptedEjsonFile(t, pub, privEnc, map[string]string{"bad-key": "x"})
			var err error
			out := capturer.CaptureStdout(func() { err = EnvAction(badKey, "us-east-1", false) })
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "could not load environment from file")
			So(out, ShouldBeEmpty)
		})
	})
}

func TestEnvWithoutPrivateKey(t *testing.T) {
	Convey("Env with no private key", t, func() {
		err := EnvAction("testdata/test_no_private_key.ejson", "us-east-1", false)

		Convey("should fail", func() {
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "missing _private_key_enc")
		})
	})
}
