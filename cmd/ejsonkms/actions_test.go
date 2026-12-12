package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Shopify/ejson"
	"github.com/envato/ejsonkms"
	"github.com/kami-zh/go-capturer"
	. "github.com/smartystreets/goconvey/convey"
)

// fakeLibrary stands in for the library calls that reach KMS, generateKeys
// and decryptFile. It records each call, and returns its keys and decrypted
// fields, or the keygenErr and decryptErr fields when they are set.
type fakeLibrary struct {
	keygenCalls  [][2]string
	decryptCalls [][2]string
	keys         ejsonkms.EjsonKmsKeys
	decrypted    []byte
	keygenErr    error
	decryptErr   error
}

// TestMain makes the library calls that reach KMS fail in any test that has
// not replaced them with setupFakeLibrary, so no test calls AWS with the
// developer's credentials. When the runMainEnv environment variable is 1, the
// test binary runs the ejsonkms command instead of the tests.
func TestMain(m *testing.M) {
	generateKeys = func(string, string) (ejsonkms.EjsonKmsKeys, error) {
		return ejsonkms.EjsonKmsKeys{}, errors.New("test reached the real KMS; use setupFakeLibrary")
	}
	decryptFile = func(string, string) ([]byte, error) {
		return nil, errors.New("test reached the real KMS; use setupFakeLibrary")
	}
	if os.Getenv(runMainEnv) == "1" {
		os.Args = append([]string{"ejsonkms"}, os.Args[1:]...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// setupFakeLibrary routes generateKeys and decryptFile to the returned fake
// until restore is called.
func setupFakeLibrary() (fake *fakeLibrary, restore func()) {
	fake = &fakeLibrary{
		keys: ejsonkms.EjsonKmsKeys{
			PublicKey:     strings.Repeat("a", 64),
			PrivateKeyEnc: "ZmFrZS1rbXMtY2lwaGVydGV4dA==",
			PrivateKey:    strings.Repeat("b", 64),
		},
		decrypted: []byte(`{"_public_key":"` + strings.Repeat("a", 64) + `","environment":{"my_secret":"secret123"}}`),
	}
	originalKeygen, originalDecrypt := generateKeys, decryptFile
	generateKeys = func(kmsKeyID, awsRegion string) (ejsonkms.EjsonKmsKeys, error) {
		fake.keygenCalls = append(fake.keygenCalls, [2]string{kmsKeyID, awsRegion})
		if fake.keygenErr != nil {
			return ejsonkms.EjsonKmsKeys{}, fake.keygenErr
		}
		return fake.keys, nil
	}
	decryptFile = func(path, awsRegion string) ([]byte, error) {
		fake.decryptCalls = append(fake.decryptCalls, [2]string{path, awsRegion})
		if fake.decryptErr != nil {
			return nil, fake.decryptErr
		}
		return fake.decrypted, nil
	}
	return fake, func() { generateKeys, decryptFile = originalKeygen, originalDecrypt }
}

// writeEjsonFile writes doc as JSON, unencrypted, to a new temporary
// directory and returns the file's path.
func writeEjsonFile(t *testing.T, doc map[string]any) string {
	t.Helper()
	contents, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal EJSON file: %v", err)
	}
	path := filepath.Join(t.TempDir(), "secrets.ejson")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatalf("write EJSON file: %v", err)
	}
	return path
}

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
	Convey("encryptAction", t, func() {
		pub, _, err := ejson.GenerateKeypair()
		So(err, ShouldBeNil)
		plaintextFile := func() string {
			return writeEjsonFile(t, map[string]any{
				"_public_key":      pub,
				"_private_key_enc": "ZmFrZQ==",
				"environment":      map[string]string{"my_secret": "secret123"},
			})
		}

		Convey("rejects a call with no file", func() {
			err := encryptAction(nil)
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldEqual, "encrypt needs at least one EJSON file, as in: ejsonkms encrypt secrets.ejson")
		})

		Convey("encrypts every file given and reports each one", func() {
			first, second := plaintextFile(), plaintextFile()
			var err error
			out := capturer.CaptureStdout(func() { err = encryptAction([]string{first, second}) })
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
			capturer.CaptureStdout(func() { err = encryptAction([]string{missing, later}) })
			So(err, ShouldNotBeNil)

			So(readEnvironment(later)["my_secret"], ShouldEqual, "secret123")
		})
	})
}

func TestDecryptAction(t *testing.T) {
	Convey("decryptAction", t, func() {
		fake, restore := setupFakeLibrary()
		defer restore()

		path := writeEjsonFile(t, map[string]any{"_public_key": strings.Repeat("a", 64)})
		outFile := filepath.Join(t.TempDir(), "decrypted.json")

		Convey("rejects a call without exactly one file", func() {
			for _, args := range [][]string{nil, {""}} {
				err := decryptAction(args, decryptOptions{awsRegion: "us-east-1"})
				So(err.Error(), ShouldEqual, "decrypt needs the EJSON file to read, as in: ejsonkms decrypt secrets.ejson")
			}
			err := decryptAction([]string{path, "other.ejson"}, decryptOptions{awsRegion: "us-east-1"})
			So(err.Error(), ShouldEqual, `decrypt reads one EJSON file, but got ["`+path+`" "other.ejson"]; put any flags before the file name`)
			So(fake.decryptCalls, ShouldBeEmpty)
		})

		Convey("says how to create a file with an encrypted private key when it has none", func() {
			fake.decryptErr = fmt.Errorf("%s: %w, so it cannot be decrypted with KMS", path, ejsonkms.ErrMissingPrivateKeyEnc)
			err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1"})
			So(err.Error(), ShouldEqual, path+": no _private_key_enc field, so it cannot be decrypted with KMS; files created by ejsonkms keygen have this field")
			So(errors.Is(err, ejsonkms.ErrMissingPrivateKeyEnc), ShouldBeTrue)
		})

		Convey("decrypts the file in the given region and writes it to stdout", func() {
			var err error
			out := capturer.CaptureStdout(func() { err = decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1"}) })
			So(err, ShouldBeNil)
			So(out, ShouldEqual, string(fake.decrypted))
			So(fake.decryptCalls, ShouldResemble, [][2]string{{path, "us-east-1"}})
		})

		Convey("with private, writes into an existing owner-only file in place", func() {
			So(os.WriteFile(outFile, []byte(strings.Repeat("old contents\n", 400)), 0o600), ShouldBeNil)
			before, err := os.Stat(outFile)
			So(err, ShouldBeNil)

			So(decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: outFile, private: true}), ShouldBeNil)

			contents, err := os.ReadFile(outFile)
			So(err, ShouldBeNil)
			So(string(contents), ShouldEqual, string(fake.decrypted))
			after, err := os.Stat(outFile)
			So(err, ShouldBeNil)
			So(after.Mode().Perm(), ShouldEqual, os.FileMode(0o600))
			So(os.SameFile(before, after), ShouldBeTrue)
		})

		Convey("with private, refuses a file with other hard links, leaving it unchanged", func() {
			So(os.WriteFile(outFile, []byte("old contents\n"), 0o600), ShouldBeNil)
			link := filepath.Join(t.TempDir(), "hard-link.json")
			So(os.Link(outFile, link), ShouldBeNil)

			err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: outFile, private: true})
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldEqual, outFile+" has other hard links (other names for the same file), which would also receive the secrets; delete it, then run decrypt again")
			contents, readErr := os.ReadFile(link)
			So(readErr, ShouldBeNil)
			So(string(contents), ShouldEqual, "old contents\n")
		})

		Convey("with private, refuses before calling KMS when there is no -o file to check", func() {
			err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", private: true})
			So(err.Error(), ShouldEqual, "--private has no effect without -o; to keep the decrypted secrets private, name the file with -o")

			err = decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: "/dev/stdout", private: true})
			So(err.Error(), ShouldEqual, "--private cannot check /dev/stdout, which is an open file descriptor rather than a file; name the file with -o instead")
			So(fake.decryptCalls, ShouldBeEmpty)
		})

		Convey("refuses an -o value that starts with \"-\", before calling KMS", func() {
			err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: "--private"})
			So(err.Error(), ShouldEqual, `the -o value "--private" starts with "-", so it may be a flag; to write to a file with that name, use ./--private`)
			So(fake.decryptCalls, ShouldBeEmpty)
		})

		Convey("with private, writes an existing file exactly when its group and other users have no access", func() {
			for mode := os.FileMode(0o600); mode <= 0o777; mode++ {
				if mode&0o600 != 0o600 {
					continue
				}
				So(os.WriteFile(outFile, []byte("old contents\n"), 0o600), ShouldBeNil)
				So(os.Chmod(outFile, mode), ShouldBeNil)

				err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: outFile, private: true})

				contents, readErr := os.ReadFile(outFile)
				So(readErr, ShouldBeNil)
				if mode&0o077 == 0 {
					So(err, ShouldBeNil)
					So(string(contents), ShouldEqual, string(fake.decrypted))
				} else {
					So(err, ShouldNotBeNil)
					So(err.Error(), ShouldEqual, fmt.Sprintf("%s gives other users access (mode %#o), and they may already have it open; delete it, then run decrypt again", outFile, mode))
					So(string(contents), ShouldEqual, "old contents\n")
				}
				info, statErr := os.Stat(outFile)
				So(statErr, ShouldBeNil)
				So(info.Mode().Perm(), ShouldEqual, mode)
			}
		})

		Convey("with private, refuses a symlink at the output path, leaving it and its target alone", func() {
			victim := filepath.Join(t.TempDir(), "victim")
			So(os.WriteFile(victim, []byte("someone else's file\n"), 0o600), ShouldBeNil)
			So(os.Symlink(victim, outFile), ShouldBeNil)

			err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: outFile, private: true})
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, outFile+" is a symbolic link")

			victimContents, err := os.ReadFile(victim)
			So(err, ShouldBeNil)
			So(string(victimContents), ShouldEqual, "someone else's file\n")
			info, err := os.Lstat(outFile)
			So(err, ShouldBeNil)
			So(info.Mode()&os.ModeSymlink, ShouldNotEqual, 0)
		})

		Convey("with private and a file owned by another user", func() {
			existing := "another user's contents\n"
			So(os.WriteFile(outFile, []byte(existing), 0o600), ShouldBeNil)
			original := geteuid
			defer func() { geteuid = original }()

			refused := func() {
				err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: outFile, private: true})
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldEqual, outFile+" belongs to another user; decrypt will not write secrets into a file someone else controls, even when run as root")
				contents, readErr := os.ReadFile(outFile)
				So(readErr, ShouldBeNil)
				So(string(contents), ShouldEqual, existing)
			}

			Convey("refuses to write into it", func() {
				geteuid = func() int { return os.Geteuid() + 1 }
				refused()
			})

			Convey("refuses to write into it even when running as root", func() {
				if os.Geteuid() == 0 {
					So(os.Chown(outFile, 1, -1), ShouldBeNil)
				}
				geteuid = func() int { return 0 }
				refused()
			})
		})

		Convey("without private, replaces an existing file's contents and keeps its permissions", func() {
			So(os.WriteFile(outFile, []byte(strings.Repeat("old contents\n", 400)), 0o600), ShouldBeNil)
			So(os.Chmod(outFile, 0o644), ShouldBeNil)

			So(decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: outFile}), ShouldBeNil)

			contents, err := os.ReadFile(outFile)
			So(err, ShouldBeNil)
			So(string(contents), ShouldEqual, string(fake.decrypted))
			info, err := os.Stat(outFile)
			So(err, ShouldBeNil)
			So(info.Mode().Perm(), ShouldEqual, os.FileMode(0o644))
		})

		Convey("without private, writes through a symlink at the output path", func() {
			target := filepath.Join(t.TempDir(), "target.json")
			So(os.WriteFile(target, []byte("old contents\n"), 0o600), ShouldBeNil)
			So(os.Symlink(target, outFile), ShouldBeNil)

			So(decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: outFile}), ShouldBeNil)

			contents, err := os.ReadFile(target)
			So(err, ShouldBeNil)
			So(string(contents), ShouldEqual, string(fake.decrypted))
		})

		Convey("writes through a file descriptor path that leads to a regular file", func() {
			backing, err := os.Create(filepath.Join(t.TempDir(), "backing.json"))
			So(err, ShouldBeNil)
			defer backing.Close()
			descriptorPath := fmt.Sprintf("/dev/fd/%d", backing.Fd())

			So(decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: descriptorPath}), ShouldBeNil)

			contents, err := os.ReadFile(backing.Name())
			So(err, ShouldBeNil)
			So(string(contents), ShouldEqual, string(fake.decrypted))
		})

		Convey("writes to a character device such as /dev/null, with or without private", func() {
			So(decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: os.DevNull}), ShouldBeNil)
			So(decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: os.DevNull, private: true}), ShouldBeNil)
			info, err := os.Stat(os.DevNull)
			So(err, ShouldBeNil)
			So(info.Mode().IsRegular(), ShouldBeFalse)
		})

		Convey("refuses to write over the file being decrypted, before calling KMS", func() {
			before, err := os.ReadFile(path)
			So(err, ShouldBeNil)
			link := filepath.Join(t.TempDir(), "link.ejson")
			So(os.Symlink(path, link), ShouldBeNil)

			for _, target := range []string{path, link} {
				err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: target})
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, "is the file being decrypted")
			}

			after, err := os.ReadFile(path)
			So(err, ShouldBeNil)
			So(string(after), ShouldEqual, string(before))
			So(fake.decryptCalls, ShouldBeEmpty)
		})

		Convey("returns a decryption failure and creates no output file", func() {
			fake.decryptErr = fmt.Errorf("%s has %w", path, ejsonkms.ErrMissingPrivateKeyEnc)
			err := decryptAction([]string{path}, decryptOptions{awsRegion: "us-east-1", outFile: outFile})
			So(errors.Is(err, ejsonkms.ErrMissingPrivateKeyEnc), ShouldBeTrue)
			_, statErr := os.Stat(outFile)
			So(os.IsNotExist(statErr), ShouldBeTrue)
		})
	})
}

func TestKeygenAction(t *testing.T) {
	Convey("keygenAction", t, func() {
		fake, restore := setupFakeLibrary()
		defer restore()

		outFile := filepath.Join(t.TempDir(), "secrets.ejson")

		// keygen runs keygenAction and returns what it wrote to stdout and
		// stderr, and its error.
		keygen := func(opts keygenOptions) (stdout, stderr string, err error) {
			stderr = capturer.CaptureStderr(func() {
				stdout = capturer.CaptureStdout(func() {
					err = keygenAction(nil, opts)
				})
			})
			return stdout, stderr, err
		}

		// assertKeyFile checks that contents is an EJSON document ending in a
		// newline, with exactly the public key and the KMS-encrypted private
		// key, and no plaintext key.
		assertKeyFile := func(contents string) {
			So(strings.HasSuffix(contents, "}\n"), ShouldBeTrue)
			var file map[string]string
			So(json.Unmarshal([]byte(contents), &file), ShouldBeNil)
			So(file, ShouldResemble, map[string]string{
				"_public_key":      fake.keys.PublicKey,
				"_private_key_enc": fake.keys.PrivateKeyEnc,
			})
			So(contents, ShouldNotContainSubstring, fake.keys.PrivateKey)
		}

		Convey("generates keys with the given KMS key and writes only the EJSON file", func() {
			stdout, stderr, err := keygen(keygenOptions{kmsKeyID: "alias/test", awsRegion: "us-east-1", outFile: outFile})
			So(err, ShouldBeNil)
			So(fake.keygenCalls, ShouldResemble, [][2]string{{"alias/test", "us-east-1"}})

			contents, err := os.ReadFile(outFile)
			So(err, ShouldBeNil)
			assertKeyFile(string(contents))
			So(stdout, ShouldBeEmpty)
			So(stderr, ShouldBeEmpty)
		})

		Convey("writes only the EJSON document to stdout when no output file is given", func() {
			stdout, stderr, err := keygen(keygenOptions{kmsKeyID: "alias/test"})
			So(err, ShouldBeNil)
			assertKeyFile(stdout)
			So(stderr, ShouldBeEmpty)
		})

		Convey("prints the plaintext private key to stderr, with a warning, only when asked", func() {
			stdout, stderr, err := keygen(keygenOptions{kmsKeyID: "alias/test", printPrivateKey: true})
			So(err, ShouldBeNil)
			assertKeyFile(stdout)
			So(stderr, ShouldContainSubstring, "Warning: ")
			So(stderr, ShouldContainSubstring, "Private Key: "+fake.keys.PrivateKey+"\n")
		})

		Convey("does not print the plaintext private key when writing the output file fails", func() {
			inMissingDir := filepath.Join(t.TempDir(), "missing", "secrets.ejson")
			stdout, stderr, err := keygen(keygenOptions{kmsKeyID: "alias/test", outFile: inMissingDir, printPrivateKey: true})
			So(err, ShouldNotBeNil)
			So(fake.keygenCalls, ShouldHaveLength, 1)
			So(stdout, ShouldBeEmpty)
			So(stderr, ShouldNotContainSubstring, fake.keys.PrivateKey)
		})

		Convey("refuses bad input before calling KMS", func() {
			cases := []struct {
				args    []string
				opts    keygenOptions
				message string
			}{
				{
					args:    []string{"secrets.ejson"},
					opts:    keygenOptions{kmsKeyID: "alias/test"},
					message: `keygen does not take a file name, but got ["secrets.ejson"]`,
				},
				{
					opts:    keygenOptions{},
					message: "a KMS key ID is required",
				},
				{
					opts:    keygenOptions{kmsKeyID: "alias/test", force: true},
					message: "--force has no effect without -o",
				},
				{
					opts:    keygenOptions{kmsKeyID: "alias/test", outFile: "--force"},
					message: `the -o value "--force" starts with "-", so it may be a flag`,
				},
			}
			for _, c := range cases {
				var err error
				stdout := capturer.CaptureStdout(func() { err = keygenAction(c.args, c.opts) })
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, c.message)
				So(stdout, ShouldBeEmpty)
			}
			So(fake.keygenCalls, ShouldBeEmpty)
		})

		Convey("returns a KMS failure and creates no output file", func() {
			fake.keygenErr = errors.New("boom")
			err := keygenAction(nil, keygenOptions{kmsKeyID: "alias/test", outFile: outFile})
			So(err, ShouldEqual, fake.keygenErr)
			_, statErr := os.Stat(outFile)
			So(os.IsNotExist(statErr), ShouldBeTrue)
		})

		Convey("writes to a character device such as /dev/null without refusing it as an existing file", func() {
			_, _, err := keygen(keygenOptions{kmsKeyID: "alias/test", outFile: os.DevNull})
			So(err, ShouldBeNil)
			So(fake.keygenCalls, ShouldHaveLength, 1)
		})

		Convey("writes through a file descriptor path that leads to a regular file", func() {
			backing, err := os.Create(filepath.Join(t.TempDir(), "backing.ejson"))
			So(err, ShouldBeNil)
			defer backing.Close()

			_, _, err = keygen(keygenOptions{kmsKeyID: "alias/test", outFile: fmt.Sprintf("/dev/fd/%d", backing.Fd())})
			So(err, ShouldBeNil)

			contents, err := os.ReadFile(backing.Name())
			So(err, ShouldBeNil)
			assertKeyFile(string(contents))
		})

		Convey("with an existing output file", func() {
			existing := strings.Repeat("existing secrets\n", 300)
			So(os.WriteFile(outFile, []byte(existing), 0o644), ShouldBeNil)

			Convey("refuses to replace it, before calling KMS", func() {
				stdout, _, err := keygen(keygenOptions{kmsKeyID: "alias/test", outFile: outFile})
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldEqual, "output file already exists: "+outFile+"; replacing it deletes the secrets in it, so pass --force to replace it anyway")
				So(errors.Is(err, errOutputExists), ShouldBeTrue)
				So(fake.keygenCalls, ShouldBeEmpty)
				So(stdout, ShouldBeEmpty)

				contents, readErr := os.ReadFile(outFile)
				So(readErr, ShouldBeNil)
				So(string(contents), ShouldEqual, existing)
			})

			Convey("replaces it when forced", func() {
				_, _, err := keygen(keygenOptions{kmsKeyID: "alias/test", outFile: outFile, force: true})
				So(err, ShouldBeNil)

				contents, readErr := os.ReadFile(outFile)
				So(readErr, ShouldBeNil)
				assertKeyFile(string(contents))
			})
		})
	})
}

func TestWriteKeygenOutput(t *testing.T) {
	Convey("writeKeygenOutput", t, func() {
		dir := t.TempDir()
		outFile := filepath.Join(dir, "secrets.ejson")
		existing := strings.Repeat("existing secrets\n", 300)

		Convey("creates a new file", func() {
			So(writeKeygenOutput(outFile, []byte("new keys\n"), false), ShouldBeNil)
			contents, err := os.ReadFile(outFile)
			So(err, ShouldBeNil)
			So(string(contents), ShouldEqual, "new keys\n")
		})

		Convey("refuses an existing file without force, leaving it unchanged", func() {
			So(os.WriteFile(outFile, []byte(existing), 0o644), ShouldBeNil)
			err := writeKeygenOutput(outFile, []byte("new keys\n"), false)
			So(errors.Is(err, errOutputExists), ShouldBeTrue)
			contents, readErr := os.ReadFile(outFile)
			So(readErr, ShouldBeNil)
			So(string(contents), ShouldEqual, existing)
		})

		Convey("refuses a dangling symlink without force, creating nothing", func() {
			missing := filepath.Join(dir, "missing")
			So(os.Symlink(missing, outFile), ShouldBeNil)
			err := writeKeygenOutput(outFile, []byte("new keys\n"), false)
			So(errors.Is(err, errOutputExists), ShouldBeTrue)
			_, statErr := os.Stat(missing)
			So(os.IsNotExist(statErr), ShouldBeTrue)
		})

		Convey("replaces a longer existing file entirely when forced", func() {
			So(os.WriteFile(outFile, []byte(existing), 0o644), ShouldBeNil)
			So(writeKeygenOutput(outFile, []byte("new keys\n"), true), ShouldBeNil)
			contents, err := os.ReadFile(outFile)
			So(err, ShouldBeNil)
			So(string(contents), ShouldEqual, "new keys\n")
		})
	})
}

func TestEnvAction(t *testing.T) {
	Convey("envAction", t, func() {
		fake, restore := setupFakeLibrary()
		defer restore()

		// env runs envAction with decryptFile returning the given JSON, and
		// returns what it printed and its error.
		env := func(decrypted string, quiet bool) (stdout string, err error) {
			fake.decrypted = []byte(decrypted)
			stdout = capturer.CaptureStdout(func() { err = envAction([]string{"secrets.ejson"}, envOptions{awsRegion: "us-east-1", quiet: quiet}) })
			return stdout, err
		}

		Convey("returns an error when writing the exports to stdout fails", func() {
			fake.decrypted = []byte(`{"environment":{"my_secret":"secret123"}}`)
			readOnly, err := os.Open(os.DevNull)
			So(err, ShouldBeNil)
			defer readOnly.Close()
			original := os.Stdout
			os.Stdout = readOnly
			err = envAction([]string{"secrets.ejson"}, envOptions{awsRegion: "us-east-1"})
			os.Stdout = original
			So(err, ShouldNotBeNil)
		})

		Convey("says how to create a file with an encrypted private key when it has none", func() {
			fake.decryptErr = fmt.Errorf("secrets.ejson: %w, so it cannot be decrypted with KMS", ejsonkms.ErrMissingPrivateKeyEnc)
			stdout, err := env("", false)
			So(err.Error(), ShouldEndWith, "; files created by ejsonkms keygen have this field")
			So(stdout, ShouldBeEmpty)
		})

		Convey("decrypts the file in the given region and prints shell exports", func() {
			out, err := env(`{"environment":{"my_secret":"secret123"}}`, false)
			So(err, ShouldBeNil)
			So(out, ShouldEqual, "export my_secret=secret123\n")
			So(fake.decryptCalls, ShouldResemble, [][2]string{{"secrets.ejson", "us-east-1"}})
		})

		Convey("leaves out the export keyword when quiet", func() {
			out, err := env(`{"environment":{"my_secret":"secret123"}}`, true)
			So(err, ShouldBeNil)
			So(out, ShouldEqual, "my_secret=secret123\n")
		})

		Convey("prints nothing and succeeds when the file has no environment section", func() {
			out, err := env(`{"other":"x"}`, false)
			So(err, ShouldBeNil)
			So(out, ShouldBeEmpty)
		})

		Convey("prints nothing and succeeds when environment is not an object", func() {
			out, err := env(`{"environment":42}`, false)
			So(err, ShouldBeNil)
			So(out, ShouldBeEmpty)
		})

		Convey("rejects a key that is not a valid shell variable name", func() {
			out, err := env(`{"environment":{"bad-key":"x"}}`, false)
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "unable to read the environment section")
			So(out, ShouldBeEmpty)
		})

		Convey("refuses more than one file, before calling KMS", func() {
			err := envAction([]string{"first.ejson", "second.ejson"}, envOptions{})
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldEqual, `env reads one EJSON file, but got ["first.ejson" "second.ejson"]; put any flags before the file name`)
			So(fake.decryptCalls, ShouldBeEmpty)
		})

		Convey("requires a file name, before calling KMS", func() {
			for _, args := range [][]string{nil, {""}} {
				err := envAction(args, envOptions{})
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldEqual, "env needs the EJSON file to read, as in: ejsonkms env secrets.ejson")
			}
			So(fake.decryptCalls, ShouldBeEmpty)
		})

		Convey("returns a decryption failure and prints nothing", func() {
			fake.decryptErr = fmt.Errorf("secrets.ejson has %w", ejsonkms.ErrMissingPrivateKeyEnc)
			var err error
			out := capturer.CaptureStdout(func() { err = envAction([]string{"secrets.ejson"}, envOptions{awsRegion: "us-east-1"}) })
			So(errors.Is(err, ejsonkms.ErrMissingPrivateKeyEnc), ShouldBeTrue)
			So(out, ShouldBeEmpty)
		})
	})
}

func TestDescriptorNumber(t *testing.T) {
	Convey("descriptorNumber", t, func() {
		Convey("returns the descriptor a path stands for, however its slashes and . segments are written", func() {
			for path, want := range map[string]int{
				"/dev/stdin":        0,
				"/dev/stdout":       1,
				"/dev/stderr":       2,
				"/dev/fd/3":         3,
				"/proc/self/fd/12":  12,
				"/dev//fd/1":        1,
				"/dev/fd/./1":       1,
				"//dev/./stdout":    1,
				"/proc/self/fd/./0": 0,
			} {
				fd, ok := descriptorNumber(path)
				So(ok, ShouldBeTrue)
				So(fd, ShouldEqual, want)
			}
		})

		Convey("rejects other paths, including ones that reach a file through a descriptor's directory, and numbers no descriptor can have", func() {
			for _, path := range []string{
				"/dev/fd/3/secrets.ejson", "/proc/self/fd/3/secrets.ejson", "/dev/fd/3/../4", "/dev/fd/3/", "/dev/fd/3/.",
				"/dev/fd/", "/dev/fd/x", "/dev/fd/01", "/dev/fd/4294967297", "/dev/stdout/", "/dev/null", "dev/fd/1", "secrets.json",
			} {
				_, ok := descriptorNumber(path)
				So(ok, ShouldBeFalse)
				So(writesToDescriptor(path), ShouldBeFalse)
			}
		})
	})
}
