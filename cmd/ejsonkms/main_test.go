package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Shopify/ejson"
)

// runMainEnv is the environment variable that makes the test binary run as
// the ejsonkms command; see TestMain.
const runMainEnv = "EJSONKMS_TEST_RUN_MAIN"

// runMain runs the ejsonkms command with args in a new process, where every
// library call that reaches KMS fails, and returns its output and exit code.
func runMain(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		code = exitErr.ExitCode()
	case err != nil:
		t.Fatalf("run ejsonkms: %v", err)
	}
	return out.String(), errOut.String(), code
}

func TestExitStatus(t *testing.T) {
	ejsonFile := filepath.Join(t.TempDir(), "secrets.ejson")
	if err := os.WriteFile(ejsonFile, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("exits 0 when the command succeeds", func(t *testing.T) {
		stdout, _, code := runMain(t, "--version")
		if code != 0 || !strings.Contains(stdout, "ejsonkms version") {
			t.Errorf("exit code %d, stdout %q; want 0 and the version", code, stdout)
		}
	})

	t.Run("exits 0 when a command that needs no KMS succeeds", func(t *testing.T) {
		pub, _, err := ejson.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		plain := filepath.Join(t.TempDir(), "secrets.ejson")
		if err := os.WriteFile(plain, []byte(`{"_public_key":"`+pub+`","environment":{"my_secret":"secret123"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := runMain(t, "encrypt", plain)
		if code != 0 || !strings.HasPrefix(stdout, "Wrote ") {
			t.Errorf("exit code %d, stdout %q, stderr %q; want 0 and Wrote", code, stdout, stderr)
		}
	})

	t.Run("exits 1 with an Error: message for an unknown flag", func(t *testing.T) {
		_, stderr, code := runMain(t, "decrypt", "--bogus", ejsonFile)
		if code != 1 || !strings.HasPrefix(stderr, "Error: ") {
			t.Errorf("exit code %d, stderr %q; want 1 and stderr starting with Error:", code, stderr)
		}
	})

	for _, c := range []struct {
		name    string
		args    []string
		message string
	}{
		{"env", []string{"env", ejsonFile}, "Environment export failed: "},
		{"decrypt", []string{"decrypt", ejsonFile}, "Decryption failed: "},
		{"keygen", []string{"keygen", "--kms-key-id", "alias/test"}, "Key generation failed: "},
		{"encrypt", []string{"encrypt", filepath.Join(t.TempDir(), "missing.ejson")}, "Encryption failed: "},
	} {
		t.Run(c.name+" exits 1 with nothing on stdout when it fails", func(t *testing.T) {
			stdout, stderr, code := runMain(t, c.args...)
			if code != 1 {
				t.Errorf("exit code %d, want 1", code)
			}
			if stdout != "" {
				t.Errorf("stdout %q, want nothing", stdout)
			}
			if !strings.Contains(stderr, c.message) {
				t.Errorf("stderr %q, want it to contain %q", stderr, c.message)
			}
		})
	}
}

// runKeygen runs the app's keygen command with args and returns the
// arguments and options it passed to keygenCommand.
func runKeygen(t *testing.T, args ...string) ([]string, keygenOptions) {
	t.Helper()
	var gotArgs []string
	var gotOpts keygenOptions
	original := keygenCommand
	keygenCommand = func(args []string, opts keygenOptions) error {
		gotArgs, gotOpts = args, opts
		return nil
	}
	defer func() { keygenCommand = original }()

	if err := newApp().Run(append([]string{"ejsonkms", "keygen"}, args...)); err != nil {
		t.Fatalf("Run: %v", err)
	}
	return gotArgs, gotOpts
}

// runDecrypt runs the app's decrypt command with args and returns the
// arguments and options it passed to decryptCommand.
func runDecrypt(t *testing.T, args ...string) ([]string, decryptOptions) {
	t.Helper()
	var gotArgs []string
	var gotOpts decryptOptions
	original := decryptCommand
	decryptCommand = func(args []string, opts decryptOptions) error {
		gotArgs, gotOpts = args, opts
		return nil
	}
	defer func() { decryptCommand = original }()

	if err := newApp().Run(append([]string{"ejsonkms", "decrypt"}, args...)); err != nil {
		t.Fatalf("Run: %v", err)
	}
	return gotArgs, gotOpts
}

// runEnv runs the app's env command with args and returns the arguments and
// options it passed to envCommand.
func runEnv(t *testing.T, args ...string) ([]string, envOptions) {
	t.Helper()
	var gotArgs []string
	var gotOpts envOptions
	original := envCommand
	envCommand = func(args []string, opts envOptions) error {
		gotArgs, gotOpts = args, opts
		return nil
	}
	defer func() { envCommand = original }()

	if err := newApp().Run(append([]string{"ejsonkms", "env"}, args...)); err != nil {
		t.Fatalf("Run: %v", err)
	}
	return gotArgs, gotOpts
}

// clearRegionEnv unsets the variables the --aws-region flags fall back to,
// for the rest of the test.
func clearRegionEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"AWS_REGION", "AWS_DEFAULT_REGION"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
}

func TestDecryptFlags(t *testing.T) {
	clearRegionEnv(t)

	t.Run("each flag sets its own option", func(t *testing.T) {
		args, opts := runDecrypt(t, "--aws-region", "ap-southeast-2", "-o", "secrets.json", "secrets.ejson")
		want := decryptOptions{awsRegion: "ap-southeast-2", outFile: "secrets.json"}
		if opts != want {
			t.Errorf("options = %+v, want %+v", opts, want)
		}
		if !reflect.DeepEqual(args, []string{"secrets.ejson"}) {
			t.Errorf("args = %q, want [secrets.ejson]", args)
		}
	})

	t.Run("--private sets private", func(t *testing.T) {
		_, opts := runDecrypt(t, "-o", "secrets.json", "--private", "secrets.ejson")
		want := decryptOptions{outFile: "secrets.json", private: true}
		if opts != want {
			t.Errorf("options = %+v, want %+v", opts, want)
		}
	})

	t.Run("the region falls back to AWS_REGION and the output stays on stdout", func(t *testing.T) {
		t.Setenv("AWS_REGION", "eu-west-1")
		_, opts := runDecrypt(t, "secrets.ejson")
		want := decryptOptions{awsRegion: "eu-west-1"}
		if opts != want {
			t.Errorf("options = %+v, want %+v", opts, want)
		}
	})

	t.Run("the region falls back to AWS_DEFAULT_REGION, with AWS_REGION taking precedence", func(t *testing.T) {
		t.Setenv("AWS_DEFAULT_REGION", "ap-northeast-1")
		if _, opts := runDecrypt(t, "secrets.ejson"); opts.awsRegion != "ap-northeast-1" {
			t.Errorf("awsRegion = %q, want ap-northeast-1", opts.awsRegion)
		}
		t.Setenv("AWS_REGION", "eu-west-1")
		if _, opts := runDecrypt(t, "secrets.ejson"); opts.awsRegion != "eu-west-1" {
			t.Errorf("awsRegion = %q, want eu-west-1", opts.awsRegion)
		}
	})
}

func TestEnvFlags(t *testing.T) {
	clearRegionEnv(t)

	t.Run("each flag sets its own option", func(t *testing.T) {
		args, opts := runEnv(t, "--aws-region", "ap-southeast-2", "-q", "secrets.ejson")
		want := envOptions{awsRegion: "ap-southeast-2", quiet: true}
		if opts != want {
			t.Errorf("options = %+v, want %+v", opts, want)
		}
		if !reflect.DeepEqual(args, []string{"secrets.ejson"}) {
			t.Errorf("args = %q, want [secrets.ejson]", args)
		}
	})

	t.Run("--quiet sets quiet, as -q does", func(t *testing.T) {
		if _, opts := runEnv(t, "--quiet", "secrets.ejson"); !opts.quiet {
			t.Errorf("quiet = false, want true")
		}
	})

	t.Run("quiet is off without -q and the region falls back to AWS_REGION", func(t *testing.T) {
		t.Setenv("AWS_REGION", "eu-west-1")
		_, opts := runEnv(t, "secrets.ejson")
		want := envOptions{awsRegion: "eu-west-1"}
		if opts != want {
			t.Errorf("options = %+v, want %+v", opts, want)
		}
	})
}

func TestKeygenFlags(t *testing.T) {
	clearRegionEnv(t)

	t.Run("each flag sets its own option", func(t *testing.T) {
		_, opts := runKeygen(t, "--kms-key-id", "alias/test", "--aws-region", "ap-southeast-2", "-o", "secrets.ejson", "--print-private-key")
		want := keygenOptions{
			kmsKeyID:        "alias/test",
			awsRegion:       "ap-southeast-2",
			outFile:         "secrets.ejson",
			printPrivateKey: true,
		}
		if opts != want {
			t.Errorf("options = %+v, want %+v", opts, want)
		}
	})

	t.Run("--force sets force and not printPrivateKey", func(t *testing.T) {
		_, opts := runKeygen(t, "--kms-key-id", "alias/test", "-o", "secrets.ejson", "--force")
		if !opts.force || opts.printPrivateKey {
			t.Errorf("force = %v, printPrivateKey = %v; want true, false", opts.force, opts.printPrivateKey)
		}
	})

	t.Run("the region falls back to AWS_REGION", func(t *testing.T) {
		t.Setenv("AWS_REGION", "eu-west-1")
		_, opts := runKeygen(t, "--kms-key-id", "alias/test")
		if opts.awsRegion != "eu-west-1" {
			t.Errorf("awsRegion = %q, want eu-west-1", opts.awsRegion)
		}
	})

	t.Run("positional arguments reach the action", func(t *testing.T) {
		args, _ := runKeygen(t, "--kms-key-id", "alias/test", "secrets.ejson")
		if !reflect.DeepEqual(args, []string{"secrets.ejson"}) {
			t.Errorf("args = %q, want [secrets.ejson]", args)
		}
	})
}
