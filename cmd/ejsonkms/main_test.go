package main

import (
	"os"
	"reflect"
	"testing"
)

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
