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

func TestKeygenFlags(t *testing.T) {
	for _, name := range []string{"AWS_REGION", "AWS_DEFAULT_REGION"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}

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
