package main

import (
	"os"
	"reflect"
	"testing"

	"github.com/envato/ejsonkms"
)

// runKeygen runs the app's keygen command with args and returns the
// arguments and options it passed to keygenAction.
func runKeygen(t *testing.T, args ...string) ([]string, ejsonkms.KeygenOptions) {
	t.Helper()
	var gotArgs []string
	var gotOpts ejsonkms.KeygenOptions
	original := keygenAction
	keygenAction = func(args []string, opts ejsonkms.KeygenOptions) error {
		gotArgs, gotOpts = args, opts
		return nil
	}
	defer func() { keygenAction = original }()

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
		want := ejsonkms.KeygenOptions{
			KMSKeyID:        "alias/test",
			AWSRegion:       "ap-southeast-2",
			OutFile:         "secrets.ejson",
			PrintPrivateKey: true,
		}
		if opts != want {
			t.Errorf("options = %+v, want %+v", opts, want)
		}
	})

	t.Run("--force sets Force and not PrintPrivateKey", func(t *testing.T) {
		_, opts := runKeygen(t, "--kms-key-id", "alias/test", "-o", "secrets.ejson", "--force")
		if !opts.Force || opts.PrintPrivateKey {
			t.Errorf("Force = %v, PrintPrivateKey = %v; want true, false", opts.Force, opts.PrintPrivateKey)
		}
	})

	t.Run("the region falls back to AWS_REGION", func(t *testing.T) {
		t.Setenv("AWS_REGION", "eu-west-1")
		_, opts := runKeygen(t, "--kms-key-id", "alias/test")
		if opts.AWSRegion != "eu-west-1" {
			t.Errorf("AWSRegion = %q, want eu-west-1", opts.AWSRegion)
		}
	})

	t.Run("positional arguments reach the action", func(t *testing.T) {
		args, _ := runKeygen(t, "--kms-key-id", "alias/test", "secrets.ejson")
		if !reflect.DeepEqual(args, []string{"secrets.ejson"}) {
			t.Errorf("args = %q, want [secrets.ejson]", args)
		}
	})
}
