// Command ejsonkms manages EJSON files whose private key is encrypted with
// AWS KMS: it generates the keys for a new file, encrypts its secrets,
// decrypts it, and prints its environment secrets as shell variables.
package main

import (
	"fmt"
	"os"

	"github.com/urfave/cli"
)

// version is the release version, which goreleaser sets at build time with
// its default -X main.version linker flag. Other builds report "dev".
var version = "dev"

// fail prints the error message to stderr, then ends execution.
func fail(err error) {
	fmt.Fprintf(os.Stderr, "error: %s\n", err)
	os.Exit(1)
}

// decryptCommand, keygenCommand and envCommand run the decrypt, keygen and env
// commands once their flags are parsed. They are variables so that tests can
// check which flag sets which option.
var (
	decryptCommand = decryptAction
	keygenCommand  = keygenAction
	envCommand     = envAction
)

func main() {
	if err := newApp().Run(os.Args); err != nil {
		fmt.Fprintln(os.Stderr, "Unexpected failure:", err)
		os.Exit(1)
	}
}

// newApp builds the ejsonkms command-line app: its commands, their flags,
// and the actions they call.
func newApp() *cli.App {
	app := cli.NewApp()
	app.Usage = "manage encrypted secrets using EJSON & AWS KMS"
	app.Version = version
	app.Author = "Steve Hodgkiss"
	app.Email = "steve@envato.com"
	app.Commands = []cli.Command{
		{
			Name:  "encrypt",
			Usage: "(re-)encrypt one or more EJSON files",
			Action: func(c *cli.Context) {
				if err := encryptAction(c.Args()); err != nil {
					fmt.Fprintln(os.Stderr, "Encryption failed:", err)
					os.Exit(1)
				}
			},
		},
		{
			Name:  "decrypt",
			Usage: "decrypt an EJSON file",
			Flags: []cli.Flag{
				cli.StringFlag{
					Name:  "o",
					Usage: "print output to the provided file, rather than stdout",
				},
				cli.BoolFlag{
					Name:  "private",
					Usage: "keep the -o file private: on Unix-like systems, create it readable only by its owner, and refuse a symlink, named pipe, another user's file, or a file others can access",
				},
				cli.StringFlag{
					Name:   "aws-region",
					Usage:  "AWS Region",
					EnvVar: "AWS_REGION,AWS_DEFAULT_REGION",
				},
			},
			Action: func(c *cli.Context) {
				err := decryptCommand(c.Args(), decryptOptions{
					awsRegion: c.String("aws-region"),
					outFile:   c.String("o"),
					private:   c.Bool("private"),
				})
				if err != nil {
					fmt.Fprintln(os.Stderr, "Decryption failed:", err)
					os.Exit(1)
				}
			},
		},
		{
			Name:  "keygen",
			Usage: "generate a new EJSON keypair",
			Flags: []cli.Flag{
				cli.StringFlag{
					Name:  "kms-key-id",
					Usage: "KMS Key ID to encrypt the private key with",
				},
				cli.StringFlag{
					Name:   "aws-region",
					Usage:  "AWS Region",
					EnvVar: "AWS_REGION,AWS_DEFAULT_REGION",
				},
				cli.StringFlag{
					Name:  "o",
					Usage: "write EJSON file to a file rather than stdout",
				},
				cli.BoolFlag{
					Name:  "print-private-key",
					Usage: "also print the plaintext private key to stderr; anyone with it can decrypt the file without KMS",
				},
				cli.BoolFlag{
					Name:  "force",
					Usage: "replace the -o file if it exists, deleting the secrets in it",
				},
			},
			Action: func(c *cli.Context) {
				err := keygenCommand(c.Args(), keygenOptions{
					kmsKeyID:        c.String("kms-key-id"),
					awsRegion:       c.String("aws-region"),
					outFile:         c.String("o"),
					printPrivateKey: c.Bool("print-private-key"),
					force:           c.Bool("force"),
				})
				if err != nil {
					fmt.Fprintln(os.Stderr, "Key generation failed:", err)
					os.Exit(1)
				}
			},
		},
		{
			Name:  "env",
			Usage: "print shell export statements",
			Flags: []cli.Flag{
				cli.BoolFlag{
					Name:  "quiet, q",
					Usage: "Suppress export statement",
				},
				cli.StringFlag{
					Name:   "aws-region",
					Usage:  "AWS Region",
					EnvVar: "AWS_REGION,AWS_DEFAULT_REGION",
				},
			},
			Action: func(c *cli.Context) {
				err := envCommand(c.Args(), envOptions{
					awsRegion: c.String("aws-region"),
					quiet:     c.Bool("quiet"),
				})
				if err != nil {
					fail(err)
				}
			},
		},
	}
	return app
}
