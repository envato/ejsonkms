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

// exitOnFailure exits with status 1 when err is not nil, after printing
// "<what> failed: <err>" to stderr.
func exitOnFailure(what string, err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, what+" failed:", err)
		os.Exit(1)
	}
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
		fmt.Fprintln(os.Stderr, "Error:", err)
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
				exitOnFailure("Encryption", encryptAction(c.Args()))
			},
		},
		{
			Name:  "decrypt",
			Usage: "decrypt an EJSON file",
			Flags: []cli.Flag{
				cli.StringFlag{
					Name:  "o",
					Usage: "write the decrypted file to this path, rather than stdout",
				},
				cli.BoolFlag{
					Name:  "private",
					Usage: "keep the -o file private: on Unix-like systems, create it readable only by you, and refuse a symlink, named pipe, hard-linked file, another user's file, or a file others can access",
				},
				cli.StringFlag{
					Name:   "aws-region",
					Usage:  "AWS region of the KMS key",
					EnvVar: "AWS_REGION,AWS_DEFAULT_REGION",
				},
			},
			Action: func(c *cli.Context) {
				err := decryptCommand(c.Args(), decryptOptions{
					awsRegion: c.String("aws-region"),
					outFile:   c.String("o"),
					private:   c.Bool("private"),
				})
				exitOnFailure("Decryption", err)
			},
		},
		{
			Name:  "keygen",
			Usage: "generate a new EJSON keypair",
			Flags: []cli.Flag{
				cli.StringFlag{
					Name:  "kms-key-id",
					Usage: "the KMS key to encrypt the private key with: its ID, ARN or alias",
				},
				cli.StringFlag{
					Name:   "aws-region",
					Usage:  "AWS region of the KMS key",
					EnvVar: "AWS_REGION,AWS_DEFAULT_REGION",
				},
				cli.StringFlag{
					Name:  "o",
					Usage: "write the new EJSON file to this path, rather than stdout",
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
				exitOnFailure("Key generation", err)
			},
		},
		{
			Name:  "env",
			Usage: "print shell export statements",
			Flags: []cli.Flag{
				cli.BoolFlag{
					Name:  "quiet, q",
					Usage: "print name=value lines, without the export keyword",
				},
				cli.StringFlag{
					Name:   "aws-region",
					Usage:  "AWS region of the KMS key",
					EnvVar: "AWS_REGION,AWS_DEFAULT_REGION",
				},
			},
			Action: func(c *cli.Context) {
				err := envCommand(c.Args(), envOptions{
					awsRegion: c.String("aws-region"),
					quiet:     c.Bool("quiet"),
				})
				exitOnFailure("Environment export", err)
			},
		},
	}
	return app
}
