package ejsonkms

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Shopify/ejson"
	"github.com/Shopify/ejson2env/v2"
)

func EncryptAction(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("at least one file path must be given")
	}
	for _, filePath := range args {
		n, err := ejson.EncryptFileInPlace(filePath)
		if err != nil {
			return err
		}
		fmt.Printf("Wrote %d bytes to %s.\n", n, filePath)
	}
	return nil
}

func DecryptAction(args []string, awsRegion, outFile string) error {
	if len(args) != 1 {
		return fmt.Errorf("exactly one file path must be given")
	}
	ejsonFilePath := args[0]

	if outFile != "" && sameFile(ejsonFilePath, outFile) {
		return fmt.Errorf("%s is the file being decrypted; writing to it would replace the encrypted secrets with plaintext", outFile)
	}

	decrypted, err := Decrypt(ejsonFilePath, awsRegion)
	if err != nil {
		return err
	}

	if outFile == "" {
		_, err = os.Stdout.Write(decrypted)
		return err
	}
	return writeDecryptedOutput(outFile, decrypted)
}

// sameFile reports whether paths a and b both exist and name the same file,
// even when one is a link to it or the two paths are written differently,
// as with ./secrets.ejson and secrets.ejson.
func sameFile(a, b string) bool {
	aInfo, err := os.Stat(a)
	if err != nil {
		return false
	}
	bInfo, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(aInfo, bInfo)
}

// writeDecryptedOutput writes decrypted secrets to outFile so that only its
// owner can read them, whatever was at that path before. It writes a new
// 0600 file beside outFile and renames it into place, so the secrets never
// take on an existing file's permissions or follow a symlink planted at the
// path. A file descriptor path such as /dev/stdout, and any other path that
// exists but is not a regular file, such as a pipe, is written to directly:
// renaming over it would replace the descriptor, device or pipe itself
// instead of sending the output to it.
func writeDecryptedOutput(outFile string, decrypted []byte) error {
	if writesToDescriptor(outFile) || existsAndIsNotRegular(outFile) {
		target, err := os.OpenFile(outFile, os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			return err
		}
		_, err = target.Write(decrypted)
		if cerr := target.Close(); err == nil {
			err = cerr
		}
		return err
	}

	temp, err := os.CreateTemp(filepath.Dir(outFile), ".ejsonkms-decrypt-*")
	if err != nil {
		return err
	}
	_, err = temp.Write(decrypted)
	if cerr := temp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(temp.Name(), outFile)
	}
	if err != nil {
		_ = os.Remove(temp.Name())
	}
	return err
}

// KeygenOptions are the settings for KeygenAction, one field per keygen flag.
type KeygenOptions struct {
	// KMSKeyID is the KMS key that encrypts the new private key. Required.
	KMSKeyID string
	// AWSRegion is the region of the KMS key. When empty, the region comes
	// from the AWS environment variables and shared config.
	AWSRegion string
	// OutFile is the path to write the new EJSON file to. When empty, the
	// file is written to stdout.
	OutFile string
	// PrintPrivateKey also writes the plaintext private key to stderr, after
	// the EJSON file has been written.
	PrintPrivateKey bool
	// Force replaces OutFile if it already exists. Without it, an existing
	// OutFile is refused.
	Force bool
}

// KeygenAction runs the keygen command: it generates a keypair and writes a
// new EJSON file, holding the public key and the KMS-encrypted private key,
// to opts.OutFile or stdout. args are the command's positional arguments.
// Before calling KMS, it returns an error if args is not empty, if
// opts.KMSKeyID is empty, or if opts.Force is set without opts.OutFile.
func KeygenAction(args []string, opts KeygenOptions) error {
	if len(args) > 0 {
		return fmt.Errorf("keygen does not take a file name, but got %q; to write to a file, use -o <file>", args)
	}
	if opts.KMSKeyID == "" {
		return errors.New("a KMS key ID is required; pass it with --kms-key-id")
	}
	if opts.Force && opts.OutFile == "" {
		return errors.New("--force has no effect without -o")
	}

	outFile := opts.OutFile
	// Refuse an existing output file before calling KMS, so a refusal
	// generates no key. writeKeygenOutput also refuses a file created after
	// this check.
	if outFile != "" && !opts.Force {
		if _, err := os.Lstat(outFile); err == nil {
			return existingKeygenOutputError(outFile)
		}
	}

	ejsonKmsKeys, err := Keygen(opts.KMSKeyID, opts.AWSRegion)
	if err != nil {
		return err
	}

	ejsonFile, err := json.MarshalIndent(ejsonKmsKeys, "", "  ")
	if err != nil {
		return err
	}
	ejsonFile = append(ejsonFile, '\n')

	if outFile == "" {
		_, err = os.Stdout.Write(ejsonFile)
	} else {
		err = writeKeygenOutput(outFile, ejsonFile, opts.Force)
	}
	if err != nil {
		return err
	}

	if opts.PrintPrivateKey {
		fmt.Fprintln(os.Stderr, "Warning: anyone with this plaintext private key can decrypt the file without KMS. Store it in a secrets manager; never commit, log or share it.")
		fmt.Fprintln(os.Stderr, "Private Key:", ejsonKmsKeys.PrivateKey)
	}
	return nil
}

// writeKeygenOutput writes a new EJSON file's contents to outFile and
// returns any error from writing or closing it. Unless force is set, it
// refuses to replace an existing file, since the new file holds only the new
// keys and the secrets in the old one would be lost.
func writeKeygenOutput(outFile string, contents []byte, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	target, err := os.OpenFile(outFile, flags, 0o666)
	if errors.Is(err, fs.ErrExist) {
		return existingKeygenOutputError(outFile)
	}
	if err != nil {
		return err
	}
	_, err = target.Write(contents)
	if cerr := target.Close(); err == nil {
		err = cerr
	}
	return err
}

// writesToDescriptor reports whether path names one of the process's open
// file descriptors, such as /dev/stdout or /dev/fd/3, rather than a file on
// disk. Its target may be a regular file, as when stdout is redirected to one.
func writesToDescriptor(path string) bool {
	clean := filepath.Clean(path)
	switch {
	case clean == "/dev/stdout", clean == "/dev/stderr":
		return true
	case strings.HasPrefix(clean, "/dev/fd/"), strings.HasPrefix(clean, "/proc/self/fd/"):
		return true
	}
	return false
}

// existsAndIsNotRegular reports whether path exists and leads to something
// other than a regular file, such as a device or a pipe.
func existsAndIsNotRegular(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.Mode().IsRegular()
}

// ErrOutputExists is the error KeygenAction wraps when its output file
// already exists and Force is not set.
var ErrOutputExists = errors.New("output file already exists")

// existingKeygenOutputError returns the error for an outFile that keygen
// will not replace.
func existingKeygenOutputError(outFile string) error {
	return fmt.Errorf("%w: %s; replacing it deletes the secrets in it, so pass --force to replace it anyway", ErrOutputExists, outFile)
}

func EnvAction(ejsonFilePath, awsRegion string, quiet bool) error {
	exportFunc := ejson2env.ExportEnv
	if quiet {
		exportFunc = ejson2env.ExportQuiet
	}

	// Read file once
	data, err := os.ReadFile(ejsonFilePath)
	if err != nil {
		return err
	}

	privateKeyEnc, err := extractPrivateKeyEnc(ejsonFilePath, data)
	if err != nil {
		return err
	}

	kmsDecryptedPrivateKey, err := decryptPrivateKeyWithKMS(privateKeyEnc, awsRegion)
	if err != nil {
		return err
	}

	// Decrypt using the already-read data
	var decrypted bytes.Buffer
	if err := ejson.Decrypt(bytes.NewReader(data), &decrypted, "", kmsDecryptedPrivateKey); err != nil {
		return err
	}

	// Parse decrypted JSON and extract env values
	var secrets map[string]interface{}
	if err := json.Unmarshal(decrypted.Bytes(), &secrets); err != nil {
		return fmt.Errorf("could not parse decrypted JSON: %w", err)
	}

	envValues, err := ejson2env.ExtractEnv(secrets)
	if err != nil && !ejson2env.IsEnvError(err) {
		return fmt.Errorf("could not load environment from file: %w", err)
	}

	exportFunc(os.Stdout, envValues)
	return nil
}
