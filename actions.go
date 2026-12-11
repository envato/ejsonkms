package ejsonkms

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"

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

	decrypted, err := Decrypt(ejsonFilePath, awsRegion)
	if err != nil {
		return err
	}

	if outFile == "" {
		_, err = os.Stdout.Write(decrypted)
		return err
	}
	// A new file is created readable only by its owner (0600); an existing
	// file keeps its permissions.
	target, err := os.OpenFile(outFile, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = target.Write(decrypted)
	if cerr := target.Close(); err == nil {
		err = cerr
	}
	return err
}

func KeygenAction(args []string, kmsKeyID, awsRegion, outFile string, printPrivateKey, force bool) error {
	// Refuse an existing output file before calling KMS, so a refusal
	// generates no key. writeKeygenOutput also refuses a file created after
	// this check.
	if outFile != "" && !force {
		if _, err := os.Lstat(outFile); err == nil {
			return existingKeygenOutputError(outFile)
		}
	}

	ejsonKmsKeys, err := Keygen(kmsKeyID, awsRegion)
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
		err = writeKeygenOutput(outFile, ejsonFile, force)
	}
	if err != nil {
		return err
	}

	if printPrivateKey {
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

// existingKeygenOutputError returns the error for an outFile that keygen
// will not replace.
func existingKeygenOutputError(outFile string) error {
	return fmt.Errorf("%s already exists; replacing it deletes the secrets in it. Pass --force to replace it anyway.", outFile)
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

	privateKeyEnc, err := extractPrivateKeyEnc(data)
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
		return fmt.Errorf("could not parse decrypted JSON: %s", err)
	}

	envValues, err := ejson2env.ExtractEnv(secrets)
	if err != nil && !ejson2env.IsEnvError(err) {
		return fmt.Errorf("could not load environment from file: %s", err)
	}

	exportFunc(os.Stdout, envValues)
	return nil
}
