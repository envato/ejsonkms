package ejsonkms

import (
	"bytes"
	"encoding/json"
	"fmt"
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

// ejsonKmsFile - an ejson file
type ejsonKmsFile struct {
	PublicKey     string `json:"_public_key"`
	PrivateKeyEnc string `json:"_private_key_enc"`
}

func KeygenAction(args []string, kmsKeyID, awsRegion, outFile string) error {
	ejsonKmsKeys, err := Keygen(kmsKeyID, awsRegion)
	if err != nil {
		return err
	}

	ejsonKmsFile := ejsonKmsFile{
		PublicKey:     ejsonKmsKeys.PublicKey,
		PrivateKeyEnc: ejsonKmsKeys.PrivateKeyEnc,
	}

	ejsonFile, err := json.MarshalIndent(ejsonKmsFile, "", "  ")
	if err != nil {
		return err
	}

	fmt.Println("Private Key:", ejsonKmsKeys.PrivateKey)
	target := os.Stdout
	if outFile != "" {
		target, err = os.Create(outFile)
		if err != nil {
			return err
		}
		defer func() { _ = target.Close() }()
	} else {
		fmt.Println("EJSON File:")
	}

	_, err = target.Write(ejsonFile)
	if err != nil {
		return err
	}
	return nil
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
