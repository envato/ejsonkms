// Package ejsonkms decrypts EJSON files whose private key is stored in the
// file, encrypted with AWS KMS, and generates the keys for new ones. Because
// the private key can only be decrypted through KMS, IAM permissions on the
// KMS key control who can read the secrets.
package ejsonkms

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/Shopify/ejson"
)

// EjsonKmsKeys holds an EJSON keypair, with the private key both in plaintext
// and wrapped by KMS. Marshalled to JSON, it gives the key fields of an
// ejsonkms file: the public key and the wrapped private key, never the
// plaintext one.
type EjsonKmsKeys struct {
	PublicKey     string `json:"_public_key"`
	PrivateKeyEnc string `json:"_private_key_enc"`
	// PrivateKey is the plaintext private key.
	PrivateKey string `json:"-"`
}

// Keygen creates the keys for a new EJSON file: it generates an EJSON keypair
// and encrypts the private key with the KMS key kmsKeyID. Marshalling the
// result gives the new file's key fields, without the plaintext key. When
// awsRegion is empty, the region comes from the AWS environment variables and
// shared config. It returns an error if the keypair cannot be generated, the
// AWS config or credentials cannot be loaded, or KMS cannot encrypt the key.
func Keygen(kmsKeyID, awsRegion string) (EjsonKmsKeys, error) {
	var ejsonKmsKeys EjsonKmsKeys
	pub, priv, err := ejson.GenerateKeypair()
	if err != nil {
		return ejsonKmsKeys, err
	}

	privKeyEnc, err := encryptPrivateKeyWithKMS(priv, kmsKeyID, awsRegion)
	if err != nil {
		return ejsonKmsKeys, err
	}

	ejsonKmsKeys = EjsonKmsKeys{
		PublicKey:     pub,
		PrivateKeyEnc: privKeyEnc,
		PrivateKey:    priv,
	}

	return ejsonKmsKeys, nil
}

// Decrypt decrypts the EJSON file at ejsonFilePath and returns its JSON with
// every secret in plaintext. It decrypts the file's private key with KMS in
// awsRegion; an empty awsRegion means the region comes from the AWS
// environment variables and shared config. Every error names the file. For a
// file with no _private_key_enc field, the error wraps
// ErrMissingPrivateKeyEnc.
func Decrypt(ejsonFilePath, awsRegion string) ([]byte, error) {
	data, err := os.ReadFile(ejsonFilePath)
	if err != nil {
		// The error from os.ReadFile already names the file.
		return nil, err
	}
	decrypted, err := decryptData(data, awsRegion)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ejsonFilePath, err)
	}
	return decrypted, nil
}

// decryptData decrypts the contents of an EJSON file. Decrypt reads the file
// and adds its name to any error.
func decryptData(data []byte, awsRegion string) ([]byte, error) {
	privateKeyEnc, err := extractPrivateKeyEnc(data)
	if err != nil {
		return nil, err
	}

	kmsDecryptedPrivateKey, err := decryptPrivateKeyWithKMS(privateKeyEnc, awsRegion)
	if err != nil {
		return nil, err
	}

	var output bytes.Buffer
	if err := ejson.Decrypt(bytes.NewReader(data), &output, "", kmsDecryptedPrivateKey); err != nil {
		return nil, err
	}

	return output.Bytes(), nil
}

// ErrMissingPrivateKeyEnc is the error Decrypt wraps for an EJSON file with
// no _private_key_enc field. Without that field there is no KMS-encrypted
// private key to decrypt the file with.
var ErrMissingPrivateKeyEnc = errors.New("no _private_key_enc field")

// extractPrivateKeyEnc returns the _private_key_enc field of data, the
// contents of an EJSON file.
func extractPrivateKeyEnc(data []byte) (string, error) {
	var ejsonKmsKeys EjsonKmsKeys

	if err := json.Unmarshal(data, &ejsonKmsKeys); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return "", notEjsonError{err}
		}
		return "", fmt.Errorf("not valid JSON: %w", err)
	}

	if len(ejsonKmsKeys.PrivateKeyEnc) == 0 {
		return "", fmt.Errorf("%w, so it cannot be decrypted with KMS", ErrMissingPrivateKeyEnc)
	}

	return ejsonKmsKeys.PrivateKeyEnc, nil
}

// notEjsonError is the error for JSON that is valid but not shaped like an
// EJSON file. Its message leaves out the Go type names in the error it
// wraps.
type notEjsonError struct {
	err error
}

func (e notEjsonError) Error() string {
	return "not an EJSON file: it must be a JSON object whose _public_key and _private_key_enc fields are strings"
}

func (e notEjsonError) Unwrap() error {
	return e.err
}
