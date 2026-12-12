package ejsonkms

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Shopify/ejson"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// mockWrappedKeypair generates an ejson keypair and wraps its private key
// the way the mock KMS does, so a file built from it decrypts while
// setupMockKMS is active. It returns the public key and the wrapped
// private key.
func mockWrappedKeypair(t *testing.T) (publicKey, privateKeyEnc string) {
	t.Helper()
	pub, priv, err := ejson.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	return pub, base64.StdEncoding.EncodeToString([]byte(priv))
}

// writeEjsonFile writes doc as JSON, unencrypted, to a new temporary
// directory and returns the file's path.
func writeEjsonFile(t *testing.T, doc map[string]any) string {
	t.Helper()
	contents, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal EJSON file: %v", err)
	}
	path := filepath.Join(t.TempDir(), "secrets.ejson")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatalf("write EJSON file: %v", err)
	}
	return path
}

// writeEncryptedEjsonFile writes an EJSON file holding the given keys and
// environment secrets to a new temporary directory, encrypts the secrets
// under publicKey, and returns the file's path.
func writeEncryptedEjsonFile(t *testing.T, publicKey, privateKeyEnc string, environment map[string]string) string {
	t.Helper()
	path := writeEjsonFile(t, map[string]any{
		"_public_key":      publicKey,
		"_private_key_enc": privateKeyEnc,
		"environment":      environment,
	})
	if _, err := ejson.EncryptFileInPlace(path); err != nil {
		t.Fatalf("encrypt EJSON file: %v", err)
	}
	return path
}

// requireLocalKMS skips the test unless AWS_ENDPOINT_URL_KMS is set, as it
// is in the compose tests service. Without it, the real KMS client would
// call AWS KMS with the developer's own credentials.
func requireLocalKMS(t *testing.T) {
	t.Helper()
	if os.Getenv("AWS_ENDPOINT_URL_KMS") == "" {
		t.Skip("needs a local KMS endpoint in AWS_ENDPOINT_URL_KMS; run the tests through docker compose")
	}
}

// mockKMSClient is an in-process stand-in for KMS. Encrypt returns the
// plaintext as the ciphertext and Decrypt returns the ciphertext as the
// plaintext, so the two round-trip. It records every call, the region each
// client was requested for, and whether each call's context had a deadline.
// With hang set, each call waits until its context ends, like an endpoint
// that never replies.
type mockKMSClient struct {
	regions      []string
	encryptCalls []*kms.EncryptInput
	decryptCalls []*kms.DecryptInput
	hadDeadline  []bool
	hang         bool
	factoryErr   error
	encryptErr   error
	decryptErr   error
}

// await records whether ctx has a deadline. With hang set, it then waits
// for ctx to end and returns ctx's error.
func (m *mockKMSClient) await(ctx context.Context) error {
	_, ok := ctx.Deadline()
	m.hadDeadline = append(m.hadDeadline, ok)
	if !m.hang {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (m *mockKMSClient) Encrypt(ctx context.Context, input *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	m.encryptCalls = append(m.encryptCalls, input)
	if err := m.await(ctx); err != nil {
		return nil, err
	}
	if m.encryptErr != nil {
		return nil, m.encryptErr
	}
	return &kms.EncryptOutput{
		CiphertextBlob: append([]byte(nil), input.Plaintext...),
		KeyId:          input.KeyId,
	}, nil
}

func (m *mockKMSClient) Decrypt(ctx context.Context, input *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	m.decryptCalls = append(m.decryptCalls, input)
	if err := m.await(ctx); err != nil {
		return nil, err
	}
	if m.decryptErr != nil {
		return nil, m.decryptErr
	}
	return &kms.DecryptOutput{
		Plaintext: append([]byte(nil), input.CiphertextBlob...),
	}, nil
}

// setupMockKMS routes every KMS call to the returned mock until restore is
// called. Defer restore so later tests use the real client.
func setupMockKMS() (mock *mockKMSClient, restore func()) {
	mock = &mockKMSClient{}
	original := kmsClientFactory
	kmsClientFactory = func(_ context.Context, awsRegion string) (kmsAPI, error) {
		mock.regions = append(mock.regions, awsRegion)
		if mock.factoryErr != nil {
			return nil, mock.factoryErr
		}
		return mock, nil
	}
	return mock, func() { kmsClientFactory = original }
}
