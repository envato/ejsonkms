package ejsonkms

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Shopify/ejson"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// TestMain makes the KMS client fail in any test that has not replaced it
// with setupMockKMS or useLocalKMS, so no test calls AWS with the developer's
// credentials.
func TestMain(m *testing.M) {
	kmsClientFactory = func(context.Context, string) (kmsAPI, error) {
		return nil, errors.New("test reached the real KMS client; use setupMockKMS or useLocalKMS")
	}
	os.Exit(m.Run())
}

// mockCiphertextPrefix marks ciphertext produced by the mock KMS, so that
// ciphertext never equals the plaintext it encrypts.
const mockCiphertextPrefix = "mock-kms-ciphertext:"

// mockEncrypt returns the ciphertext the mock KMS gives for plaintext.
func mockEncrypt(plaintext []byte) []byte {
	return append([]byte(mockCiphertextPrefix), plaintext...)
}

// mockWrappedKeypair generates an EJSON keypair and encrypts its private
// key the way the mock KMS does, so a file built from it decrypts while
// setupMockKMS is active.
func mockWrappedKeypair(t *testing.T) (publicKey, privateKeyEnc string) {
	t.Helper()
	pub, priv, err := ejson.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	return pub, base64.StdEncoding.EncodeToString(mockEncrypt([]byte(priv)))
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

// useLocalKMS sends every KMS call in the test to the local KMS container
// at EJSONKMS_TEST_KMS_ENDPOINT. It uses a real AWS SDK client with that
// fixed endpoint and dummy credentials, so the developer's own AWS
// configuration is never used. If the variable is not set, it skips the
// test, or fails it when CI is "true", as GitHub Actions sets it.
func useLocalKMS(t *testing.T) {
	t.Helper()
	endpoint := os.Getenv("EJSONKMS_TEST_KMS_ENDPOINT")
	if endpoint == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("EJSONKMS_TEST_KMS_ENDPOINT is not set; CI must run the tests through docker compose")
		}
		t.Skip("needs the local KMS container; run the tests through docker compose")
	}
	original := kmsClientFactory
	kmsClientFactory = func(_ context.Context, awsRegion string) (kmsAPI, error) {
		return kms.New(kms.Options{
			Region:       awsRegion,
			BaseEndpoint: aws.String(endpoint),
			Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "local", SecretAccessKey: "local"}, nil
			}),
		}), nil
	}
	t.Cleanup(func() { kmsClientFactory = original })
}

// mockKMSClient is an in-process stand-in for KMS. Encrypt adds
// mockCiphertextPrefix to the plaintext. Decrypt removes it, and rejects any
// ciphertext without it. It records every call, the region each client was
// requested for, and whether each call's context had a deadline. A call whose
// context has already ended fails, as with a real client. With hang set, each
// call waits until its context ends, like an endpoint that never replies.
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
	if err := ctx.Err(); err != nil {
		return err
	}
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
		CiphertextBlob: mockEncrypt(input.Plaintext),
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
	plaintext, ok := bytes.CutPrefix(input.CiphertextBlob, []byte(mockCiphertextPrefix))
	if !ok {
		return nil, errors.New("mock KMS: ciphertext was not produced by mock KMS")
	}
	return &kms.DecryptOutput{Plaintext: append([]byte(nil), plaintext...)}, nil
}

// setupMockKMS routes every KMS call to the returned mock until restore is
// called. Defer restore to put back the factory TestMain installed, which
// fails any test that reaches the real KMS client.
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
