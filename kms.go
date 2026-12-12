package ejsonkms

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// kmsAPI is the subset of the KMS client this package calls.
type kmsAPI interface {
	Encrypt(ctx context.Context, params *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error)
	Decrypt(ctx context.Context, params *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// kmsClientFactory builds the KMS client every KMS call goes through. Tests
// swap in a mock with setupMockKMS, so they run without a KMS endpoint.
var kmsClientFactory = newKmsClient

// kmsTimeout is how long each KMS call may take, including any credential
// lookup it starts. An endpoint that stops responding then fails the command
// instead of hanging it. Tests shorten it.
var kmsTimeout = 30 * time.Second

// kmsCallError wraps err from a KMS call made with ctx. When ctx's deadline
// has passed, it says the call ran out of time and that the time includes
// fetching AWS credentials, because the slow part may have been KMS or the
// credentials.
func kmsCallError(ctx context.Context, action string, err error) error {
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("unable to %s private key: KMS call, including fetching AWS credentials, did not finish within %s: %w", action, kmsTimeout, err)
	}
	return fmt.Errorf("unable to %s private key: %w", action, err)
}

func decryptPrivateKeyWithKMS(privateKeyEnc, awsRegion string) (key string, err error) {
	encryptedValue, err := base64.StdEncoding.DecodeString(privateKeyEnc)
	if err != nil {
		return "", fmt.Errorf("unable to decode encrypted private key: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), kmsTimeout)
	defer cancel()
	kmsSvc, err := kmsClientFactory(ctx, awsRegion)
	if err != nil {
		return "", err
	}

	params := &kms.DecryptInput{
		CiphertextBlob: encryptedValue,
	}
	resp, err := kmsSvc.Decrypt(ctx, params)
	if err != nil {
		return "", kmsCallError(ctx, "decrypt", err)
	}
	return string(resp.Plaintext), nil
}

func encryptPrivateKeyWithKMS(privateKey, kmsKeyID, awsRegion string) (key string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), kmsTimeout)
	defer cancel()
	kmsSvc, err := kmsClientFactory(ctx, awsRegion)
	if err != nil {
		return "", err
	}

	params := &kms.EncryptInput{
		KeyId:     &kmsKeyID,
		Plaintext: []byte(privateKey),
	}
	resp, err := kmsSvc.Encrypt(ctx, params)
	if err != nil {
		return "", kmsCallError(ctx, "encrypt", err)
	}

	encodedPrivKey := base64.StdEncoding.EncodeToString(resp.CiphertextBlob)
	return encodedPrivKey, nil
}

func newKmsClient(ctx context.Context, awsRegion string) (kmsAPI, error) {
	// The SDK treats an empty region as unset, so the environment and shared
	// config still apply when awsRegion is "".
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(awsRegion))
	if err != nil {
		return nil, fmt.Errorf("unable to load AWS config: %w", err)
	}

	return kms.NewFromConfig(cfg), nil
}
