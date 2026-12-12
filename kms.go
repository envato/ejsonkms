package ejsonkms

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/processcreds"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// kmsAPI is the subset of the KMS client this package calls.
type kmsAPI interface {
	Encrypt(ctx context.Context, params *kms.EncryptInput, optFns ...func(*kms.Options)) (*kms.EncryptOutput, error)
	Decrypt(ctx context.Context, params *kms.DecryptInput, optFns ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// kmsClientFactory builds the KMS client every KMS call goes through.
var kmsClientFactory = newKmsClient

// credentialsTimeout is how long loading the AWS config and fetching
// credentials may take before a KMS call. It is longer than the AWS SDK's own
// limit on a credential_process helper, so a helper that waits for someone to
// approve a sign-in is stopped by the SDK rather than left running.
var credentialsTimeout = processcreds.DefaultTimeout + time.Minute

// kmsTimeout is how long each KMS request may take after credentials are
// fetched, so the command fails, rather than hangs, when a KMS endpoint stops
// responding.
var kmsTimeout = 30 * time.Second

// connectKMS returns a KMS client for awsRegion with its credentials already
// fetched, within credentialsTimeout, so the time they take does not count
// against the KMS request's kmsTimeout.
func connectKMS(awsRegion string) (kmsAPI, error) {
	ctx, cancel := context.WithTimeout(context.Background(), credentialsTimeout)
	defer cancel()
	client, err := kmsClientFactory(ctx, awsRegion)
	if err != nil {
		return nil, err
	}
	if err := fetchCredentials(ctx, client); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("unable to fetch AWS credentials: did not finish within %s: %w", plainDuration(credentialsTimeout), err)
		}
		return nil, fmt.Errorf("unable to fetch AWS credentials: %w", err)
	}
	return client, nil
}

// fetchCredentials fetches the credentials client's requests will use and
// keeps them in the client's credentials cache, so its next request doesn't
// fetch them again. It does nothing for a client that isn't a *kms.Client,
// such as a test stand-in, or that has no credentials.
func fetchCredentials(ctx context.Context, client kmsAPI) error {
	kmsClient, ok := client.(*kms.Client)
	if !ok {
		return nil
	}
	provider := kmsClient.Options().Credentials
	if provider == nil || aws.IsCredentialsProvider(provider, (*aws.AnonymousCredentials)(nil)) {
		return nil
	}
	_, err := provider.Retrieve(ctx)
	return err
}

// kmsCallError wraps err from a KMS request made with ctx, saying so when the
// request ran out of time.
func kmsCallError(ctx context.Context, action string, err error) error {
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("unable to %s private key: KMS did not respond within %s: %w", action, plainDuration(kmsTimeout), err)
	}
	return fmt.Errorf("unable to %s private key: %w", action, err)
}

// plainDuration returns d in words, as in "2 minutes" or "30 seconds", for an
// error message. A duration that isn't a whole number of seconds keeps Go's
// format, as in "20ms".
func plainDuration(d time.Duration) string {
	plural := func(n time.Duration, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	switch {
	case d > 0 && d%time.Minute == 0:
		return plural(d/time.Minute, "minute")
	case d > 0 && d%time.Second == 0:
		return plural(d/time.Second, "second")
	}
	return d.String()
}

func decryptPrivateKeyWithKMS(privateKeyEnc, awsRegion string) (key string, err error) {
	encryptedValue, err := base64.StdEncoding.DecodeString(privateKeyEnc)
	if err != nil {
		return "", fmt.Errorf("unable to decode encrypted private key: %w", err)
	}

	kmsSvc, err := connectKMS(awsRegion)
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), kmsTimeout)
	defer cancel()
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
	kmsSvc, err := connectKMS(awsRegion)
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), kmsTimeout)
	defer cancel()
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
