package ejsonkms

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	. "github.com/smartystreets/goconvey/convey"
)

func TestKMSPrivateKeyRoundTrip(t *testing.T) {
	Convey("With a mocked KMS client", t, func() {
		mock, restore := setupMockKMS()
		defer restore()

		Convey("encrypting then decrypting a private key returns the original", func() {
			enc, err := encryptPrivateKeyWithKMS("my-private-key", "alias/test", "us-east-1")
			So(err, ShouldBeNil)
			So(enc, ShouldEqual, base64.StdEncoding.EncodeToString([]byte("mock-kms-ciphertext:my-private-key")))
			So(len(mock.encryptCalls), ShouldEqual, 1)
			So(*mock.encryptCalls[0].KeyId, ShouldEqual, "alias/test")
			So(string(mock.encryptCalls[0].Plaintext), ShouldEqual, "my-private-key")

			dec, err := decryptPrivateKeyWithKMS(enc, "us-east-1")
			So(err, ShouldBeNil)
			So(dec, ShouldEqual, "my-private-key")
			So(len(mock.decryptCalls), ShouldEqual, 1)
			So(string(mock.decryptCalls[0].CiphertextBlob), ShouldEqual, "mock-kms-ciphertext:my-private-key")
			So(mock.regions, ShouldResemble, []string{"us-east-1", "us-east-1"})
		})

		Convey("a client construction failure is returned from encrypt", func() {
			mock.factoryErr = errors.New("no config")
			_, err := encryptPrivateKeyWithKMS("k", "alias/test", "us-east-1")
			So(err, ShouldEqual, mock.factoryErr)
			So(len(mock.encryptCalls), ShouldEqual, 0)
		})

		Convey("a client construction failure is returned from decrypt", func() {
			mock.factoryErr = errors.New("no config")
			_, err := decryptPrivateKeyWithKMS("YWJj", "us-east-1")
			So(err, ShouldEqual, mock.factoryErr)
			So(len(mock.decryptCalls), ShouldEqual, 0)
		})

		Convey("a KMS encrypt failure is reported", func() {
			mock.encryptErr = errors.New("boom")
			_, err := encryptPrivateKeyWithKMS("k", "alias/test", "us-east-1")
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "unable to encrypt private key: boom")
			So(errors.Is(err, mock.encryptErr), ShouldBeTrue)
		})

		Convey("a KMS decrypt failure is reported", func() {
			mock.decryptErr = errors.New("boom")
			_, err := decryptPrivateKeyWithKMS("YWJj", "us-east-1")
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "unable to decrypt private key: boom")
			So(errors.Is(err, mock.decryptErr), ShouldBeTrue)
		})

		Convey("every KMS call has a deadline", func() {
			enc, err := encryptPrivateKeyWithKMS("k", "alias/test", "us-east-1")
			So(err, ShouldBeNil)
			_, err = decryptPrivateKeyWithKMS(enc, "us-east-1")
			So(err, ShouldBeNil)
			So(mock.hadDeadline, ShouldResemble, []bool{true, true})
		})

		Convey("a KMS endpoint that never replies", func() {
			original := kmsTimeout
			kmsTimeout = 20 * time.Millisecond
			defer func() { kmsTimeout = original }()
			mock.hang = true

			Convey("fails encrypt once the timeout passes", func() {
				_, err := encryptPrivateKeyWithKMS("k", "alias/test", "us-east-1")
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldEqual, "unable to encrypt private key: KMS did not respond within 20ms: context deadline exceeded")
				So(errors.Is(err, context.DeadlineExceeded), ShouldBeTrue)
			})

			Convey("fails decrypt once the timeout passes", func() {
				_, err := decryptPrivateKeyWithKMS("YWJj", "us-east-1")
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldEqual, "unable to decrypt private key: KMS did not respond within 20ms: context deadline exceeded")
				So(errors.Is(err, context.DeadlineExceeded), ShouldBeTrue)
			})
		})

		Convey("time spent fetching credentials does not count against the KMS timeout", func() {
			original := kmsTimeout
			kmsTimeout = 20 * time.Millisecond
			defer func() { kmsTimeout = original }()
			mockFactory := kmsClientFactory
			kmsClientFactory = func(ctx context.Context, awsRegion string) (kmsAPI, error) {
				time.Sleep(50 * time.Millisecond)
				return mockFactory(ctx, awsRegion)
			}

			enc, err := encryptPrivateKeyWithKMS("k", "alias/test", "us-east-1")
			So(err, ShouldBeNil)
			_, err = decryptPrivateKeyWithKMS(enc, "us-east-1")
			So(err, ShouldBeNil)
		})

		Convey("invalid base64 ciphertext is rejected before calling KMS", func() {
			_, err := decryptPrivateKeyWithKMS("not base64!", "us-east-1")
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldContainSubstring, "unable to decode")
			var corrupt base64.CorruptInputError
			So(errors.As(err, &corrupt), ShouldBeTrue)
			So(len(mock.decryptCalls), ShouldEqual, 0)
		})
	})
}

func TestNewKmsClient(t *testing.T) {
	// newKmsClient sends no request, so these cases need neither a KMS
	// endpoint nor credentials. Clear the variables that set the region,
	// profile, endpoint and CA bundle, and point the SDK at shared config
	// files that do not exist, so the developer's own AWS setup does not
	// change the results.
	for _, name := range []string{
		"AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE",
		"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_KMS",
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_CA_BUNDLE",
	} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("AWS_CONFIG_FILE", missing)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", missing)

	options := func(t *testing.T, awsRegion string) kms.Options {
		t.Helper()
		client, err := newKmsClient(context.Background(), awsRegion)
		if err != nil {
			t.Fatalf("newKmsClient: %v", err)
		}
		return client.(*kms.Client).Options()
	}

	t.Run("uses the given region and no endpoint override", func(t *testing.T) {
		opts := options(t, "ap-southeast-2")
		if opts.Region != "ap-southeast-2" {
			t.Errorf("Region = %q, want ap-southeast-2", opts.Region)
		}
		if opts.BaseEndpoint != nil {
			t.Errorf("BaseEndpoint = %q, want nil", *opts.BaseEndpoint)
		}
	})

	t.Run("falls back to the environment region when none is given", func(t *testing.T) {
		t.Setenv("AWS_REGION", "eu-west-1")
		opts := options(t, "")
		if opts.Region != "eu-west-1" {
			t.Errorf("Region = %q, want eu-west-1", opts.Region)
		}
	})

	t.Run("prefers the given region over the environment", func(t *testing.T) {
		t.Setenv("AWS_REGION", "eu-west-1")
		opts := options(t, "us-east-1")
		if opts.Region != "us-east-1" {
			t.Errorf("Region = %q, want us-east-1", opts.Region)
		}
	})

	t.Run("AWS_ENDPOINT_URL_KMS overrides the endpoint", func(t *testing.T) {
		t.Setenv("AWS_ENDPOINT_URL_KMS", "http://awskms:8080")
		opts := options(t, "us-east-1")
		if opts.BaseEndpoint == nil || *opts.BaseEndpoint != "http://awskms:8080" {
			t.Errorf("BaseEndpoint = %v, want http://awskms:8080", opts.BaseEndpoint)
		}
	})
}

func TestConnectKMS(t *testing.T) {
	Convey("connectKMS with a real KMS client", t, func() {
		var retrieves int
		var retrieve func(context.Context) (aws.Credentials, error)
		original := kmsClientFactory
		defer func() { kmsClientFactory = original }()
		kmsClientFactory = func(_ context.Context, awsRegion string) (kmsAPI, error) {
			provider := aws.CredentialsProviderFunc(func(ctx context.Context) (aws.Credentials, error) {
				retrieves++
				return retrieve(ctx)
			})
			return kms.New(kms.Options{Region: awsRegion, Credentials: aws.NewCredentialsCache(provider)}), nil
		}

		Convey("fetches credentials into the client's cache, even when fetching takes longer than the KMS timeout", func() {
			originalKMS := kmsTimeout
			kmsTimeout = 20 * time.Millisecond
			defer func() { kmsTimeout = originalKMS }()
			retrieve = func(context.Context) (aws.Credentials, error) {
				time.Sleep(50 * time.Millisecond)
				return aws.Credentials{AccessKeyID: "id", SecretAccessKey: "secret"}, nil
			}

			client, err := connectKMS("us-east-1")
			So(err, ShouldBeNil)
			So(retrieves, ShouldEqual, 1)

			_, err = client.(*kms.Client).Options().Credentials.Retrieve(context.Background())
			So(err, ShouldBeNil)
			So(retrieves, ShouldEqual, 1)
		})

		Convey("reports a failure to fetch credentials", func() {
			failure := errors.New("no credentials")
			retrieve = func(context.Context) (aws.Credentials, error) { return aws.Credentials{}, failure }

			_, err := connectKMS("us-east-1")
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldStartWith, "unable to fetch AWS credentials: ")
			So(errors.Is(err, failure), ShouldBeTrue)
		})

		Convey("gives up once fetching credentials passes its own timeout", func() {
			originalCredentials := credentialsTimeout
			credentialsTimeout = 20 * time.Millisecond
			defer func() { credentialsTimeout = originalCredentials }()
			release := make(chan struct{})
			defer close(release)
			retrieve = func(context.Context) (aws.Credentials, error) {
				<-release
				return aws.Credentials{}, errors.New("released")
			}

			_, err := connectKMS("us-east-1")
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldStartWith, "unable to fetch AWS credentials: did not finish within 20ms: ")
			So(errors.Is(err, context.DeadlineExceeded), ShouldBeTrue)
		})
	})
}

func TestPlainDuration(t *testing.T) {
	Convey("plainDuration", t, func() {
		So(plainDuration(2*time.Minute), ShouldEqual, "2 minutes")
		So(plainDuration(time.Minute), ShouldEqual, "1 minute")
		So(plainDuration(30*time.Second), ShouldEqual, "30 seconds")
		So(plainDuration(90*time.Second), ShouldEqual, "90 seconds")
		So(plainDuration(20*time.Millisecond), ShouldEqual, "20ms")
	})
}
