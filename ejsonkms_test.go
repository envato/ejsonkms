package ejsonkms

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	. "github.com/smartystreets/goconvey/convey"
)

// localKMSKeyID is the key that local_kms/seed.yaml creates in the compose
// awskms container.
const localKMSKeyID = "bc436485-5092-42b8-92a3-0aa8b93536dc"

var hexKey = regexp.MustCompile(`\A[0-9a-f]{64}\z`)

func TestKeygen(t *testing.T) {
	Convey("Keygen with a mocked KMS client", t, func() {
		mock, restore := setupMockKMS()
		defer restore()

		keys, err := Keygen("alias/test", "us-east-1")
		So(err, ShouldBeNil)

		Convey("returns a distinct hex public and private key", func() {
			So(hexKey.MatchString(keys.PublicKey), ShouldBeTrue)
			So(hexKey.MatchString(keys.PrivateKey), ShouldBeTrue)
			So(keys.PublicKey, ShouldNotEqual, keys.PrivateKey)
		})

		Convey("wraps the private key with the given KMS key, in the given region", func() {
			So(len(mock.encryptCalls), ShouldEqual, 1)
			So(mock.regions, ShouldResemble, []string{"us-east-1"})
			So(*mock.encryptCalls[0].KeyId, ShouldEqual, "alias/test")
			So(string(mock.encryptCalls[0].Plaintext), ShouldEqual, keys.PrivateKey)
			So(keys.PrivateKeyEnc, ShouldEqual, base64.StdEncoding.EncodeToString(mockEncrypt([]byte(keys.PrivateKey))))
			So(keys.PrivateKeyEnc, ShouldNotEqual, base64.StdEncoding.EncodeToString([]byte(keys.PrivateKey)))
		})

		Convey("marshals to the file's key fields, without the plaintext private key", func() {
			marshalled, err := json.Marshal(keys)
			So(err, ShouldBeNil)
			So(string(marshalled), ShouldNotContainSubstring, keys.PrivateKey)

			var fields map[string]string
			So(json.Unmarshal(marshalled, &fields), ShouldBeNil)
			So(fields, ShouldResemble, map[string]string{
				"_public_key":      keys.PublicKey,
				"_private_key_enc": keys.PrivateKeyEnc,
			})
		})
	})
}

func TestDecrypt(t *testing.T) {
	Convey("Decrypt with a mocked KMS client", t, func() {
		mock, restore := setupMockKMS()
		defer restore()

		pub, privEnc := mockWrappedKeypair(t)
		path := writeEncryptedEjsonFile(t, pub, privEnc, map[string]string{"my_secret": "secret123"})

		decrypted, err := Decrypt(path, "us-east-1")

		Convey("should return decrypted values", func() {
			So(err, ShouldBeNil)
			So(string(decrypted), ShouldContainSubstring, `"my_secret":"secret123"`)
		})

		Convey("unwraps the private key through KMS in the given region", func() {
			So(len(mock.decryptCalls), ShouldEqual, 1)
			So(mock.regions, ShouldResemble, []string{"us-east-1"})
		})
	})
}

func TestDecryptWithoutPrivateKey(t *testing.T) {
	Convey("Decrypt with no private key", t, func() {
		mock, restore := setupMockKMS()
		defer restore()

		_, err := Decrypt("testdata/test_no_private_key.ejson", "us-east-1")
		Convey("should fail before calling KMS", func() {
			So(len(mock.decryptCalls), ShouldEqual, 0)
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldEqual, "testdata/test_no_private_key.ejson: no _private_key_enc field, so it cannot be decrypted with KMS")
			So(errors.Is(err, ErrMissingPrivateKeyEnc), ShouldBeTrue)
		})
	})
}

func TestDecryptFailures(t *testing.T) {
	Convey("Decrypt with a mocked KMS client", t, func() {
		mock, restore := setupMockKMS()
		defer restore()

		Convey("returns the error for a file it cannot read, before calling KMS", func() {
			_, err := Decrypt(filepath.Join(t.TempDir(), "missing.ejson"), "us-east-1")
			So(errors.Is(err, fs.ErrNotExist), ShouldBeTrue)
			So(mock.decryptCalls, ShouldBeEmpty)
		})

		Convey("returns the error for a file that is not JSON, before calling KMS", func() {
			path := filepath.Join(t.TempDir(), "secrets.ejson")
			So(os.WriteFile(path, []byte("not json"), 0o600), ShouldBeNil)
			_, err := Decrypt(path, "us-east-1")
			So(err.Error(), ShouldStartWith, path+": not valid JSON: ")
			var syntaxErr *json.SyntaxError
			So(errors.As(err, &syntaxErr), ShouldBeTrue)
			So(mock.decryptCalls, ShouldBeEmpty)
		})

		Convey("says a file of valid JSON in the wrong shape is not an EJSON file, before calling KMS", func() {
			for _, contents := range []string{`[]`, `{"_private_key_enc": 5}`} {
				path := filepath.Join(t.TempDir(), "secrets.ejson")
				So(os.WriteFile(path, []byte(contents), 0o600), ShouldBeNil)
				_, err := Decrypt(path, "us-east-1")
				So(err.Error(), ShouldEqual, path+": not an EJSON file: it must be a JSON object whose _public_key and _private_key_enc fields are strings")
				var typeErr *json.UnmarshalTypeError
				So(errors.As(err, &typeErr), ShouldBeTrue)
			}
			So(mock.decryptCalls, ShouldBeEmpty)
		})

		Convey("names the file when KMS fails", func() {
			pub, privEnc := mockWrappedKeypair(t)
			path := writeEncryptedEjsonFile(t, pub, privEnc, map[string]string{"my_secret": "secret123"})
			mock.decryptErr = errors.New("boom")

			_, err := Decrypt(path, "us-east-1")
			So(err.Error(), ShouldEqual, path+": unable to decrypt private key: boom")
			So(errors.Is(err, mock.decryptErr), ShouldBeTrue)
		})

		Convey("fails for a file whose secrets were encrypted for a different keypair", func() {
			pub, _ := mockWrappedKeypair(t)
			_, otherPrivEnc := mockWrappedKeypair(t)
			path := writeEncryptedEjsonFile(t, pub, otherPrivEnc, map[string]string{"my_secret": "secret123"})

			decrypted, err := Decrypt(path, "us-east-1")
			So(err, ShouldNotBeNil)
			So(err.Error(), ShouldStartWith, path+": ")
			So(decrypted, ShouldBeNil)
			So(mock.decryptCalls, ShouldHaveLength, 1)
		})
	})
}

func TestKeygenEncryptDecrypt(t *testing.T) {
	Convey("With a mocked KMS client", t, func() {
		_, restore := setupMockKMS()
		defer restore()

		assertKeygenEncryptDecrypt(t, "alias/test")
	})
}

func TestKeygenEncryptDecryptWithLocalKMS(t *testing.T) {
	useLocalKMS(t)
	Convey("With the local KMS container", t, func() {
		assertKeygenEncryptDecrypt(t, localKMSKeyID)
	})
}

// assertKeygenEncryptDecrypt runs the tool's whole flow inside a Convey
// block: it generates keys wrapped under kmsKeyID, writes a file with one
// secret, encrypts it, and checks that Decrypt recovers the secret.
func assertKeygenEncryptDecrypt(t *testing.T, kmsKeyID string) {
	keys, err := Keygen(kmsKeyID, "us-east-1")
	So(err, ShouldBeNil)

	path := writeEncryptedEjsonFile(t, keys.PublicKey, keys.PrivateKeyEnc, map[string]string{"my_secret": "secret123"})

	Convey("the secret is encrypted on disk", func() {
		contents, err := os.ReadFile(path)
		So(err, ShouldBeNil)
		var file struct {
			Environment map[string]string `json:"environment"`
		}
		So(json.Unmarshal(contents, &file), ShouldBeNil)
		So(strings.HasPrefix(file.Environment["my_secret"], "EJ["), ShouldBeTrue)
	})

	Convey("Decrypt recovers the secret", func() {
		decrypted, err := Decrypt(path, "us-east-1")
		So(err, ShouldBeNil)
		So(string(decrypted), ShouldContainSubstring, `"my_secret":"secret123"`)
	})
}
