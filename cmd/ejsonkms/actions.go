package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/Shopify/ejson"
	"github.com/Shopify/ejson2env/v2"
	"github.com/envato/ejsonkms"
)

// generateKeys and decryptFile are the library calls the commands make that
// reach KMS. They are variables so that tests can run the commands without
// KMS.
var (
	generateKeys = ejsonkms.Keygen
	decryptFile  = ejsonkms.Decrypt
)

// decryptEjsonFile decrypts the EJSON file at path, for decrypt and env. For
// a file with no _private_key_enc field, the error also says how to create a
// file that has one.
func decryptEjsonFile(path, awsRegion string) ([]byte, error) {
	decrypted, err := decryptFile(path, awsRegion)
	if errors.Is(err, ejsonkms.ErrMissingPrivateKeyEnc) {
		return nil, fmt.Errorf("%w; files created by ejsonkms keygen have this field", err)
	}
	return decrypted, err
}

// encryptAction runs the encrypt command: it encrypts, in place, every
// secret not yet encrypted in each EJSON file named in args. It needs no
// KMS access, since only the public key in each file is used.
func encryptAction(args []string) error {
	if len(args) < 1 {
		return errors.New("encrypt needs at least one EJSON file, as in: ejsonkms encrypt secrets.ejson")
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

// decryptOptions are the settings for decryptAction, one field per decrypt
// flag.
type decryptOptions struct {
	// awsRegion is the region of the KMS key. When empty, the region comes
	// from the AWS environment variables and shared config.
	awsRegion string
	// outFile is the path to write the decrypted secrets to. When empty, they
	// are written to stdout.
	outFile string
	// private makes a new outFile readable only by its owner, and refuses an
	// outFile that other users could read or control; writeDecryptedOutput
	// lists the cases.
	private bool
}

// decryptAction runs the decrypt command: it decrypts the EJSON file named by
// args[0] and writes the result to opts.outFile or stdout. Before calling
// KMS, it returns an error if args does not name exactly one file, if
// opts.outFile starts with "-" or is the file being decrypted, or if
// opts.private is set without an opts.outFile it can check.
func decryptAction(args []string, opts decryptOptions) error {
	if len(args) < 1 || args[0] == "" {
		return errors.New("decrypt needs the EJSON file to read, as in: ejsonkms decrypt secrets.ejson")
	}
	if len(args) > 1 {
		return fmt.Errorf("decrypt reads one EJSON file, but got %q; put any flags before the file name", args)
	}
	ejsonFilePath := args[0]
	outFile := opts.outFile

	if err := checkOutFileName(outFile); err != nil {
		return err
	}
	if opts.private && outFile == "" {
		return errors.New("--private has no effect without -o; to keep the decrypted secrets private, name the file with -o")
	}
	if opts.private && writesToDescriptor(outFile) {
		return fmt.Errorf("--private cannot check %s, which is an open file descriptor rather than a file; name the file with -o instead", outFile)
	}
	if outFile != "" && sameFile(ejsonFilePath, outFile) {
		return fmt.Errorf("%s is the file being decrypted; writing to it would replace the encrypted secrets with plaintext", outFile)
	}

	decrypted, err := decryptEjsonFile(ejsonFilePath, opts.awsRegion)
	if err != nil {
		return err
	}

	if outFile == "" {
		_, err = os.Stdout.Write(decrypted)
		return err
	}
	return writeDecryptedOutput(outFile, decrypted, opts.private)
}

// checkOutFileName refuses an -o value that starts with "-", which is more
// likely a flag that -o took as its value than a file name.
func checkOutFileName(outFile string) error {
	if strings.HasPrefix(outFile, "-") {
		return fmt.Errorf("the -o value %q starts with \"-\", so it may be a flag; to write to a file with that name, use ./%s", outFile, outFile)
	}
	return nil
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

// geteuid returns the effective user ID of this process. Tests replace it to
// act as another user.
var geteuid = os.Geteuid

// writeDecryptedOutput writes decrypted secrets to outFile. A file
// descriptor path such as /dev/stdout is always written to directly.
// Without private, outFile is opened as os.Create opens it: a symbolic link
// at the path is followed, a new file gets mode 0666 less the umask, and an
// existing file keeps its permissions.
//
// With private, on Unix-like systems, a new file is created readable only
// by its owner, and an existing regular file is written in place, keeping
// its owner and group. Only the file's mode bits are checked, not access
// control lists. The path is refused, before anything is written, if it is
// a symbolic link; a named pipe or any other file that is neither a regular
// file nor a character device such as /dev/null; a file with other hard
// links, which would also receive the secrets; a file owned by another user,
// even when running as root; or a file its group or other users can access,
// since they may already have it open and would see the secrets through that
// open file. A new file whose filesystem does not keep its 0600 mode is
// refused and removed.
func writeDecryptedOutput(outFile string, decrypted []byte, private bool) error {
	if writesToDescriptor(outFile) {
		return writeToDescriptor(outFile, decrypted)
	}
	if !private {
		return openAndWrite(outFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666, decrypted)
	}

	target, created, err := openDecryptOutput(outFile)
	if err != nil {
		return err
	}
	regular, err := checkDecryptOutput(target, outFile, created)
	if err != nil {
		target.Close()
		if created {
			os.Remove(outFile)
		}
		return err
	}
	if regular {
		err = target.Truncate(0)
	}
	if err == nil {
		_, err = target.Write(decrypted)
	}
	if cerr := target.Close(); err == nil {
		err = cerr
	}
	return err
}

// openAndWrite opens path with flag and perm, writes contents to it, and
// returns any error from opening, writing or closing it.
func openAndWrite(path string, flag int, perm os.FileMode, contents []byte) error {
	target, err := os.OpenFile(path, flag, perm)
	if err != nil {
		return err
	}
	_, err = target.Write(contents)
	if cerr := target.Close(); err == nil {
		err = cerr
	}
	return err
}

// checkDecryptOutput checks that target, opened at outFile, is somewhere
// decrypt may write secrets, and reports whether it is a regular file, which
// needs truncating before the secrets are written. created says whether
// decrypt has just created target.
func checkDecryptOutput(target *os.File, outFile string, created bool) (regular bool, err error) {
	info, err := target.Stat()
	if err != nil {
		return false, err
	}
	mode := info.Mode()
	if mode&os.ModeCharDevice != 0 {
		return false, nil
	}
	if !mode.IsRegular() {
		return false, notRegularFileError(outFile)
	}
	if owner, ok := fileOwner(info); ok && owner != geteuid() {
		return false, fmt.Errorf("%s belongs to another user; decrypt will not write secrets into a file someone else controls, even when run as root", outFile)
	}
	if links, ok := fileLinks(info); ok && links > 1 {
		return false, fmt.Errorf("%s has other hard links (other names for the same file), which would also receive the secrets; delete it, then run decrypt again", outFile)
	}
	if perm := mode.Perm(); hasUnixPermissions && perm&0o077 != 0 {
		if created {
			return false, fmt.Errorf("%s was created with mode %#o instead of 0600, so its filesystem does not keep Unix permissions; decrypt removed it, since --private cannot keep a file private there", outFile, perm)
		}
		return false, fmt.Errorf("%s gives other users access (mode %#o), and they may already have it open; delete it, then run decrypt again", outFile, perm)
	}
	return true, nil
}

// notRegularFileError returns the error for an outFile that is neither a
// regular file nor a character device.
func notRegularFileError(outFile string) error {
	return fmt.Errorf("%s is not a regular file; decrypt writes secrets only to a regular file, a device such as /dev/null, or /dev/stdout", outFile)
}

// keygenOptions are the settings for keygenAction, one field per keygen flag.
type keygenOptions struct {
	// kmsKeyID is the KMS key that encrypts the new private key. Required.
	kmsKeyID string
	// awsRegion is the region of the KMS key. When empty, the region comes
	// from the AWS environment variables and shared config.
	awsRegion string
	// outFile is the path to write the new EJSON file to. When empty, the
	// file is written to stdout.
	outFile string
	// printPrivateKey is set when the plaintext private key should also go to
	// stderr, after the EJSON file is written.
	printPrivateKey bool
	// force allows replacing outFile if it already exists. Without it, an
	// existing outFile is refused.
	force bool
}

// keygenAction runs the keygen command: it generates a keypair and writes a
// new EJSON file, holding the public key and the KMS-encrypted private key,
// to opts.outFile or stdout. args are the command's positional arguments.
// Before calling KMS, it returns an error if args is not empty, if
// opts.kmsKeyID is empty, if opts.force is set without opts.outFile, or if
// opts.outFile already exists and opts.force is not set. A file descriptor
// path, or a character device such as /dev/null, is not refused as an
// existing file.
func keygenAction(args []string, opts keygenOptions) error {
	if len(args) > 0 {
		return fmt.Errorf("keygen does not take a file name, but got %q; to write to a file, use -o <file>", args)
	}
	if opts.kmsKeyID == "" {
		return errors.New("a KMS key ID is required; pass it with --kms-key-id")
	}
	if opts.force && opts.outFile == "" {
		return errors.New("--force has no effect without -o")
	}
	if err := checkOutFileName(opts.outFile); err != nil {
		return err
	}

	outFile := opts.outFile
	descriptor := outFile != "" && writesToDescriptor(outFile)
	// Refuse an existing output file before calling KMS, so a refusal
	// generates no key. writeKeygenOutput checks again on the file it opens,
	// since the path can change while KMS is called.
	if outFile != "" && !descriptor && !opts.force {
		if _, err := os.Lstat(outFile); err == nil && !isCharDevice(outFile) {
			return existingKeygenOutputError(outFile)
		}
	}

	ejsonKmsKeys, err := generateKeys(opts.kmsKeyID, opts.awsRegion)
	if err != nil {
		return err
	}

	ejsonFile, err := json.MarshalIndent(ejsonKmsKeys, "", "  ")
	if err != nil {
		return err
	}
	ejsonFile = append(ejsonFile, '\n')

	switch {
	case outFile == "":
		_, err = os.Stdout.Write(ejsonFile)
	case descriptor:
		err = writeToDescriptor(outFile, ejsonFile)
	default:
		err = writeKeygenOutput(outFile, ejsonFile, opts.force)
	}
	if err != nil {
		return err
	}

	if opts.printPrivateKey {
		fmt.Fprintln(os.Stderr, "Warning: anyone with this plaintext private key can decrypt the file without KMS. Store it in a secrets manager; never commit, log or share it.")
		fmt.Fprintln(os.Stderr, "Private Key:", ejsonKmsKeys.PrivateKey)
	}
	return nil
}

// writeKeygenOutput writes a new EJSON file's contents to outFile. Unless
// force is set, it refuses to replace an existing file, since the new file
// holds only the new keys and the secrets in the old one would be lost. An
// existing character device, such as /dev/null, is written to with or
// without force.
func writeKeygenOutput(outFile string, contents []byte, force bool) error {
	if force {
		return openAndWrite(outFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666, contents)
	}
	target, err := os.OpenFile(outFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if errors.Is(err, fs.ErrExist) {
		target, err = openExistingDevice(outFile)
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

// writesToDescriptor reports whether path is one of the special paths that
// stand for an open file descriptor, such as /dev/stdout or /dev/fd/3,
// rather than a file on disk. Only these exact spellings count: a path
// below one, such as /dev/fd/3/secrets.ejson or /dev/fd/3/../4, can reach a
// file on disk. The descriptor itself may lead to a regular file, as when
// stdout is redirected to one.
func writesToDescriptor(path string) bool {
	_, ok := descriptorNumber(path)
	return ok
}

// descriptorNumber returns the number of the file descriptor path stands
// for, if writesToDescriptor accepts it: 1 for /dev/stdout, 2 for
// /dev/stderr, and N for /dev/fd/N or /proc/self/fd/N.
func descriptorNumber(path string) (fd int, ok bool) {
	switch path {
	case "/dev/stdout":
		return 1, true
	case "/dev/stderr":
		return 2, true
	}
	for _, prefix := range []string{"/dev/fd/", "/proc/self/fd/"} {
		if number, found := strings.CutPrefix(path, prefix); found && isDigits(number) {
			fd, err := strconv.Atoi(number)
			return fd, err == nil
		}
	}
	return 0, false
}

// writeToDescriptor writes contents to the open file descriptor that path
// stands for, through a duplicate of it. The write goes where the descriptor
// already points, at its current offset. If the descriptor was opened to
// append, as with ">> file", the write appends, and the file is never
// truncated.
func writeToDescriptor(path string, contents []byte) error {
	fd, _ := descriptorNumber(path)
	target, err := duplicateDescriptor(fd, path)
	if err != nil {
		return err
	}
	_, err = target.Write(contents)
	if cerr := target.Close(); err == nil {
		err = cerr
	}
	return err
}

// isDigits reports whether s is made only of the digits 0 to 9, with at
// least one, as a file descriptor number is.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// isCharDevice reports whether path leads to a character device such as
// /dev/null, which keygen writes to without refusing it as an existing file.
func isCharDevice(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// openExistingDevice opens the existing file at outFile for keygen to write
// to, without truncating it, and returns it only if it is a character
// device. Any other file, or a symbolic link whose target doesn't exist, is
// refused as an existing file and left untouched. Because it checks the file
// it opened rather than the path, a path replaced after an earlier check is
// still refused.
func openExistingDevice(outFile string) (*os.File, error) {
	target, err := os.OpenFile(outFile, os.O_WRONLY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, existingKeygenOutputError(outFile)
	}
	if err != nil {
		return nil, err
	}
	info, err := target.Stat()
	if err == nil && info.Mode()&os.ModeCharDevice != 0 {
		return target, nil
	}
	target.Close()
	if err != nil {
		return nil, err
	}
	return nil, existingKeygenOutputError(outFile)
}

// errOutputExists is the error keygenAction wraps when its output file
// already exists and force is not set.
var errOutputExists = errors.New("output file already exists")

func existingKeygenOutputError(outFile string) error {
	return fmt.Errorf("%w: %s; replacing it deletes the secrets in it, so pass --force to replace it anyway", errOutputExists, outFile)
}

// envOptions are the settings for envAction, one field per env flag.
type envOptions struct {
	// awsRegion is the region of the KMS key. When empty, the region comes
	// from the AWS environment variables and shared config.
	awsRegion string
	// quiet leaves out the export keyword, printing name=value lines.
	quiet bool
}

// envAction decrypts the EJSON file named by args[0] and prints its
// environment section as shell variable assignments.
func envAction(args []string, opts envOptions) error {
	if len(args) < 1 || args[0] == "" {
		return errors.New("env needs the EJSON file to read, as in: ejsonkms env secrets.ejson")
	}
	if len(args) > 1 {
		return fmt.Errorf("env reads one EJSON file, but got %q; put any flags before the file name", args)
	}
	ejsonFilePath := args[0]

	exportFunc := ejson2env.ExportEnv
	if opts.quiet {
		exportFunc = ejson2env.ExportQuiet
	}

	decrypted, err := decryptEjsonFile(ejsonFilePath, opts.awsRegion)
	if err != nil {
		return err
	}

	var secrets map[string]interface{}
	if err := json.Unmarshal(decrypted, &secrets); err != nil {
		return fmt.Errorf("unable to parse the decrypted JSON: %w", err)
	}

	envValues, err := ejson2env.ExtractEnv(secrets)
	if err != nil && !ejson2env.IsEnvError(err) {
		return fmt.Errorf("unable to read the environment section: %w", err)
	}

	stdout := &errorRecordingWriter{w: os.Stdout}
	exportFunc(stdout, envValues)
	return stdout.err
}

// errorRecordingWriter passes writes to w and keeps the first error, for
// writers such as ejson2env's export functions that do not return one. Once
// a write fails, later writes are dropped.
type errorRecordingWriter struct {
	w   io.Writer
	err error
}

func (e *errorRecordingWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, err
}
