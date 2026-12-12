# ejsonkms

`ejsonkms` combines the [ejson library](https://github.com/Shopify/ejson) with [AWS Key Management
Service](https://aws.amazon.com/kms/) to simplify deployments on AWS. The EJSON private key is encrypted with
KMS and stored inside the EJSON file as `_private_key_enc`. Access to decrypt secrets can be controlled with IAM
permissions on the KMS key.

## Install

Precompiled binaries can be downloaded from [releases](https://github.com/envato/ejsonkms/releases).

### Go

```
go install github.com/envato/ejsonkms/cmd/ejsonkms@latest

# Move binary to somewhere on $PATH. E.g.,
sudo cp "${GOBIN:-$HOME/go/bin}/ejsonkms" /usr/local/bin/

ejsonkms
```

This will install the binary to `$GOBIN/ejsonkms`.

## Usage

Generating an EJSON file:

```
$ ejsonkms keygen --aws-region us-east-1 --kms-key-id bc436485-5092-42b8-92a3-0aa8b93536dc -o secrets.ejson
$ cat secrets.ejson
{
  "_public_key": "6b8280f86aff5f48773f63d60e655e2f3dd0dd7c14f5fecb5df22936e5a3be52",
  "_private_key_enc": "S2Fybjphd3M6a21zOnVzLWVhc3QtMToxMTExMjIyMjMzMzM6a2V5L2JjNDM2NDg1LTUwOTItNDJiOC05MmEzLTBhYThiOTM1MzZkYwAAAAAycRX5OBx6xGuYOPAmDJ1FombB1lFybMP42s7PGmoa24bAesPMMZtI9V0w0p0lEgLeeSvYdsPuoPROa4bwnQxJB28eC6fHgfWgY7jgDWY9uP/tgzuWL3zuIaq+9Q=="
}
```

keygen refuses to replace an existing `-o` file, because the new file would hold only the new keys, deleting the secrets in the existing one. Pass `--force` to replace it anyway.

Without `-o`, keygen writes the EJSON document to stdout.

keygen does not print the plaintext private key, and using the file never needs it: `decrypt` and `env` decrypt it with KMS each time. If you do need a copy outside KMS, for example as a break-glass backup, pass `--print-private-key` to also write it to stderr. Anyone holding that copy can decrypt the file without KMS, so IAM no longer controls who can read the secrets, and CloudTrail no longer records each read. Store it straight in a secrets manager, never in the repository, a ticket or chat, and don't use the flag where stderr is captured, such as in CI logs.

> [!NOTE]
> If either of the `AWS_REGION` or `AWS_DEFAULT_REGION` environment variables is set, it will be used implicitly for `--aws-region` when the flag is not provided.

Encrypting:

```
$ ejsonkms encrypt secrets.ejson
```

Decrypting:

```
$ ejsonkms decrypt secrets.ejson
{
  "_public_key": "6b8280f86aff5f48773f63d60e655e2f3dd0dd7c14f5fecb5df22936e5a3be52",
  "_private_key_enc": "S2Fybjphd3M6a21zOnVzLWVhc3QtMToxMTExMjIyMjMzMzM6a2V5L2JjNDM2NDg1LTUwOTItNDJiOC05MmEzLTBhYThiOTM1MzZkYwAAAAAycRX5OBx6xGuYOPAmDJ1FombB1lFybMP42s7PGmoa24bAesPMMZtI9V0w0p0lEgLeeSvYdsPuoPROa4bwnQxJB28eC6fHgfWgY7jgDWY9uP/tgzuWL3zuIaq+9Q==",
  "environment": {
    "my_secret": "secret123"
  }
}
```

To save the decrypted secrets to a file, use `-o`, as in `ejsonkms decrypt -o secrets.json secrets.ejson`. A new file gets your usual permissions, set by your umask, and those usually let other users on the machine read it. An existing file keeps its permissions.

To keep the file private, add `--private`. It needs `-o` to name a file, not `/dev/stdout` or another file descriptor. On Unix-like systems:

- a new file is created readable only by you;
- an existing file is written in place, keeping its owner and group, only if its permissions give no one else access;
- decrypt refuses, without writing anything, a symbolic link, a named pipe, a device other than `/dev/null`, a file with other hard links, another user's file (even when run as root), or a file its group or other users can access.

decrypt checks only the file's owner and permission bits. A file can still be readable through an access control list (ACL), for example on macOS, where a directory's ACL can give other users access to new files in it. On a volume that ignores ownership, such as a macOS external drive set to "Ignore ownership on this volume", every user appears to own every file, so the checks protect nothing. On Windows, `--private` checks no permissions, owners, hard links or symbolic links.

With `--private`, decrypt refuses a file others can access because one of them may already have it open, and an open file stays readable even if its permissions are tightened later. So `chmod 600` does not make such a file safe: delete the file and run decrypt again. A setup that shares the file through its group can run `rm -f secrets.json && ejsonkms decrypt --private -o secrets.json secrets.ejson && chmod g+r secrets.json`.

Exporting shell variables (from [ejson2env](https://github.com/Shopify/ejson2env)):

```
$ ejsonkms env secrets.ejson
export my_secret=secret123
```

To load the variables in a script, run `ejsonkms env` on its own line and stop if it fails:

```sh
exports="$(ejsonkms env secrets.ejson)" || exit 1
eval "$exports"
```

In a script that is sourced rather than run, use `return 1` instead of `exit 1`, which would close the shell that sourced it.

Don't combine the two lines into `eval "$(ejsonkms env secrets.ejson)"`. That one-line form ignores whether ejsonkms failed, even under `set -e`, so if decryption fails, the script carries on with the variables unset. Keep the double quotes around `$exports` in the `eval` line: without them, the shell splits and expands the output before `eval` runs it, which corrupts values that contain repeated spaces or newlines.

Only secrets under the `environment` key are exported, and only those with string values. A file with no `environment` key, or whose `environment` is not an object, makes `env` print nothing and succeed, so the script above carries on with no variables set.

## Testing

Most tests use an in-process stand-in for KMS, so `go test ./...` runs them anywhere. One end-to-end test calls the local KMS container through the real AWS client. Compose passes the container's address in `EJSONKMS_TEST_KMS_ENDPOINT`. Without it, a plain `go test ./...` skips the test, and CI fails. Run the full suite through compose:

```
docker compose run --rm --build tests
```

An `ejsonkms` binary reads its region and endpoint from the standard AWS environment variables and shared config. The compose file also sets `AWS_ENDPOINT_URL_KMS` and dummy credentials, so a binary run inside the tests container talks to the local KMS container; the same variable points a binary at any other KMS-compatible endpoint. Versions before 0.4.0 used a custom `FAKE_AWSKMS_URL` variable for the same purpose, which is no longer read.

## pre-commit hook

A [pre-commit](https://pre-commit.com/) hook is also supported to automatically run `ejsonkms encrypt` on all `.ejson` files in a repository.

To use, add the following to a `.pre-commit-config.yaml` file in your repository:

```yaml
repos:
  - repo: https://github.com/envato/ejsonkms
    hooks:
      - id: run-ejsonkms-encrypt
```
