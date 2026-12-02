# RepoSign

**RepoSign** creates Ed25519 signatures over specific Git repository states. It is designed to let someone who has obtained a repository from a hosting service, mirror, archive, or another person check whether its files match a state signed by a developer-controlled key.

RepoSign supports two verification workflows:

- **Git-note verification** checks a commit in a Git repository. The detached signature is stored in `refs/notes/reposign`.
- **Portable verification** checks an extracted source directory or ZIP/TAR archive using a signed manifest and signature files. It does not require the recipient to have Git installed or the archive to contain `.git` metadata.

> **What a successful check means:** the contents being checked match a particular repository state, and the signature for that state was made by the private key corresponding to the public key or fingerprint supplied by the verifier. A signature alone does not prove a real-world identity, prove that the signer was the original creator, or establish that the signed version is the latest release. Those claims require independent identity and release-discovery mechanisms.

## Contents

- [Requirements](#requirements)
- [For developers](#for-developers)
  - [Install and generate a key](#1-install-and-generate-a-key)
  - [Publish your trust information](#2-publish-your-trust-information)
  - [Sign commits automatically](#3-sign-commits-automatically)
  - [Share Git signatures](#4-share-git-signatures)
  - [Create a portable release attestation](#5-create-a-portable-release-attestation)
- [For recipients](#for-recipients)
  - [Verify a Git clone](#verify-a-git-clone)
  - [Verify a ZIP or extracted source archive](#verify-a-zip-or-extracted-source-archive)
  - [Understand the result](#understand-the-result)
- [What RepoSign covers](#what-reposign-covers)
- [Security model and limitations](#security-model-and-limitations)
- [Tests](#tests)
- [Migration from the v0.1 sidecar format](#migration-from-the-v01-sidecar-format)

## Requirements

- Python **3.9 or newer**.
- The Python [`cryptography`](https://cryptography.io/) package.
- Git for key generation in a repository, commit signing, Git-note verification, and portable manifest export.
- Git is **not** required to verify a portable source directory or archive.

Install the required Python package:

```bash
python -m pip install cryptography
```

On systems where `python` refers to Python 2 or is unavailable, use `python3`. On Windows, `py -3` can be used instead.

Keep `reposign.py` in a stable location outside the repositories you intend to verify or sign, for example `~/tools/reposign.py` or `C:\tools\reposign.py`. The hook installer records the script's absolute path, so moving the script later requires reinstalling the hooks.

The examples below use `python3 ~/tools/reposign.py`. Replace that path and command with the location and Python launcher used on your system.

## For developers

### 1. Install and generate a key

Open a terminal in the Git repository and generate a repository-specific key:

```bash
python3 ~/tools/reposign.py keygen --repo .
```

You will be prompted for a passphrase. RepoSign creates an encrypted Ed25519 private key and its public key under:

```text
~/.reposign/keys/<repo-id>/
├── ed25519.pem    # PRIVATE: keep secret and back up securely
└── pub.pem        # PUBLIC: safe to distribute
```

`<repo-id>` is derived from the repository's `remote.origin.url`, or from its absolute path if it has no `origin` remote. Keep that remote URL stable if you rely on the default key location. Back up `ed25519.pem` securely: losing it means you cannot create new signatures with that key. **Never commit or distribute the private key.**

On POSIX systems, the private-key file is created with owner-only permissions. On Windows, RepoSign attempts to restrict its file ACL to the current user.

To use one key for all repositories on the computer instead of a separate key per repository:

```bash
python3 ~/tools/reposign.py keygen --global
```

This is more convenient, but compromise of that one private key affects every repository signed with it. To use the same identity on another computer, securely transfer the existing private and public key files; do not generate a different key and expect it to have the same fingerprint.

### 2. Publish your trust information

`keygen` prints your public-key **fingerprint**. You can print it again with:

```bash
python3 ~/tools/reposign.py fingerprint --repo .
```

Publish the fingerprint and, where practical, the `pub.pem` file through one or more channels that recipients can independently associate with you. Examples include your established developer website, a long-standing profile, or a separately authenticated communication channel.

Recipients must obtain the fingerprint or public key independently of the repository they are checking. A key or fingerprint included only in the repository, archive, release page, or signature envelope is not an independent trust anchor: an impersonator could replace both the files and the key.

Publishing the same fingerprint in more than one independently controlled place makes substitution harder. Make it clear which repository or developer identity the key is intended to represent.

### 3. Sign commits automatically

With the repository open in a terminal, install the hooks:

```bash
python3 ~/tools/reposign.py install-hooks --repo .
```

The command installs RepoSign-managed `post-commit`, `post-merge`, and `post-rewrite` hooks. They sign commits created by normal commits, merges, and history-rewriting operations such as rebase. Signatures are stored as Git notes in `refs/notes/reposign`; they do not add files to the working tree or create extra commits.

RepoSign will prompt for the private-key passphrase when a hook needs to sign. For unattended workflows, you can optionally install the `keyring` package and store the passphrase in your operating system's keyring:

```bash
python3 -m pip install keyring
python3 -c 'import getpass, keyring, os; keyring.set_password("reposign", os.environ.get("USER") or "default", getpass.getpass("RepoSign passphrase: "))'
```

RepoSign looks up the keyring entry using service name `reposign` and the `USER` environment variable, falling back to `default`. Treat access to the operating-system account and keyring as access to the signing key.

For automation that cannot use the keyring, commands that accept `--passphrase-fd` can read the passphrase from a file descriptor. Avoid putting passphrases directly in command-line arguments, scripts, or committed files.

**Important hook behavior:** a Git commit may already have been created before a post-commit signing hook runs. If signing fails, the hook reports the failure, but it cannot retroactively make that commit signed. Resolve the passphrase/key problem and sign the commit manually, then verify it:

```bash
python3 ~/tools/reposign.py sign --repo . --rev HEAD
python3 ~/tools/reposign.py verify --repo . --rev HEAD --fingerprint YOUR_FINGERPRINT
```

The hook installer refuses to overwrite an existing hook that it does not recognize as RepoSign-managed. Review and merge existing hooks yourself rather than replacing them blindly. To remove RepoSign-managed hooks:

```bash
python3 ~/tools/reposign.py uninstall-hooks --repo .
```

Hooks contain the absolute path to `reposign.py` and the repository path. If either moves, reinstall the hooks.

### 4. Share Git signatures

Git notes are stored in a separate reference and are **not pushed or fetched by default**. Publish them with:

```bash
git push origin refs/notes/reposign
```

Recipients fetch them with:

```bash
git fetch origin refs/notes/reposign:refs/notes/reposign
```

To configure a remote so ordinary pushes and fetches include the notes reference:

```bash
git config --add remote.origin.push refs/notes/reposign
git config --add remote.origin.fetch '+refs/notes/reposign:refs/notes/reposign'
```

Check that your hosting provider and remote configuration actually transfer Git notes. A provider's web interface or automatically generated source ZIP generally does not include Git notes. Use the portable workflow below when recipients need to verify an archive without fetching Git notes.

You can also sign a particular commit manually:

```bash
python3 ~/tools/reposign.py sign --repo . --rev COMMIT_OR_TAG
```

A tag name is resolved to the commit it points to; RepoSign attests the commit, not the tag object or the tag's release name.

### 5. Create a portable release attestation

Portable attestations allow recipients to verify source files extracted from a ZIP or TAR archive without `.git` metadata and without running Git. They are useful when a hosting platform does not distribute Git notes.

After committing the exact source state you intend to release, run:

```bash
python3 ~/tools/reposign.py export --repo . --out .reposign-attestation
```

RepoSign writes:

```text
.reposign-attestation/
├── manifest.json
└── manifest.sig
```

`manifest.json` contains the signed commit identity and file inventory. `manifest.sig` contains the detached Ed25519 signature envelope and public-key information. The signature authenticates the manifest; recipients must still compare the embedded key with a fingerprint or public key obtained independently from you.

Include both files alongside the source files in the release archive. For example, an archive can contain:

```text
project-release/
├── README.md
├── src/
├── ... other tracked source files ...
└── .reposign-attestation/
    ├── manifest.json
    └── manifest.sig
```

The portable metadata files are explicitly excluded from the source-file inventory check. Other extra files are not ignored: the verifier rejects missing files, unexpected files, and modified files. Package the intended source tree, not your `.git` directory or unrelated build output.

If you distribute a hosting-provider-generated ZIP that cannot contain the untracked attestation directory, publish `manifest.json` and `manifest.sig` as separate release assets. Recipients can supply those files separately when verifying the extracted ZIP.

The default export uses SHA-256 file digests. The optional `--fast` flag uses Git blob object IDs instead; it is intended for performance-sensitive cases and emits a warning. Prefer the default SHA-256 mode for portable releases.

## For recipients

Obtain `reposign.py` and the developer's fingerprint or public key from sources you trust independently of the project being checked. Verification is not a reason to run the downloaded project: a correctly signed project can still contain bugs or malicious code.

### Verify a Git clone

1. Clone the repository into a new directory:

   ```bash
   git clone REPOSITORY_URL project-to-check
   ```

2. Fetch the RepoSign notes reference:

   ```bash
   git -C project-to-check fetch origin refs/notes/reposign:refs/notes/reposign
   ```

3. Verify using the fingerprint you obtained independently:

   ```bash
   python3 ~/tools/reposign.py verify \
       --repo project-to-check \
       --fingerprint YOUR_INDEPENDENTLY_OBTAINED_FINGERPRINT
   ```

   Alternatively, provide an independently obtained PEM public key:

   ```bash
   python3 ~/tools/reposign.py verify \
       --repo project-to-check \
       --pubkey /path/outside/project-to-check/pub.pem
   ```

Keep the trusted public-key file outside the repository being checked. Do not use `--allow-embedded-key` to establish developer identity: that option accepts the key carried in the note without independently authenticating it and is intended only for diagnostic or exploratory use.

To verify a particular commit or tag:

```bash
python3 ~/tools/reposign.py verify \
    --repo project-to-check \
    --rev COMMIT_OR_TAG \
    --fingerprint YOUR_FINGERPRINT
```

Add `--strict` to also reject a working tree with modified files or non-ignored untracked files. Without `--strict`, RepoSign verifies the selected committed snapshot, not any local modifications made after checkout.

### Verify a ZIP or extracted source archive

1. Extract the archive into a new directory. Do not include or use a `.git` directory for this workflow.
2. Obtain `manifest.json`, `manifest.sig`, and the developer's expected fingerprint (or public key) from the release package or trusted distribution channel. The fingerprint or public key must be obtained independently.
3. Run `verify-directory`:

   ```bash
   python3 ~/tools/reposign.py verify-directory \
       --root ./extracted-project \
       --manifest ./extracted-project/.reposign-attestation/manifest.json \
       --signature ./extracted-project/.reposign-attestation/manifest.sig \
       --fingerprint YOUR_INDEPENDENTLY_OBTAINED_FINGERPRINT
   ```

   If the manifest and signature were published separately, point `--manifest` and `--signature` to those external files instead. The paths can be outside the extracted source directory.

   You can use an independently obtained public key instead of a fingerprint:

   ```bash
   python3 ~/tools/reposign.py verify-directory \
       --root ./extracted-project \
       --manifest /path/to/manifest.json \
       --signature /path/to/manifest.sig \
       --pubkey /path/to/trusted-pub.pem
   ```

A successful portable check confirms the signed source-file inventory, file contents, and reconstructed Git tree. It does not execute the project or require Git metadata.

**Archive format caveats:** portable verification checks file contents and, on POSIX systems, whether regular files have the expected executable bit. It also checks symbolic links. Some ZIP tools, filesystems, or Windows extraction environments may not preserve executable permissions or symbolic links. Use an archive format and extraction tool that preserve the relevant metadata if the repository relies on them. Archive metadata such as an extra `__MACOSX` directory, `.DS_Store`, or build output is treated as an unexpected file and causes verification to fail.

## Understand the result

| Result | Exit code | Meaning |
|---|---:|---|
| `OK <commit> (<timestamp>)` | `0` | The signature is valid for the trusted key and the checked repository state matches the signed manifest. |
| `UNTRUSTED: ...` | `2` | Missing signature, untrusted or mismatched key, malformed data, invalid signature, or mismatching repository contents. |
| `reposign: ...` | `1` | Invocation, environment, filesystem, or Git error prevented verification. |

A non-zero exit code means verification did not succeed. The commands can therefore be used as a CI gate:

```bash
python3 ~/tools/reposign.py verify \
    --repo . \
    --fingerprint "$EXPECTED_REPOSIGN_FINGERPRINT"
```

For portable archives, use `verify-directory` with the corresponding manifest and signature paths. Treat any non-zero exit code as a failed verification.

## What RepoSign covers

A normal (non-`--fast`) manifest records:

- The full Git commit object, including its tree, parents, author, committer, and commit message.
- The repository tree identifier.
- A sorted inventory of tracked paths and their Git modes.
- A SHA-256 digest of each tracked file's contents.
- A signing timestamp recorded by the signing computer.

Git-note verification rebuilds the manifest from the selected commit and checks it against the signed manifest. Portable verification hashes the extracted files and reconstructs the Git tree, so it can detect altered, missing, or additional files even without `.git`.

The default mode is recommended. `--fast` stores Git blob object IDs instead of independent SHA-256 file digests. It still binds the manifest to the Git tree, but should be chosen only when its performance trade-off is understood.

## Security model and limitations

RepoSign is a signing and integrity-verification tool, not a complete identity, release-management, or software-supply-chain platform.

**A valid signature proves control of a key, not a person's identity.** Ed25519 verifies that the corresponding private key signed the manifest. It does not establish who controls that key in the real world. The developer's fingerprint or public key must be bound to their identity through independently trusted channels.

**A valid signature does not prove that a version is the latest.** An older release can remain correctly signed. RepoSign does not currently maintain an authenticated latest-release pointer, prevent rollback to an older signed release, or provide a transparency log. To assess freshness, compare the commit/release with a separately authenticated release announcement or trusted release index.

**The timestamp is not an independent timestamp authority.** `signed_at` comes from the signing computer's clock. It is useful metadata but does not prove when the signature was made. Independent timestamping or a transparency service would be needed for stronger chronological evidence.

**A commit signature is not a signature over the entire history.** Each signature attests one selected commit and its commit object/tree. It does not automatically authenticate every ancestor or every branch in the repository.

**Submodules need separate verification.** The parent Git tree records a submodule commit reference, not the contents of the submodule repository. Portable archive verification currently rejects submodule entries rather than claiming to have verified their contents. Verify each submodule separately. Git-note verification of the parent only authenticates the recorded submodule commit identifier.

**Git LFS content needs separate verification.** The committed Git tree normally contains an LFS pointer file. RepoSign hashes that pointer, not the external LFS object downloaded from the LFS server. Check the LFS object using the LFS mechanism as well.

**Generated files and untracked files are not part of the signed Git tree.** A repository's build outputs, ignored files, or other generated artifacts are not authenticated unless they are committed as part of the tree. Portable verification rejects extra files in the extracted directory, apart from the two explicitly supplied attestation files.

**Signing does not establish that the code is safe.** A validly signed release can still contain vulnerable, unwanted, or malicious code. Review and build software using your normal security procedures.

**Key lifecycle is the developer's responsibility.** Protect and back up private keys. RepoSign does not currently provide a central key-revocation service, key-transparency directory, or automated key-rotation protocol. Publish key changes and revocations through the same independent channels used to establish trust in the original key.

## Tests

The integration and regression tests are in `tests/test.py`. They create temporary Git repositories and temporary keys; they do not modify the repository's real history or signing keys.

Install the dependency and run the test suite from the repository root:

```bash
python -m pip install cryptography
python tests/test.py
```

The suite covers key generation, signing and verification, fingerprint spoofing, invalid keys and signatures, unsigned commits, strict working-tree checks, malformed signature data, portable archive verification, tampered or additional files, and hook-installation safety. Git must be installed and available on `PATH`.

## Migration from the v0.1 sidecar format

Version 0.3.0 includes a `migrate` command for repositories that still track the old `.reposign/` sidecar. Run it from the repository:

```bash
python3 ~/tools/reposign.py migrate --repo .
```

If the old sidecar is tracked, the command removes it from the Git index while leaving the working copy in place. Review and commit that removal, then run `migrate` again to sign the resulting `HEAD` using the current Git-notes format.

Do not delete your old private-key backup until you have confirmed that the new key and signatures work and that any historical verification requirements are understood.

---

RepoSign is maintained at [FeronFae/repocheck](https://github.com/FeronFae/repocheck).
