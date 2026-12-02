#!/usr/bin/env python3
"""
Integration/regression tests for RepoSign.

Place this file at tests/test.py and run from the repository root:

    python -m pip install cryptography
    python tests/test.py

The tests create disposable Git repositories and keys in temporary directories.
They never modify the repository in which this test file is stored.
"""

from __future__ import annotations

import base64
import json
import io
import tarfile
import os
import shutil
import subprocess
import sys
import tempfile
import warnings
import unittest
from pathlib import Path

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    print("Missing dependency: install it with `python -m pip install cryptography`")
    raise SystemExit(2)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
REPOSIGN = PROJECT_ROOT / "reposign.py"


def run(command, *, cwd=None, env=None, input=None, check=True):
    """Run a command and return its completed process."""
    result = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        input=input,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=False,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"Command failed ({result.returncode}): {command!r}\n"
            f"stdout: {result.stdout.decode(errors='replace')}\n"
            f"stderr: {result.stderr.decode(errors='replace')}"
        )
    return result


class RepoSignIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not REPOSIGN.is_file():
            raise unittest.SkipTest(f"Could not find RepoSign script at {REPOSIGN}")
        if shutil.which("git") is None:
            raise unittest.SkipTest("Git is required to run RepoSign integration tests")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="reposign-test-")
        self.base = Path(self.temp.name)
        self.repo = self.base / "repository"
        self.repo.mkdir()
        self.key_dir = self.base / "keys"
        self.env = os.environ.copy()
        self.env["REPOSIGN_KEY_DIR"] = str(self.key_dir)
        self.env["GIT_CONFIG_NOSYSTEM"] = "1"
        self.env["GIT_TERMINAL_PROMPT"] = "0"

        run(["git", "init", "-q"], cwd=self.repo, env=self.env)
        run(["git", "config", "user.name", "RepoSign Test"], cwd=self.repo, env=self.env)
        run(
            ["git", "config", "user.email", "reposign-test@example.invalid"],
            cwd=self.repo,
            env=self.env,
        )

        (self.repo / "README.md").write_text("# Test repository\n", encoding="utf-8")
        (self.repo / "source.txt").write_bytes(b"original bytes\x00\n")
        run(["git", "add", "."], cwd=self.repo, env=self.env)
        run(["git", "commit", "-q", "-m", "Initial test commit"], cwd=self.repo, env=self.env)

        # The tool encrypts the private key. Supplying the passphrase through
        # stdin avoids interactive prompts and keeps tests unattended.
        self.passphrase = b"reposign-test-passphrase\n"
        run(
            [
                sys.executable, str(REPOSIGN), "keygen",
                "--repo", str(self.repo), "--passphrase-fd", "0",
            ],
            cwd=self.base,
            env=self.env,
            input=self.passphrase,
        )
        self.private_key_path = next(self.key_dir.rglob("ed25519.pem"))
        self.public_key_path = self.private_key_path.with_name("pub.pem")

    def tearDown(self):
        self.temp.cleanup()

    def cli(self, *args, input=None, check=True):
        return run(
            [sys.executable, str(REPOSIGN), *map(str, args)],
            cwd=self.base,
            env=self.env,
            input=input,
            check=check,
        )

    def sign_head(self):
        return self.cli(
            "sign", "--repo", self.repo, "--passphrase-fd", "0",
            input=self.passphrase,
        )

    def verify(self, *args, check=False):
        return self.cli("verify", "--repo", self.repo, *args, check=check)

    def read_note(self):
        raw = run(
            ["git", "notes", "--ref=refs/notes/reposign", "show", "HEAD"],
            cwd=self.repo,
            env=self.env,
        ).stdout
        return json.loads(raw)

    def write_note(self, note):
        note_path = self.base / "modified-note.json"
        note_path.write_text(json.dumps(note, sort_keys=True), encoding="utf-8")
        run(
            [
                "git", "notes", "--ref=refs/notes/reposign",
                "add", "-f", "-F", str(note_path), "HEAD",
            ],
            cwd=self.repo,
            env=self.env,
        )

    def test_keygen_creates_private_and_public_keys(self):
        self.assertTrue(self.private_key_path.is_file())
        self.assertTrue(self.public_key_path.is_file())
        self.assertIn(b"PRIVATE KEY", self.private_key_path.read_bytes())
        self.assertIn(b"PUBLIC KEY", self.public_key_path.read_bytes())

    def test_sign_and_verify_with_trusted_public_key(self):
        self.sign_head()
        result = self.verify("--pubkey", self.public_key_path)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertIn(b"OK ", result.stdout)

    def test_sign_and_verify_with_trusted_fingerprint(self):
        self.sign_head()
        result = self.cli(
            "fingerprint", "--repo", self.repo,
            "--passphrase-fd", "0",
            input=self.passphrase,
        )
        fingerprint = result.stdout.decode().strip()
        verified = self.verify("--fingerprint", fingerprint)
        self.assertEqual(verified.returncode, 0, verified.stderr.decode(errors="replace"))

    def test_unsigned_commit_is_rejected(self):
        self.sign_head()
        (self.repo / "new-file.txt").write_text("new commit\n", encoding="utf-8")
        run(["git", "add", "new-file.txt"], cwd=self.repo, env=self.env)
        run(["git", "commit", "-q", "-m", "Unsigned commit"], cwd=self.repo, env=self.env)

        result = self.verify("--pubkey", self.public_key_path)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"UNTRUSTED", result.stderr)

    def test_strict_mode_rejects_modified_working_tree(self):
        self.sign_head()
        (self.repo / "source.txt").write_bytes(b"modified working copy")

        # Ordinary verification checks the signed commit object, not the
        # current checkout. Strict verification additionally checks dirtiness.
        ordinary = self.verify("--pubkey", self.public_key_path)
        strict = self.verify("--pubkey", self.public_key_path, "--strict")
        self.assertEqual(ordinary.returncode, 0, ordinary.stderr.decode(errors="replace"))
        self.assertEqual(strict.returncode, 2)
        self.assertIn(b"working tree", strict.stderr.lower())

    def test_tampered_signature_is_rejected(self):
        self.sign_head()
        note = self.read_note()
        signature = bytearray(base64.b64decode(note["signature"]))
        signature[0] ^= 0x01
        note["signature"] = base64.b64encode(signature).decode("ascii")
        self.write_note(note)

        result = self.verify("--pubkey", self.public_key_path)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"UNTRUSTED", result.stderr)

    def test_wrong_public_key_is_rejected(self):
        self.sign_head()
        unrelated = Ed25519PrivateKey.generate().public_key()
        wrong_key = self.base / "wrong-pub.pem"
        wrong_key.write_bytes(
            unrelated.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

        result = self.verify("--pubkey", wrong_key)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"UNTRUSTED", result.stderr)

    def test_fingerprint_cannot_be_spoofed_by_note_metadata(self):
        """
        Regression/security test: forged fingerprint metadata must be rejected.
        The expected fingerprint is independently derived from another key.
        """
        self.sign_head()
        victim_key = Ed25519PrivateKey.generate().public_key()
        victim_pem = victim_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        victim_raw = victim_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        import hashlib
        digest = hashlib.sha256(victim_raw).digest()[:16].hex().upper()
        victim_fingerprint = ":".join(
            digest[index:index + 4] for index in range(0, len(digest), 4)
        )

        note = self.read_note()
        note["fingerprint"] = victim_fingerprint
        # Keep the attacker's public key and signature. Only the unauthenticated
        # fingerprint label is replaced.
        self.write_note(note)

        result = self.verify("--fingerprint", victim_fingerprint)
        self.assertEqual(
            result.returncode,
            2,
            "SECURITY FAILURE: a signature made by a different key was accepted "
            "because the note's fingerprint label was trusted",
        )

    def make_portable_archive(self):
        """Export an attestation and assemble a source archive without .git."""
        attestation = self.base / "attestation"
        self.cli(
            "export", "--repo", self.repo, "--out", attestation,
            "--passphrase-fd", "0", input=self.passphrase,
        )

        archive = self.base / "archive"
        archive.mkdir()
        tar_data = run(["git", "archive", "--format=tar", "HEAD"], cwd=self.repo, env=self.env).stdout
        with tarfile.open(fileobj=io.BytesIO(tar_data), mode="r:") as source_archive:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                source_archive.extractall(archive)

        metadata = archive / ".reposign-export"
        metadata.mkdir()
        shutil.copy2(attestation / "manifest.json", metadata / "manifest.json")
        shutil.copy2(attestation / "manifest.sig", metadata / "manifest.sig")
        return archive, metadata

    def portable_verify(self, archive, metadata, *trust_args):
        return self.cli(
            "verify-directory", "--root", archive,
            "--manifest", metadata / "manifest.json",
            "--signature", metadata / "manifest.sig",
            *trust_args,
            check=False,
        )

    def test_portable_archive_verifies_without_git_metadata(self):
        archive, metadata = self.make_portable_archive()
        fingerprint = self.cli("fingerprint", "--repo", self.repo).stdout.decode().strip()
        result = self.portable_verify(archive, metadata, "--fingerprint", fingerprint)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertIn(b"without using .git", result.stdout)

    def test_portable_archive_rejects_modified_file(self):
        archive, metadata = self.make_portable_archive()
        (archive / "source.txt").write_bytes(b"attacker-modified content")
        fingerprint = self.cli("fingerprint", "--repo", self.repo).stdout.decode().strip()
        result = self.portable_verify(archive, metadata, "--fingerprint", fingerprint)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"content hash mismatch", result.stderr)

    def test_portable_archive_rejects_extra_file(self):
        archive, metadata = self.make_portable_archive()
        (archive / "injected.py").write_text("print('not signed')\n", encoding="utf-8")
        fingerprint = self.cli("fingerprint", "--repo", self.repo).stdout.decode().strip()
        result = self.portable_verify(archive, metadata, "--fingerprint", fingerprint)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"unsigned extra file", result.stderr)

    def test_hook_installation_does_not_overwrite_existing_hook(self):
        hooks_dir = Path(
            run(["git", "rev-parse", "--git-path", "hooks"], cwd=self.repo, env=self.env)
            .stdout.decode().strip()
        )
        if not hooks_dir.is_absolute():
            hooks_dir = self.repo / hooks_dir
        hooks_dir.mkdir(parents=True, exist_ok=True)
        hook = hooks_dir / "post-commit"
        hook.write_text("#!/bin/sh\necho existing-hook\n", encoding="utf-8")
        result = self.cli("install-hooks", "--repo", self.repo, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"would be overwritten", result.stderr)
        self.assertEqual(hook.read_text(encoding="utf-8"), "#!/bin/sh\necho existing-hook\n")

    def test_malformed_signature_base64_is_rejected_cleanly(self):
        self.sign_head()
        note = self.read_note()
        note["signature"] = "%%% definitely not base64 %%%"
        self.write_note(note)
        result = self.verify("--pubkey", self.public_key_path)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"UNTRUSTED", result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
