#!/usr/bin/env python3

"""
RepoSign — FeronFae's commit-bound, per-file attestation for Git repositories.

See readme.md for the threat model and usage.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

__version__ = "0.2.0"

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
except ImportError:  # pragma: no cover
    sys.stderr.write("reposign: the `cryptography` package is required\n")
    sys.stderr.write("           pip install cryptography\n")
    raise SystemExit(2)


SCHEMA = 2
NOTES_REF = "refs/notes/reposign"


class Fail(Exception):
    """A user-facing error."""


# ---------------------------------------------------------------------------
# git plumbing
# ---------------------------------------------------------------------------

def find_git(root: Path) -> str:
    override = os.environ.get("REPOSIGN_GIT")
    if override:
        return override
    exe = shutil.which("git")
    if not exe:
        raise Fail("git not found on PATH")
    try:
        Path(exe).resolve().relative_to(root.resolve())
    except ValueError:
        return exe
    raise Fail(f"refusing to run git from inside the repository: {exe}")


def git(
    root: Path,
    *args: str,
    input: Optional[bytes] = None,
    check: bool = True,
) -> bytes:
    exe = find_git(root)
    env = {
        "PATH": os.environ.get("PATH", ""),
        "LC_ALL": "C",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for key in ("HOME", "USERPROFILE", "SYSTEMROOT", "TMP", "TEMP", "TMPDIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    proc = subprocess.run(
        [exe, "-C", str(root), *args],
        input=input,
        capture_output=True,
        env=env,
    )
    if check and proc.returncode != 0:
        raise Fail(
            "git {} failed: {}".format(
                " ".join(args),
                proc.stderr.decode("utf-8", "replace").strip(),
            )
        )
    return proc.stdout


def repo_root(path: str) -> Path:
    start = Path(path or ".").resolve()
    try:
        out = git(start, "rev-parse", "--show-toplevel")
    except Fail:
        raise Fail(f"not inside a Git repository: {start}")
    return Path(out.decode("utf-8", "surrogateescape").strip()).resolve()


def resolve_commit(root: Path, rev: str) -> str:
    return git(root, "rev-parse", "--verify", f"{rev}^{{commit}}").strip().decode("ascii")


# ---------------------------------------------------------------------------
# key management
# ---------------------------------------------------------------------------

def key_root() -> Path:
    override = os.environ.get("REPOSIGN_KEY_DIR")
    if override:
        return Path(override).expanduser()
    home = os.environ.get("HOME") or os.environ.get("USERPROFILE")
    if home:
        return Path(home) / ".reposign" / "keys"
    return Path.home() / ".reposign" / "keys"


def repo_id(root: Path) -> str:
    """Stable per-repository identifier, used to namespace keys on disk."""
    remote = git(root, "config", "--get", "remote.origin.url", check=False).strip()
    seed = remote.decode("utf-8", "surrogateescape") if remote else str(root)
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


def default_key_path(root: Path) -> Path:
    return key_root() / repo_id(root) / "ed25519.pem"


def global_key_path() -> Path:
    return key_root() / "default" / "ed25519.pem"


def find_key(root: Path) -> Path:
    for candidate in (default_key_path(root), global_key_path()):
        if candidate.is_file():
            return candidate
    raise Fail(
        "no signing key for this repository; "
        "run `reposign keygen` (or `reposign keygen --global`)"
    )


def fingerprint(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    digest = hashlib.sha256(raw).digest()[:16]
    hexed = digest.hex().upper()
    return ":".join(hexed[i:i + 4] for i in range(0, len(hexed), 4))


def public_pem(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private_key(root: Path, passphrase_fd: Optional[int]) -> Ed25519PrivateKey:
    path = find_key(root)
    pem = path.read_bytes()
    passphrase: Optional[bytes]
    if b"ENCRYPTED" in pem.split(b"\n", 1)[0]:
        passphrase = read_passphrase(fd=passphrase_fd, confirm=False)
    else:
        passphrase = None
    try:
        key = serialization.load_pem_private_key(pem, password=passphrase)
    except (ValueError, TypeError) as exc:
        raise Fail(f"could not decrypt {path}: {exc}")
    if not isinstance(key, Ed25519PrivateKey):
        raise Fail(f"{path} is not an Ed25519 private key")
    return key


def load_public_key_pem(pem: bytes) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(pem)
    except ValueError as exc:
        raise Fail(f"invalid public key: {exc}")
    if not isinstance(key, Ed25519PublicKey):
        raise Fail("public key is not Ed25519")
    return key


def read_passphrase(*, fd: Optional[int], confirm: bool) -> bytes:
    if fd is not None:
        data = os.read(fd, 4096).rstrip(b"\r\n")
        if not data:
            raise Fail("empty passphrase from --passphrase-fd")
        return data

    try:
        import keyring  # type: ignore
    except ImportError:
        keyring = None

    if keyring is not None:
        try:
            stored = keyring.get_password("reposign", os.environ.get("USER") or "default")
        except Exception:
            stored = None
        if stored:
            return stored.encode("utf-8")

    try:
        pw = getpass.getpass("reposign passphrase: ")
    except (EOFError, OSError) as exc:
        raise Fail(f"cannot read passphrase ({exc}); use --passphrase-fd or configure keyring")
    if confirm:
        again = getpass.getpass("reposign passphrase (again): ")
        if pw != again:
            raise Fail("passphrases do not match")
    return pw.encode("utf-8")


def _harden_acl_windows(path: Path) -> None:
    user = os.environ.get("USERNAME")
    if not user:
        return
    try:
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F"],
            check=True,
            capture_output=True,
        )
    except Exception as exc:  # pragma: no cover
        print(f"warning: could not tighten ACL on {path}: {exc}", file=sys.stderr)


# ---------------------------------------------------------------------------
# manifest construction
# ---------------------------------------------------------------------------

@dataclass
class TreeEntry:
    path: bytes
    mode: str
    oid: str
    digest: str = ""


def _parse_commit(raw: bytes) -> dict:
    header, _, _body = raw.partition(b"\n\n")
    fields: dict[str, list[str]] = {}
    current: Optional[str] = None
    for line in header.split(b"\n"):
        if line.startswith(b" "):
            if current is not None:
                fields[current][-1] += "\n" + line.decode("utf-8", "replace")
            continue
        key, _, value = line.partition(b" ")
        current = key.decode("ascii")
        fields.setdefault(current, []).append(value.decode("utf-8", "replace"))
    return {
        "tree": (fields.get("tree") or [""])[0],
        "parents": fields.get("parent", []),
        "author": (fields.get("author") or [""])[0],
        "committer": (fields.get("committer") or [""])[0],
    }


def tree_entries(root: Path, treeish: str, *, fast: bool) -> list[TreeEntry]:
    raw = git(root, "ls-tree", "-r", "-z", "--full-tree", treeish)
    entries: list[TreeEntry] = []
    to_hash: list[TreeEntry] = []
    for chunk in raw.split(b"\0"):
        if not chunk:
            continue
        try:
            meta, path = chunk.split(b"\t", 1)
            mode_b, otype, oid_b = meta.split(b" ")
        except ValueError:
            raise Fail(f"malformed ls-tree output: {chunk!r}")
        mode = mode_b.decode("ascii")
        oid = oid_b.decode("ascii")
        if mode == "160000":
            entries.append(TreeEntry(path, mode, oid, f"commit:{oid}"))
            continue
        if otype != b"blob":
            raise Fail(f"unexpected tree entry {otype!r} at {path!r}")
        entry = TreeEntry(path, mode, oid)
        entries.append(entry)
        if not fast:
            to_hash.append(entry)

    if to_hash:
        payload = b"\n".join(e.oid.encode("ascii") for e in to_hash) + b"\n"
        out = git(root, "cat-file", "--batch", input=payload)
        offset = 0
        for entry in to_hash:
            nl = out.find(b"\n", offset)
            if nl < 0:
                raise Fail(f"truncated cat-file output for {entry.path!r}")
            parts = out[offset:nl].split(b" ")
            if len(parts) != 3 or parts[1] != b"blob":
                raise Fail(f"unexpected cat-file header for {entry.path!r}: {parts!r}")
            size = int(parts[2])
            start = nl + 1
            body = out[start:start + size]
            if len(body) != size:
                raise Fail(f"short read for {entry.path!r}")
            offset = start + size + 1
            entry.digest = "sha256:" + hashlib.sha256(body).hexdigest()

    for entry in entries:
        if not entry.digest:
            entry.digest = f"blob:{entry.oid}"

    entries.sort(key=lambda e: e.path)
    return entries


def build_manifest(root: Path, sha: str, *, fast: bool) -> dict:
    raw_commit = git(root, "cat-file", "commit", sha)
    parsed = _parse_commit(raw_commit)
    entries = tree_entries(root, parsed["tree"], fast=fast)
    return {
        "schema": SCHEMA,
        "commit": sha,
        "tree": parsed["tree"],
        "parents": parsed["parents"],
        "author": parsed["author"],
        "committer": parsed["committer"],
        "commit_object": base64.b64encode(raw_commit).decode("ascii"),
        "fast": fast,
        "files": [
            {
                "path": base64.b64encode(entry.path).decode("ascii"),
                "mode": entry.mode,
                "digest": entry.digest,
            }
            for entry in entries
        ],
        "signed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def canonical(manifest: dict) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")


# ---------------------------------------------------------------------------
# notes
# ---------------------------------------------------------------------------

def write_note(root: Path, sha: str, note: dict) -> None:
    body = json.dumps(note, sort_keys=True, separators=(",", ":")).encode("utf-8")
    git(root, "notes", f"--ref={NOTES_REF}", "add", "-f", "-F", "-", sha, input=body)


def read_note(root: Path, sha: str) -> Optional[dict]:
    proc = subprocess.run(
        [find_git(root), "-C", str(root), "notes", f"--ref={NOTES_REF}", "show", sha],
        capture_output=True,
    )
    if proc.returncode != 0:
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise Fail(f"corrupt note for {sha}: {exc}")


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def cmd_keygen(args) -> int:
    if args.global_:
        path = global_key_path()
    elif args.out:
        path = Path(args.out).expanduser().resolve()
    else:
        path = default_key_path(repo_root(args.repo))

    if path.exists() and not args.force:
        raise Fail(f"key already exists: {path} (use --force to overwrite)")

    if args.passphrase_fd is not None:
        passphrase = read_passphrase(fd=args.passphrase_fd, confirm=False)
    else:
        passphrase = read_passphrase(fd=None, confirm=True)

    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
    )

    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if not args.force else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)

    pub_path = path.with_name("pub.pem")
    pub_path.write_bytes(public_pem(key.public_key()))

    if os.name == "nt":
        _harden_acl_windows(path)

    fp = fingerprint(key.public_key())
    print(f"wrote       {path}")
    print(f"wrote       {pub_path}")
    print(f"fingerprint {fp}")
    print()
    print("Publish this fingerprint somewhere the people who will verify your")
    print("commits can reach it (your website, a signed email, a business card).")
    print("They will pass it to `reposign verify --fingerprint ...`.")
    return 0


def cmd_fingerprint(args) -> int:
    root = repo_root(args.repo)
    path = find_key(root)
    pub_path = path.with_name("pub.pem")
    if pub_path.is_file():
        print(fingerprint(load_public_key_pem(pub_path.read_bytes())))
        return 0
    passphrase = read_passphrase(fd=args.passphrase_fd, confirm=False)
    key = serialization.load_pem_private_key(path.read_bytes(), password=passphrase)
    if not isinstance(key, Ed25519PrivateKey):
        raise Fail("not an Ed25519 private key")
    print(fingerprint(key.public_key()))
    return 0


def cmd_sign(args) -> int:
    root = repo_root(args.repo)
    sha = resolve_commit(root, args.rev or "HEAD")
    manifest = build_manifest(root, sha, fast=args.fast)
    payload = canonical(manifest)

    key = load_private_key(root, args.passphrase_fd)
    signature = key.sign(payload)

    note = {
        "schema": SCHEMA,
        "fingerprint": fingerprint(key.public_key()),
        "pubkey": base64.b64encode(public_pem(key.public_key())).decode("ascii"),
        "payload": base64.b64encode(payload).decode("ascii"),
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    write_note(root, sha, note)

    if not args.quiet:
        print(f"signed {sha[:12]} ({note['fingerprint']})")
    return 0


def _resolve_trust(args, note: dict) -> Optional[Ed25519PublicKey]:
    if args.pubkey:
        return load_public_key_pem(Path(args.pubkey).expanduser().read_bytes())

    if args.fingerprint:
        expected = args.fingerprint.replace(":", "").strip().lower()
        actual = str(note.get("fingerprint", "")).replace(":", "").strip().lower()
        if not hmac.compare_digest(expected, actual):
            return None
        return load_public_key_pem(base64.b64decode(note["pubkey"]))

    if args.allow_embedded_key:
        return load_public_key_pem(base64.b64decode(note["pubkey"]))

    return None


def _stable(manifest: dict) -> dict:
    return {k: v for k, v in manifest.items() if k != "signed_at"}


def cmd_verify(args) -> int:
    root = repo_root(args.repo)
    sha = resolve_commit(root, args.rev or "HEAD")

    note = read_note(root, sha)
    if note is None:
        print(f"UNTRUSTED: no reposign signature for {sha[:12]}", file=sys.stderr)
        return 2

    if note.get("schema") != SCHEMA:
        print(f"UNTRUSTED: unsupported note schema {note.get('schema')!r}", file=sys.stderr)
        return 2

    trusted = _resolve_trust(args, note)
    if trusted is None:
        print(
            "UNTRUSTED: supply --pubkey or --fingerprint "
            "(or --allow-embedded-key to trust the key in the note)",
            file=sys.stderr,
        )
        return 2

    try:
        payload = base64.b64decode(note["payload"])
        signature = base64.b64decode(note["signature"])
        trusted.verify(signature, payload)
    except InvalidSignature:
        print("UNTRUSTED: signature does not match the manifest", file=sys.stderr)
        return 2

    signed = json.loads(payload)
    if signed.get("commit") != sha:
        claimed = str(signed.get("commit", "?"))[:12]
        print(
            f"UNTRUSTED: note is bound to {claimed}, not {sha[:12]}",
            file=sys.stderr,
        )
        return 2

    fresh = build_manifest(root, sha, fast=bool(signed.get("fast")))
    if _stable(signed) != _stable(fresh):
        print("UNTRUSTED: signed manifest does not match the commit contents", file=sys.stderr)
        return 2

    if args.strict:
        dirty = git(root, "status", "--porcelain", "--untracked-files=normal").strip()
        if dirty:
            print("UNTRUSTED: working tree has uncommitted changes", file=sys.stderr)
            return 2

    print(f"OK {sha[:12]} ({signed.get('signed_at')})")
    return 0


def _hook_body(python: str, self_path: str, root: Path, *, rewrite: bool) -> str:
    root_q = str(root).replace('"', '\\"')
    if rewrite:
        return (
            "#!/bin/sh\n"
            "# managed by reposign\n"
            "while read -r old new; do\n"
            '  [ -n "$new" ] && "{}" "{}" sign --quiet --repo "{}" --rev "$new" || true\n'
            "done\n"
        ).format(python, self_path, root_q)
    return (
        "#!/bin/sh\n"
        "# managed by reposign\n"
        '"{}" "{}" sign --quiet --repo "{}" --rev HEAD || true\n'
    ).format(python, self_path, root_q)


def cmd_install_hooks(args) -> int:
    root = repo_root(args.repo)
    hooks_dir = Path(git(root, "rev-parse", "--git-path", "hooks").strip().decode())
    hooks_dir.mkdir(parents=True, exist_ok=True)
    python = sys.executable or "python3"
    self_path = str(Path(__file__).resolve())

    for name, rewrite in (
        ("post-commit", False),
        ("post-merge", False),
        ("post-rewrite", True),
    ):
        path = hooks_dir / name
        path.write_text(_hook_body(python, self_path, root, rewrite=rewrite), encoding="utf-8")
        try:
            path.chmod(0o755)
        except OSError:
            pass
        print(f"installed {path}")

    print()
    print("For non-interactive signing in hooks, configure the OS keyring:")
    print("  pip install keyring")
    print('  python -c \'import keyring, os; keyring.set_password("reposign", os.environ["USER"], "...")\'')
    return 0


def cmd_uninstall_hooks(args) -> int:
    root = repo_root(args.repo)
    hooks_dir = Path(git(root, "rev-parse", "--git-path", "hooks").strip().decode())
    removed = 0
    for name in ("post-commit", "post-merge", "post-rewrite"):
        path = hooks_dir / name
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            if "managed by reposign" in text:
                path.unlink()
                print(f"removed {path}")
                removed += 1
    if removed == 0:
        print("nothing to remove")
    return 0


def cmd_migrate(args) -> int:
    """Remove the v0.1 `.reposign/` sidecar from the index and sign HEAD."""
    root = repo_root(args.repo)
    tracked = git(root, "ls-files", "--", ".reposign", check=False).strip()
    if tracked:
        git(root, "rm", "-r", "--cached", "--ignore-unmatch", "--", ".reposign")
        print("untracked .reposign/ from the index (working copy untouched)")
        print("commit the removal, then run `reposign migrate` again to sign")
        return 0
    args.rev = "HEAD"
    args.fast = False
    args.quiet = False
    return cmd_sign(args)


# ---------------------------------------------------------------------------
# cli
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reposign",
        description="Commit-bound, per-file attestation for Git repositories.",
    )
    parser.add_argument("--version", action="version", version=f"reposign {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def with_repo(p):
        p.add_argument("--repo", default=".", help="path inside the repository (default: .)")
        return p

    p = with_repo(sub.add_parser("keygen", help="create a signing key"))
    p.add_argument("--global", dest="global_", action="store_true",
                   help="create a single key reused across repositories")
    p.add_argument("--out", help="write the key to this path instead of the default")
    p.add_argument("--force", action="store_true", help="overwrite an existing key")
    p.add_argument("--passphrase-fd", type=int, default=None,
                   help="read the passphrase from this file descriptor")
    p.set_defaults(func=cmd_keygen)

    p = with_repo(sub.add_parser("fingerprint", help="print the local key fingerprint"))
    p.add_argument("--passphrase-fd", type=int, default=None)
    p.set_defaults(func=cmd_fingerprint)

    p = with_repo(sub.add_parser("sign", help="sign a commit"))
    p.add_argument("--rev", default="HEAD", help="commit to sign (default: HEAD)")
    p.add_argument("--fast", action="store_true",
                   help="use blob OIDs instead of SHA-256 of file contents")
    p.add_argument("--passphrase-fd", type=int, default=None)
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_sign)

    p = with_repo(sub.add_parser("verify", help="verify a commit"))
    p.add_argument("--rev", default="HEAD", help="commit to verify (default: HEAD)")
    p.add_argument("--pubkey", help="path to a trusted public key (PEM)")
    p.add_argument("--fingerprint", help="expected fingerprint, colon-separated")
    p.add_argument("--allow-embedded-key", action="store_true",
                   help="trust the public key embedded in the note (NOT recommended)")
    p.add_argument("--strict", action="store_true",
                   help="also require a clean working tree")
    p.set_defaults(func=cmd_verify)

    p = with_repo(sub.add_parser("install-hooks", help="install post-commit/merge/rewrite hooks"))
    p.set_defaults(func=cmd_install_hooks)

    p = with_repo(sub.add_parser("uninstall-hooks", help="remove reposign hooks"))
    p.set_defaults(func=cmd_uninstall_hooks)

    p = with_repo(sub.add_parser("migrate", help="migrate from the v0.1 .reposign/ sidecar"))
    p.add_argument("--passphrase-fd", type=int, default=None)
    p.set_defaults(func=cmd_migrate)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except Fail as exc:
        print(f"reposign: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("reposign: interrupted", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return 1


if __name__ == "__main__":
    raise SystemExit(main())