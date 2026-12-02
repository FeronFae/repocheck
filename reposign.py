#!/usr/bin/env python3
"""REPOSIGN - FeronFae's tool to sign and verify every tracked file of a git repository (Ed25519).

Hashes are taken from the bytes git stores, not from the checked-out files, so Windows (CRLF) and Linux (LF) checkouts give the same result.

Exit codes: 
0 verified, 
1 verification failed or error,
2 signature is consistent but the signer was not checked.
"""

import argparse
import base64
import getpass
import hashlib
import json
import os
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
except ImportError:
    sys.exit("Missing dependency. Run: python -m pip install cryptography")

SIGDIR = ".reposign"
MANIFEST = f"{SIGDIR}/manifest.json"
SIGNATURE = f"{SIGDIR}/manifest.sig"
PUBKEY = f"{SIGDIR}/public.pem"
HOOK_MARK = "# installed by reposign"
README_START = "<!-- reposign:start -->"
README_END = "<!-- reposign:end -->"


class Fail(Exception):
    pass


def default_key():
    return Path(os.environ.get("REPOSIGN_KEY", Path.home() / ".reposign" / "private.pem"))


def find_git():
    """Locate git on PATH, never inside the current folder.

    Windows would otherwise run a git.exe planted in a downloaded repository.
    """
    name = "git.exe" if os.name == "nt" else "git"
    here = Path.cwd().resolve()
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        folder = Path(entry.strip('"'))
        if not folder.is_absolute():
            continue
        found = folder / name
        if found.is_file() and not found.resolve().is_relative_to(here):
            return str(found)
    raise Fail("git not found on PATH")


def git(root, *args, data=None):
    p = subprocess.run([find_git(), "-C", str(root), *args], input=data, capture_output=True)
    if p.returncode:
        raise Fail(f"git {args[0]} failed: {p.stderr.decode(errors='replace').strip()}")
    return p.stdout


def repo_root(start="."):
    return Path(os.fsdecode(git(start, "rev-parse", "--show-toplevel").rstrip(b"\r\n")))


def entries(root, rev=None):
    """Return {path: (mode, object_id)} from the index, or from a commit."""
    if rev:
        raw = git(root, "ls-tree", "-r", "-z", "--full-tree", rev)
    else:
        raw = git(root, "ls-files", "-s", "-z")
    result = {}
    for record in filter(None, raw.split(b"\0")):
        meta, path = record.split(b"\t", 1)
        fields = meta.decode().split()
        name = path.decode("utf-8", "surrogateescape")
        if rev:
            mode, oid = fields[0], fields[2]
        else:
            mode, oid, stage = fields
            if stage != "0":
                raise Fail(f"unresolved merge conflict: {name!r}")
        result[name] = (mode, oid)
    return result


def blobs(root, oids):
    """Read many git objects with a single git process."""
    oids = sorted(set(oids))
    if not oids:
        return {}
    out = git(root, "cat-file", "--batch", data="".join(o + "\n" for o in oids).encode())
    result, pos = {}, 0
    for oid in oids:
        end = out.index(b"\n", pos)
        header = out[pos:end].split()
        if len(header) != 3:
            raise Fail(f"missing git object {oid}")
        size = int(header[2])
        result[oid] = out[end + 1:end + 1 + size]
        pos = end + 2 + size
    return result


def file_table(root, listing):
    signed = {p: v for p, v in listing.items() if not p.startswith(SIGDIR + "/")}
    # mode 160000 is a submodule: its object id is the pinned commit
    data = blobs(root, [oid for mode, oid in signed.values() if mode != "160000"])
    table = {}
    for path, (mode, oid) in signed.items():
        digest = "commit:" + oid if mode == "160000" else hashlib.sha256(data[oid]).hexdigest()
        table[path] = {"mode": mode, "sha256": digest}
    return table


def raw_public(pub):
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fingerprint(pub):
    return hashlib.sha256(raw_public(pub)).hexdigest()


def public_pem(pub):
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def load_public(data):
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, Ed25519PublicKey):
        raise Fail("public key is not Ed25519")
    return key


def passphrase(prompt):
    value = os.environ.get("REPOSIGN_PASSPHRASE")
    return value if value is not None else getpass.getpass(prompt)


def load_private(path):
    if not path.is_file():
        raise Fail(f"no private key at {path} (run: reposign.py keygen)")
    data = path.read_bytes()
    try:
        key = serialization.load_pem_private_key(
            data, passphrase("Key passphrase: ").encode())
    except (ValueError, TypeError):
        raise Fail("wrong passphrase or unreadable private key")
    if not isinstance(key, Ed25519PrivateKey):
        raise Fail("private key is not Ed25519")
    return key


def cmd_keygen(args):
    path = args.key
    if path.exists():
        raise Fail(f"{path} already exists; refusing to overwrite it")
    first = passphrase("New passphrase: ")
    if "REPOSIGN_PASSPHRASE" not in os.environ and first != getpass.getpass("Repeat: "):
        raise Fail("passphrases do not match")
    if len(first) < 8:
        raise Fail("use a passphrase of at least 8 characters")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(first.encode()))
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    path.with_name("public.pem").write_bytes(public_pem(key.public_key()))
    print(f"Private key: {path}   (back it up, never commit it)")
    print(f"Public key:  {path.with_name('public.pem')}")
    print(f"Fingerprint: {fingerprint(key.public_key())}")
    print("Publish the fingerprint somewhere only you control.")


def cmd_sign(args):
    root = repo_root()
    key = load_private(args.key)
    listing = entries(root)

    # Keep the project name from the last signature unless a new one is given.
    project = args.project
    if not project and MANIFEST in listing:
        oid = listing[MANIFEST][1]
        project = json.loads(blobs(root, [oid])[oid]).get("project")
    project = project or root.name

    manifest = {
        "version": 1,
        "project": project,
        "signer": fingerprint(key.public_key()),
        "signed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "files": file_table(root, listing),
    }
    data = (json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode()
    (root / SIGDIR).mkdir(exist_ok=True)
    (root / MANIFEST).write_bytes(data)
    (root / SIGNATURE).write_bytes(base64.b64encode(key.sign(data)) + b"\n")
    (root / PUBKEY).write_bytes(public_pem(key.public_key()))
    git(root, "add", "-f", "--", MANIFEST, SIGNATURE, PUBKEY)
    print(f"Signed {len(manifest['files'])} files for project '{project}'.")
    unstaged = git(root, "diff", "--name-only").decode(errors="replace").split("\n")
    unstaged = [p for p in unstaged if p]
    if unstaged:
        print("Note: unstaged changes are NOT covered: " + ", ".join(unstaged))


def cmd_verify(args):
    root = repo_root(args.repo)
    listing = entries(root, args.rev)
    missing = [p for p in (MANIFEST, SIGNATURE, PUBKEY) if p not in listing]
    if missing:
        raise Fail("not signed, missing: " + ", ".join(missing))
    data = blobs(root, [listing[p][1] for p in (MANIFEST, SIGNATURE, PUBKEY)])
    manifest_bytes, sig, repo_pem = (data[listing[p][1]] for p in (MANIFEST, SIGNATURE, PUBKEY))

    trusted = None
    if args.pubkey:
        pub = load_public(Path(args.pubkey).read_bytes())
        trusted = "the public key you supplied"
    else:
        pub = load_public(repo_pem)
    if args.fingerprint:
        wanted = args.fingerprint.lower().replace(":", "").strip()
        if fingerprint(pub) != wanted:
            raise Fail(f"WRONG SIGNER: key fingerprint is {fingerprint(pub)}")
        trusted = "the fingerprint you supplied"

    try:
        pub.verify(base64.b64decode(sig), manifest_bytes)
    except (InvalidSignature, ValueError):
        raise Fail("BAD SIGNATURE: manifest was altered or signed by another key")

    manifest = json.loads(manifest_bytes)
    if args.project and manifest["project"] != args.project:
        raise Fail(f"WRONG PROJECT: signature belongs to '{manifest['project']}'")

    expected, actual = manifest["files"], file_table(root, listing)
    problems = [f"added:    {p!r}" for p in sorted(actual.keys() - expected.keys())]
    problems += [f"removed:  {p!r}" for p in sorted(expected.keys() - actual.keys())]
    problems += [f"modified: {p!r}" for p in sorted(actual.keys() & expected.keys())
                 if actual[p] != expected[p]]
    if not args.rev:
        dirty = git(root, "diff", "--name-only", "-z").split(b"\0")
        problems += [f"unstaged: {os.fsdecode(p)!r}" for p in dirty if p]
        extra = git(root, "ls-files", "-z", "--others", "--exclude-standard").split(b"\0")
        problems += [f"untracked: {os.fsdecode(p)!r}" for p in extra if p]
    if problems:
        raise Fail("FILES DO NOT MATCH THE SIGNATURE\n  " + "\n  ".join(problems))

    print(f"Project:     {manifest['project']}")
    print(f"Files:       {len(actual)}")
    print(f"Signed at:   {manifest['signed_at']} (signer's own clock)")
    print(f"Fingerprint: {fingerprint(pub)}")
    if trusted:
        print(f"OK: verified against {trusted}.")
        return 0
    print("UNTRUSTED: files match the key stored in this repo, but anyone can put\n"
          "their own key there. Re-run with --fingerprint or --pubkey.")
    return 2


def cmd_readme(args):
    """Add or refresh an ownership notice in README.md."""
    root = repo_root()
    pub_path = args.key.with_name("public.pem")
    if not pub_path.is_file():
        raise Fail(f"no public key at {pub_path}")
    block = (f"{README_START}\n## Authorship\n\n"
             "The files in this repository are signed with reposign (Ed25519).\n\n"
             f"Key fingerprint: `{fingerprint(load_public(pub_path.read_bytes()))}`\n"
             f"{README_END}")
    readme = root / "README.md"
    text = readme.read_bytes().decode("utf-8") if readme.exists() else ""
    if README_START in text and README_END in text:
        head, rest = text.split(README_START, 1)
        text = head + block + rest.split(README_END, 1)[1]
    else:
        text = (text.rstrip() + "\n\n" if text.strip() else "") + block + "\n"
    readme.write_bytes(text.encode("utf-8"))
    git(root, "add", "--", "README.md")
    print("README.md updated and staged (the whole file, including other edits).")


def cmd_hook(args):
    """Run by git: sign what is about to be committed."""
    index = os.environ.get("GIT_INDEX_FILE", "")
    if Path(index).name.startswith("next-index"):
        raise Fail("partial commits (git commit <file>) are not supported; "
                   "use git add, then git commit")
    args.project = None
    cmd_sign(args)


def cmd_install_hook(args):
    root = repo_root()
    hooks = Path(os.fsdecode(git(root, "rev-parse", "--git-path", "hooks").rstrip(b"\r\n")))
    if not hooks.is_absolute():
        hooks = root / hooks
    hooks.mkdir(parents=True, exist_ok=True)
    targets = [hooks / "pre-commit", hooks / "pre-merge-commit"]
    for hook in targets:
        if hook.exists() and HOOK_MARK not in hook.read_text(errors="replace"):
            raise Fail(f"{hook} already exists; add the reposign call to it by hand")
    # forward slashes work in the shell that Git for Windows uses for hooks
    command = " ".join(shlex.quote(Path(p).as_posix()) for p in (
        sys.executable, Path(__file__).resolve()))
    key = shlex.quote(args.key.resolve().as_posix())
    script = f"#!/bin/sh\n{HOOK_MARK}\nexec {command} hook --key {key}\n"
    for hook in targets:
        hook.write_bytes(script.encode())
        hook.chmod(0o755)
    print(f"Hooks installed in {hooks}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="reposign.py", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, func, text in (
            ("keygen", cmd_keygen, "create your key pair (once)"),
            ("sign", cmd_sign, "sign all staged and tracked files"),
            ("verify", cmd_verify, "check files against the signature"),
            ("readme", cmd_readme, "put your fingerprint in README.md"),
            ("install-hook", cmd_install_hook, "sign automatically on commit"),
            ("hook", cmd_hook, "used by git")):
        p = sub.add_parser(name, help=text)
        p.set_defaults(func=func)
        if name != "verify":
            p.add_argument("--key", type=Path, default=default_key())
        if name in ("sign", "verify"):
            p.add_argument("--project", help="project or website name")
        if name == "verify":
            p.add_argument("--repo", default=".", help="folder of the repository to check")
            p.add_argument("--fingerprint", help="the author's fingerprint")
            p.add_argument("--pubkey", help="the author's public.pem, obtained separately")
            p.add_argument("--rev", help="verify a commit or tag instead of the working copy")
    args = ap.parse_args(argv)
    try:
        return args.func(args) or 0
    except (Fail, OSError, ValueError, KeyError) as e:
        print(f"reposign: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())