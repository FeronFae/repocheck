# Reposign

FeronFae's **Reposign** signs every git-tracked file of a repository with your Ed25519 key. Anyone with a copy can check that the files were signed by your key and haven't changed since, no matter where the repository is hosted.

Each check covers one version of the files (your current copy, or the commit or tag you choose), not the whole commit history.

# For Developers

## Setup (once per computer)

Requires Python 3.10+, git, and the Python `cryptography` package (`pip install cryptography`).

Keep `reposign.py` in a fixed folder outside your projects, for example `~/tools` (`C:\tools` on Windows). Use `python` on Windows and `python3` on most Linux distros.

    python3 ~/tools/reposign.py keygen

This creates two files in `~/.reposign/`:

| File | What to do with it |
|---|---|
| `private.pem` | **<ins>Secret</ins>. Back it up, never share or commit it!** |
| `public.pem` | Share it freely |

**On a second computer:** copy both files over securely instead of generating a new key!

## Share your key (once)

`keygen` prints your **fingerprint**, a 64-character ID of your public key. People need it (or your `public.pem`) to know a signature is really yours. Put it where others can tell it comes from **you**, for example:

- your profile bio (if the fingerprint fits here)
- a key repository shared in a trusted chatroom (add your `public.pem` or fingerprint)

<br />

❗*Using more than one place is better, because people can compare them for consistency!*

<br />

### ⚠️ In a shared key repository, **<ins>check who can edit it</ins>.** Anyone who can replace your key there **<ins>can pose as you</ins>.** ***Pick who you trust wisely!!***

## Per project (once)

Run inside the repository:

    python3 ~/tools/reposign.py readme
    python3 ~/tools/reposign.py sign --project my-project
    python3 ~/tools/reposign.py install-hook
    git commit -m "Add reposign signature"

Replace `my-project` with any name for this project. It is only a label stored in the signature, not a web address. Tell your users what it is if you want them to check it.

**You will be asked for your passphrase <ins>twice</ins>**: once by `sign`, and once by the commit.

## Daily use

Use `git add` and `git commit` as usual. The hook asks for your passphrase and signs.

- `git commit <file>` is refused. Use `git add <file>`, then `git commit`.
- Editors and GUI clients without a terminal can't show the passphrase prompt. Commit from a **terminal**. On Windows use **PowerShell** or **cmd**; the prompt may hang in the *Git Bash* window.
- `REPOSIGN_PASSPHRASE` skips the prompt, but any program running under your account can read it, so <ins>**be careful**</ins>.
- Rebases, cherry-picks, and merge conflicts can leave a stale or conflicting signature. Run `sign` and commit again.
- ⚠️ <ins>Edits made on [GitHub](https://github.com) are **not signed** and **will fail verification**!</ins>

<br />

# For Users

## Verifying a repository

**1. Get `reposign.py`** from a source you trust, not from the repository you are checking. Install the requirements listed under **Setup** (see above).

**2. Get the author's key** from their bio and/or the shared key repository. **Don't rely on the key or fingerprint inside the project you are checking:** <ins>a copycat can put their own there</ins>.

**3. Clone the project yourself** into an empty folder. "Download ZIP" does not work. Never verify a ready-made folder or archive containing `.git`, because its git settings can run programs on your computer.

    git clone <repository address> project-to-check

**4. Verify** from outside the project folder (don't `cd` into it), with whichever you got in step 2:

    python3 ~/tools/reposign.py verify --repo project-to-check --fingerprint <author's fingerprint>

or

    python3 ~/tools/reposign.py verify --repo project-to-check --pubkey <path to author's public.pem>

Keep the downloaded `public.pem` outside the project folder. Verifying does not make the code safe to run.

Optional: add `--project my-project` to check the project label, or `--rev <tag or commit>` to check a specific committed version.

## Reading the result

| Result | Exit code | Meaning |
|---|---|---|
| `OK: verified against ...` | 0 | Files match and were signed by the key you gave |
| An error message | 1 | Changed files, wrong signer, bad signature, or another problem |
| `UNTRUSTED: ...` | 2 | Files match the key inside the project, but you didn't supply the author's key |

# What this proves, and what it doesn't

It proves that the holder of the private key signed exactly these files.

It does **not** stop copying. Someone can delete `.reposign`, sign your files with their own key and claim them. It also does not prove you were first: the signing date comes from your own computer's clock.

For evidence of priority you need a date set by someone else:

- Push early to a host that records activity.
- Timestamp releases with [OpenTimestamps](https://opentimestamps.org). Copy `.reposign/manifest.json` and `manifest.sig` to an archive folder outside the repository, stamp the copy of the manifest, and keep all of it.