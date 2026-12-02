# Reposign

A tool that signs every git commit in a repository with your Ed25519 key. Anyone with a copy can check that the commit — its files, its author, its message, and its place in history — was signed by your key and hasn't changed since, no matter where the repository is hosted.

Each check covers one commit (your current `HEAD`, or the commit or tag you choose), not the whole commit history.a

<br />

# For Developers

## Setup (once per computer)

Requires Python 3.10+, git, and the Python `cryptography` package (`pip install cryptography`).

Keep `reposign.py` in a fixed folder outside your projects, for example `~/tools` (`C:\tools` on Windows). Use `python` on Windows and `python3` on most Linux distros.

    python3 ~/tools/reposign.py keygen

This creates a **per-repository** key under `~/.reposign/keys/<repo-id>/`, where `<repo-id>` is derived from the repository's `remote.origin.url` (or its absolute path if there is no remote). Two files are written:

| File | What to do with it |
|---|---|
| `ed25519.pem` | **<ins>Secret</ins>. Back it up, never share or commit it!** |
| `pub.pem` | Share it freely |

To use **one key for all your repositories** instead of one per project (simpler, but a compromise affects every project), run:

    python3 ~/tools/reposign.py keygen --global

**On a second computer:** copy the key files over securely instead of generating a new key!

## Share your key (once)

`keygen` prints your **fingerprint**, a colon-separated ID of your public key. People need it (or your `pub.pem`) to know a signature is really yours. Put it where others can tell it comes from **you**, for example:

- your profile bio (if the fingerprint fits here)
- a key repository shared in a trusted chatroom (add your `pub.pem` or fingerprint)

<br />

❗*Using more than one place is better, because people can compare them for consistency!*



### ⚠️ In a shared key repository, **<ins>check who can edit it</ins>.** Anyone who can replace your key there **<ins>can pose as you</ins>.** ***Pick who you trust wisely!!***

<br />

## Per project (once)

Run inside the repository:

    python3 ~/tools/reposign.py install-hook
    git commit -m "Add reposign signature"

`install-hook` adds three hooks — `post-commit`, `post-merge`, and `post-rewrite` — so ordinary commits, merges, and `git rebase` all produce a signed note. No extra commit is needed: the signature is stored in `refs/notes/reposign`, not in the working tree.

**You will be asked for your passphrase <ins>once per commit</ins>** by the hook. To skip the prompt for unattended signing (hooks, CI, scripted commits), store the passphrase in the OS keyring:

    python3 -c 'import keyring, os; keyring.set_password("reposign", os.environ["USER"], "…")'

(Requires `pip install keyring`.) For scripts that cannot use the keyring, pass `--passphrase-fd <n>`.

## Daily use

Use `git add` and `git commit` as usual. The hooks sign automatically.

- `git commit <file>` is supported, because the hooks run **after** the commit exists.
- Editors and GUI clients without a terminal can't show the passphrase prompt. Commit from a **terminal**. On Windows use **PowerShell** or **cmd**.
- `REPOSIGN_PASSPHRASE` **has been removed**. Use the OS keyring or `--passphrase-fd`.
- Rebase, cherry-pick, and `git commit --amend` are signed by the `post-rewrite` hook. If a hook fails (e.g. no passphrase available), the commit still exists but is unsigned — run `verify` afterwards to confirm.
- ⚠️ <ins>Edits made on [GitHub](https://github.com) are **not signed** and **will fail verification**!</ins>

### Sharing signatures

Notes are a separate ref and are not pushed by default:

    git push origin refs/notes/reposign
    git fetch origin refs/notes/reposign:refs/notes/reposign

To do this automatically:

    git config --add remote.origin.push  refs/notes/reposign
    git config --add remote.origin.fetch '+refs/notes/reposign:refs/notes/reposign'

<br />

# For Users

## Verifying a repository

**1. Get `reposign.py`** from a source you trust, not from the repository you are checking. Install the requirements listed under **Setup** (see above).

**2. Get the author's key** from their bio and/or the shared key repository. **Don't rely on the key or fingerprint inside the project you are checking:** <ins>a copycat can put their own there</ins>.

**3. Clone the project yourself** into an empty folder. "Download ZIP" does not work. Never verify a ready-made folder or archive containing `.git`, because its git settings can run programs on your computer.

    git clone <repository address> project-to-check
    git -C project-to-check fetch origin refs/notes/reposign:refs/notes/reposign

**4. Verify** from outside the project folder (don't `cd` into it), with whichever you got in step 2:

    python3 ~/tools/reposign.py verify --repo project-to-check --fingerprint <author's fingerprint>

or

    python3 ~/tools/reposign.py verify --repo project-to-check --pubkey <path to author's public.pem>

Keep the downloaded `pub.pem` outside the project folder. Verifying does not make the code safe to run.

Optional: add `--rev <tag or commit>` to check a specific committed version, or `--strict` to also require that the working tree has no uncommitted changes.

## Reading the result

| Result | Exit code | Meaning |
|---|---|---|
| `OK <sha> (<date>)` | 0 | The commit is signed by the key you gave, and its tree matches the signed manifest. |
| Standard error | 1 | Bad invocation: key missing, unknown rev, network error fetching notes, etc. |
| `UNTRUSTED: ...` | 2 | No note, bad signature, mismatched tree, **or** you didn't supply the author's public key. `verify` fails closed: without `--fingerprint` or `--pubkey` it never trusts the key inside the note. |

Because code `2` is non-zero, `verify` works directly as a CI gate:

    python3 ~/tools/reposign.py verify --repo project-to-check --fingerprint "$EXPECTED_FP" || exit 1

<br />

# What this proves, and what it doesn't

It proves that the holder of the private key signed exactly this commit — its tree, its parents, its author, its committer, and its message — and that every file in that commit still has the bytes that were signed.

It does **not** stop copying. Someone can rewrite history, sign their own version with their own key, and claim it. It also does not prove you were first: the signing date comes from your own computer's clock.

For evidence of priority you need a date set by someone else:

- Push early to a host that records activity.
- Timestamp releases with [OpenTimestamps](https://opentimestamps.org). Export the note for the release commit (`git notes --ref=reposign show <sha> > manifest.note`) to a folder outside the repository, stamp `manifest.note`, and keep both.