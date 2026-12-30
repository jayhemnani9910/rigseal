"""Sign and verify lockfiles with an SSH key, the same way git signs commits (ssh-keygen -Y)."""

from __future__ import annotations

import os
import subprocess
from functools import cache
from pathlib import Path

NAMESPACE = "rigseal"


class SignError(Exception):
    pass


CHECK_SECONDS = 5  # each takes milliseconds, but a repo's signer list can hold a pattern that ssh-keygen never gets through


def _git_config(key: str, cwd: Path | None = None) -> str | None:
    cwd = cwd if cwd and cwd.is_dir() else None
    try:
        out = subprocess.run(["git", "config", "--get", key], cwd=cwd, capture_output=True, encoding="utf-8", errors="replace", check=False, timeout=CHECK_SECONDS)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    return out.stdout.strip() or None


def identity(cwd: Path | None = None) -> str:
    """Who is approving: git user.email, else the OS user."""
    return _git_config("user.email", cwd) or os.environ.get("USER") or "unknown"


INLINE = ("key::", "ssh-", "ecdsa-", "sk-")


def signing_key(explicit: Path | None, cwd: Path | None = None) -> Path | None:
    """--key, then $RIGSEAL_SIGNING_KEY, then git's SSH user.signingkey. None means sign nothing."""
    if explicit:
        return explicit
    if os.environ.get("RIGSEAL_SIGNING_KEY"):
        return Path(os.environ["RIGSEAL_SIGNING_KEY"]).expanduser()
    if _git_config("gpg.format", cwd) == "ssh" and (key := _git_config("user.signingkey", cwd)):
        return None if key.startswith(INLINE) else Path(key).expanduser()
    return None


def inline_key(cwd: Path | None = None) -> bool:
    """Git is set to sign with a key written into its config, not a file. 1Password sets it up this way."""
    return _git_config("gpg.format", cwd) == "ssh" and (_git_config("user.signingkey", cwd) or "").startswith(INLINE)


def _ssh_keygen(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(["ssh-keygen", *args], capture_output=True, encoding="utf-8", errors="replace", check=False, **kwargs)
    except OSError as e:
        raise SignError(f"cannot run ssh-keygen: {e}") from e
    except subprocess.TimeoutExpired as e:
        raise SignError("checking the signature took too long, so it does not count") from e


def sign(path: Path, key: Path) -> Path:
    """Write <path>.sig. The key may be the private key or its .pub (ssh-agent then holds the private half)."""
    sig = path.with_name(path.name + ".sig")
    sig.unlink(missing_ok=True)
    out = _ssh_keygen(["-Y", "sign", "-n", NAMESPACE, "-f", str(key), str(path)])
    if out.returncode != 0 or not sig.exists():
        raise SignError(f"signing {path} with {key} failed: {' '.join(out.stderr.split())}")
    return sig


@cache  # asked for more than once in a run, and deriving it from a private key can prompt for the passphrase
def public_key(key: Path) -> str:
    """The public half of `key`: the .pub given or beside it, else derived from the private key."""
    for path in (key, key.with_name(key.name + ".pub")):
        if path.suffix == ".pub" and path.is_file():
            return path.read_text(encoding="utf-8").strip()
    out = _ssh_keygen(["-y", "-f", str(key)])
    if out.returncode != 0:
        raise SignError(f"cannot read the public key of {key}: {' '.join(out.stderr.split())}")
    return out.stdout.strip()


def listed_as(signers: Path, key: Path, who: str) -> str:
    """The email under which `signers` has this key, if it doesn't list `who`: git's email can differ from repo to repo."""
    try:
        lines = [line.split() for line in signers.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
    except (OSError, UnicodeDecodeError):
        return who
    if any(who in line[0].split(",") for line in lines):
        return who
    try:
        public = public_key(key).split()[1:2]
    except SignError:  # ssh-agent may still sign with it
        return who
    names = [name for line in lines if public and public[0] in line for name in line[0].split(",") if not any(ch in name for ch in '*?!"')]
    return names[0] if names else who


def verify(path: Path, signer: str, allowed_signers: Path) -> None:
    """Raise SignError unless <path>.sig is a valid signature by `signer` listed in allowed_signers."""
    sig = path.with_name(path.name + ".sig")
    if not allowed_signers.is_file():
        raise SignError(f"no allowed signers file at {allowed_signers}")
    with path.open("rb") as data:
        out = _ssh_keygen(["-Y", "verify", "-f", str(allowed_signers), "-I", signer, "-n", NAMESPACE, "-s", str(sig)], stdin=data, timeout=CHECK_SECONDS)
    if out.returncode != 0:
        intact(path)  # says so if the file itself is not what was signed
        why = " ".join(out.stderr.split())  # such as a key that expired or is listed for another namespace
        raise SignError(f"bad signature on {path}: {signer} signed it, but {allowed_signers} does not list that email with this key" + (f" ({why})" if why else ""))


def intact(path: Path) -> None:
    """Raise SignError unless <path>.sig is a signature over this very file, whoever made it."""
    with path.open("rb") as data:
        out = _ssh_keygen(["-Y", "check-novalidate", "-n", NAMESPACE, "-s", str(path.with_name(path.name + ".sig"))], stdin=data, timeout=CHECK_SECONDS)
    if out.returncode != 0:
        raise SignError(f"bad signature on {path}: {' '.join((out.stderr.strip() or out.stdout).split())}. After a merge, run `rigseal approve` to sign it again")


def allowed_signers_for(default: Path, cwd: Path | None = None) -> Path:
    """`default` if it exists, else git's gpg.ssh.allowedSignersFile, else `default` (verify then fails clearly)."""
    if default.is_file():
        return default
    git_file = _git_config("gpg.ssh.allowedSignersFile", cwd)
    return Path(git_file).expanduser() if git_file else default
