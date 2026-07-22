"""Sandboxed GnuPG operations: encrypt, decrypt, sign, verify.

Every call runs against an explicit ``GNUPGHOME`` (default ``keys/gpg`` in the
repo) and never the operator's ``~/.gnupg``. All calls are non-interactive
(``--batch``) and use loopback pinentry so the demo runs headless.

DEMO-ONLY: the generated keys have NO passphrase (``%no-protection``). That is
acceptable for a self-contained demo keyring and is called out loudly in the
README and RUNBOOK. A real deployment protects private keys with a passphrase
held in a secrets manager or on an HSM.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from .config import (
    CLINIC_EMAIL,
    CLINIC_UID,
    GNUPGHOME,
    GPG_BINARY,
    PROCESSOR_EMAIL,
    PROCESSOR_UID,
)


class GpgError(RuntimeError):
    pass


def _base_cmd(gnupghome: Path) -> list[str]:
    return [
        GPG_BINARY,
        "--homedir",
        str(gnupghome),
        "--batch",
        "--yes",
        "--pinentry-mode",
        "loopback",
    ]


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise GpgError(
            f"gpg failed (rc={proc.returncode})\ncmd: {' '.join(cmd)}\nstderr:\n{proc.stderr}"
        )
    return proc


def kill_agent(gnupghome: Path = GNUPGHOME) -> None:
    """Stop the gpg-agent bound to this homedir. Best-effort; ignores errors."""
    gpgconf = str(Path(GPG_BINARY).with_name("gpgconf"))
    subprocess.run(
        [gpgconf, "--homedir", str(gnupghome), "--kill", "gpg-agent"],
        capture_output=True,
        text=True,
    )


def generate_demo_keyring(gnupghome: Path = GNUPGHOME) -> None:
    """Generate the clinic (signing) and processor (encryption) demo keys.

    Idempotent: if both UIDs already exist, does nothing.
    """
    gnupghome.mkdir(parents=True, exist_ok=True)
    gnupghome.chmod(0o700)

    existing = list_uids(gnupghome)
    want = {CLINIC_EMAIL, PROCESSOR_EMAIL}
    if want.issubset(existing):
        return

    for uid in (CLINIC_UID, PROCESSOR_UID):
        email = uid.split("<")[1].rstrip(">")
        if email in existing:
            continue
        name = uid.split(" <")[0]
        params = (
            "%no-protection\n"
            "Key-Type: RSA\n"
            "Key-Length: 3072\n"
            "Subkey-Type: RSA\n"
            "Subkey-Length: 3072\n"
            f"Name-Real: {name}\n"
            f"Name-Email: {email}\n"
            "Expire-Date: 0\n"
            "%commit\n"
        )
        proc = subprocess.run(
            [GPG_BINARY, "--homedir", str(gnupghome), "--batch", "--generate-key"],
            input=params,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise GpgError(f"key generation failed for {uid}\nstderr:\n{proc.stderr}")


def list_uids(gnupghome: Path = GNUPGHOME) -> set[str]:
    """Return the set of key email addresses present in the keyring."""
    if not (gnupghome / "pubring.kbx").exists() and not any(gnupghome.glob("*.gpg")):
        return set()
    proc = subprocess.run(
        [GPG_BINARY, "--homedir", str(gnupghome), "--list-keys", "--with-colons"],
        capture_output=True,
        text=True,
    )
    emails: set[str] = set()
    for line in proc.stdout.splitlines():
        if line.startswith("uid:") or line.startswith("pub:"):
            parts = line.split(":")
            uid_field = parts[9]
            if "<" in uid_field and ">" in uid_field:
                emails.add(uid_field.split("<")[1].rstrip(">"))
    return emails


def export_public_key(email: str, out_path: Path, gnupghome: Path = GNUPGHOME) -> Path:
    """Export an ASCII-armored public key (safe to commit / share)."""
    proc = _run(_base_cmd(gnupghome) + ["--armor", "--export", email])
    out_path.write_text(proc.stdout, encoding="utf-8")
    return out_path


def encrypt_file(
    src: Path, dst: Path, *, recipient: str = PROCESSOR_EMAIL, gnupghome: Path = GNUPGHOME
) -> Path:
    """Encrypt ``src`` to ``recipient`` producing binary OpenPGP at ``dst``."""
    _run(
        _base_cmd(gnupghome)
        + ["--trust-model", "always", "--recipient", recipient, "--output", str(dst), "--encrypt",
           str(src)]
    )
    return dst


def decrypt_file(src: Path, dst: Path, *, gnupghome: Path = GNUPGHOME) -> Path:
    """Decrypt ``src`` to ``dst`` using whatever private key in the keyring matches."""
    _run(_base_cmd(gnupghome) + ["--output", str(dst), "--decrypt", str(src)])
    return dst


def sign_detached(
    src: Path, dst: Path, *, signer: str = CLINIC_EMAIL, gnupghome: Path = GNUPGHOME
) -> Path:
    """Create a detached ASCII-armored signature of ``src`` at ``dst``."""
    _run(
        _base_cmd(gnupghome)
        + ["--local-user", signer, "--armor", "--output", str(dst), "--detach-sign", str(src)]
    )
    return dst


def verify_detached(src: Path, sig: Path, *, gnupghome: Path = GNUPGHOME) -> bool:
    """Verify detached signature ``sig`` over ``src``. Returns True/False.

    A verification failure (bad or missing signature) returns False rather than
    raising, so callers can route to quarantine.
    """
    proc = subprocess.run(
        _base_cmd(gnupghome) + ["--verify", str(sig), str(src)],
        capture_output=True,
        text=True,
    )
    return proc.returncode == 0
