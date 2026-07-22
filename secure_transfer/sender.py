"""Clinic-side sender pipeline.

Steps, in order:
  1. Encrypt each plaintext file to the processor's public key (confidentiality).
  2. Build a SHA-256 manifest over the ENCRYPTED bytes (integrity).
  3. Sign the manifest with the clinic's key (authenticity of the manifest).
  4. Upload the encrypted files + manifest + signature over SFTP.

Integrity is computed over ciphertext so the receiver can verify hashes BEFORE
decrypting anything.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import crypto, sftp_client
from . import manifest as manifest_mod
from .config import (
    GNUPGHOME,
    MANIFEST_NAME,
    MANIFEST_SIG_NAME,
    PROCESSOR_EMAIL,
    Paths,
)


@dataclass
class SendResult:
    encrypted: list[Path]
    manifest_path: Path
    signature_path: Path
    uploaded: list[str]

    def summary(self) -> str:
        return (
            f"encrypted={len(self.encrypted)} manifest={self.manifest_path.name} "
            f"signature={self.signature_path.name} uploaded={len(self.uploaded)}"
        )


def encrypt_and_manifest(paths: Paths, *, gnupghome: Path = GNUPGHOME) -> SendResult:
    """Do the local half (encrypt + manifest + sign) without touching SFTP.

    Returns a SendResult with an empty ``uploaded`` list. Useful for tests and
    for the tamper demo, which needs the staging dir before upload.
    """
    paths.ensure()
    plaintext = sorted(p for p in paths.outbox.iterdir() if p.is_file())
    if not plaintext:
        raise ValueError(f"no files to send in {paths.outbox}")

    encrypted: list[Path] = []
    for src in plaintext:
        dst = paths.staging / (src.name + ".gpg")
        crypto.encrypt_file(src, dst, recipient=PROCESSOR_EMAIL, gnupghome=gnupghome)
        encrypted.append(dst)

    manifest = manifest_mod.build_manifest(encrypted)
    manifest_path = manifest_mod.write_manifest(manifest, paths.staging / MANIFEST_NAME)
    signature_path = crypto.sign_detached(
        manifest_path, paths.staging / MANIFEST_SIG_NAME, gnupghome=gnupghome
    )

    return SendResult(
        encrypted=encrypted,
        manifest_path=manifest_path,
        signature_path=signature_path,
        uploaded=[],
    )


def send(paths: Paths, *, gnupghome: Path = GNUPGHOME, **session_kw) -> SendResult:
    """Full sender pipeline including SFTP upload."""
    result = encrypt_and_manifest(paths, gnupghome=gnupghome)
    to_upload = result.encrypted + [result.manifest_path, result.signature_path]
    uploaded = sftp_client.upload_files(to_upload, **session_kw)
    result.uploaded = uploaded
    return result


if __name__ == "__main__":
    from .config import default_paths

    crypto.generate_demo_keyring()
    res = send(default_paths().ensure())
    print(res.summary())
