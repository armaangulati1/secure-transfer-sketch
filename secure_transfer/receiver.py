"""Processor-side receiver pipeline with defense in depth.

Checks run in this order, and each gate fails closed to quarantine:
  1. Download encrypted files + manifest + signature over SFTP.
  2. Verify the manifest SIGNATURE (is this manifest really from the clinic?).
  3. Verify every file's SHA-256 against the manifest, BEFORE decrypting.
  4. Only for files that passed, decrypt them.
  5. Re-hash the decrypted plaintext is not meaningful against the ciphertext
     manifest, so step 4's gpg integrity check (OpenPGP MDC) is the per-file
     post-decryption integrity guard, and a decrypt failure also quarantines.

Anything that fails any gate is moved to quarantine and an alert is raised. The
pipeline never decrypts a file whose ciphertext hash did not match.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path

from . import crypto, sftp_client
from . import manifest as manifest_mod
from .config import (
    GNUPGHOME,
    MANIFEST_NAME,
    MANIFEST_SIG_NAME,
    Paths,
)


class IntegrityAlert(RuntimeError):
    """Raised (or collected) when a defense-in-depth gate fails."""


@dataclass
class ReceiveResult:
    downloaded: list[Path] = field(default_factory=list)
    manifest_signature_ok: bool = False
    integrity: manifest_mod.VerifyResult | None = None
    delivered: list[Path] = field(default_factory=list)
    quarantined: list[Path] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.manifest_signature_ok and not self.alerts

    def summary(self) -> str:
        integ = self.integrity.summary() if self.integrity else "integrity=not-run"
        return (
            f"ok={self.ok} sig_ok={self.manifest_signature_ok} {integ} "
            f"delivered={len(self.delivered)} quarantined={len(self.quarantined)} "
            f"alerts={len(self.alerts)}"
        )


def _quarantine(path: Path, dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    target = dest_dir / path.name
    shutil.move(str(path), str(target))
    return target


def verify_and_decrypt(paths: Paths, *, gnupghome: Path = GNUPGHOME) -> ReceiveResult:
    """Run the verification + decryption gates over an already-populated inbox."""
    paths.ensure()
    result = ReceiveResult()

    manifest_path = paths.inbox / MANIFEST_NAME
    sig_path = paths.inbox / MANIFEST_SIG_NAME

    if not manifest_path.exists():
        result.alerts.append("ALERT: manifest missing; cannot establish batch integrity")
        return result
    if not sig_path.exists():
        result.alerts.append("ALERT: manifest signature missing; refusing to trust manifest")
        _quarantine(manifest_path, paths.quarantine)
        return result

    # Gate 1: is the manifest authentic?
    result.manifest_signature_ok = crypto.verify_detached(
        manifest_path, sig_path, gnupghome=gnupghome
    )
    if not result.manifest_signature_ok:
        result.alerts.append(
            "ALERT: manifest signature INVALID; manifest may be forged or altered. "
            "Quarantining entire batch."
        )
        for f in list(paths.inbox.iterdir()):
            if f.is_file():
                result.quarantined.append(_quarantine(f, paths.quarantine))
        return result

    # Gate 2: do the ciphertext hashes match the (now-trusted) manifest?
    manifest = manifest_mod.load_manifest(manifest_path)
    integrity = manifest_mod.verify_manifest(manifest, paths.inbox)
    result.integrity = integrity

    for name in integrity.tampered:
        result.alerts.append(f"ALERT: TAMPER DETECTED on {name}; ciphertext hash mismatch")
        result.quarantined.append(_quarantine(paths.inbox / name, paths.quarantine))
    for name in integrity.missing:
        result.alerts.append(f"ALERT: file {name} listed in manifest but missing from inbox")
    for name in integrity.unexpected:
        result.alerts.append(
            f"ALERT: unexpected file {name} present but not in manifest; quarantining"
        )
        result.quarantined.append(_quarantine(paths.inbox / name, paths.quarantine))

    # Gate 3: decrypt only the files that passed the hash check.
    for name in integrity.verified:
        enc = paths.inbox / name
        out_name = name[:-4] if name.endswith(".gpg") else name + ".dec"
        out = paths.delivered / out_name
        try:
            crypto.decrypt_file(enc, out, gnupghome=gnupghome)
            result.delivered.append(out)
        except crypto.GpgError:
            # OpenPGP MDC / decryption failure is itself an integrity signal.
            result.alerts.append(
                f"ALERT: decryption/integrity (MDC) failure on {name}; quarantining"
            )
            if out.exists():
                out.unlink()
            result.quarantined.append(_quarantine(enc, paths.quarantine))

    return result


def receive(paths: Paths, *, gnupghome: Path = GNUPGHOME, **session_kw) -> ReceiveResult:
    """Full receiver pipeline: download then verify+decrypt."""
    paths.ensure()
    downloaded = sftp_client.download_dir(paths.inbox, **session_kw)
    result = verify_and_decrypt(paths, gnupghome=gnupghome)
    result.downloaded = downloaded
    return result


if __name__ == "__main__":
    from .config import default_paths

    res = receive(default_paths().ensure())
    print(res.summary())
    for a in res.alerts:
        print(a)
