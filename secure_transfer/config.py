"""Central configuration and path resolution for the demo.

Everything is sandboxed to the repository directory. The GPG keyring lives in
``keys/gpg`` via ``GNUPGHOME`` and never touches the operator's default
``~/.gnupg``. The SSH demo keys live in ``keys/sftp`` and never touch
``~/.ssh``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# Repo root = parent of the secure_transfer package directory.
REPO_ROOT = Path(__file__).resolve().parent.parent

GPG_BINARY = os.environ.get("SECURE_TRANSFER_GPG", "/opt/homebrew/bin/gpg")

# Sandboxed keyring. Overridable for hermetic tests via GNUPGHOME.
GNUPGHOME = Path(os.environ.get("GNUPGHOME", REPO_ROOT / "keys" / "gpg"))

# Demo identities. The clinic SIGNS the manifest; the processor is the
# ENCRYPTION recipient. Two separate keys on purpose, so the demo shows both
# confidentiality (encrypt-to-recipient) and authenticity (sign-manifest).
CLINIC_UID = "Demo Clinic <clinic@demo.local>"
CLINIC_EMAIL = "clinic@demo.local"
PROCESSOR_UID = "Demo Processor <processor@demo.local>"
PROCESSOR_EMAIL = "processor@demo.local"

# SFTP demo endpoint (docker-compose maps container 22 -> host 2222).
SFTP_HOST = os.environ.get("SECURE_TRANSFER_SFTP_HOST", "127.0.0.1")
SFTP_PORT = int(os.environ.get("SECURE_TRANSFER_SFTP_PORT", "2222"))
SFTP_USER = os.environ.get("SECURE_TRANSFER_SFTP_USER", "clinic")
# atmoz/sftp chroots the user to /home/<user>; "upload" is the writable mount.
SFTP_REMOTE_DIR = os.environ.get("SECURE_TRANSFER_SFTP_DIR", "upload")

SFTP_PRIVATE_KEY = REPO_ROOT / "keys" / "sftp" / "clinic_ed25519"
SFTP_PUBLIC_KEY = REPO_ROOT / "keys" / "sftp" / "clinic_ed25519.pub"

MANIFEST_NAME = "manifest.json"
MANIFEST_SIG_NAME = "manifest.json.sig"
MANIFEST_HASH_ALGO = "sha256"


@dataclass(frozen=True)
class Paths:
    """Working directories for one run. All under the repo, all overridable."""

    outbox: Path  # clinic side: plaintext staged for send
    staging: Path  # clinic side: encrypted files + manifest before upload
    inbox: Path  # processor side: downloaded encrypted files + manifest
    delivered: Path  # processor side: verified + decrypted plaintext
    quarantine: Path  # processor side: anything that failed a check

    def ensure(self) -> Paths:
        for p in (self.outbox, self.staging, self.inbox, self.delivered, self.quarantine):
            p.mkdir(parents=True, exist_ok=True)
        return self


def default_paths(base: Path | None = None) -> Paths:
    base = base or (REPO_ROOT / "data" / "run")
    return Paths(
        outbox=base / "clinic_outbox",
        staging=base / "clinic_staging",
        inbox=base / "processor_inbox",
        delivered=base / "processor_delivered",
        quarantine=base / "processor_quarantine",
    )
