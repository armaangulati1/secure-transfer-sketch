"""Shared pytest fixtures.

The gpg fixtures use the repo's sandboxed keyring (keys/gpg via GNUPGHOME),
which is gitignored and generated on demand. They are session-scoped so key
generation (a few seconds) happens once. The gpg-agent bound to the keyring is
killed at session teardown so it does not linger.
"""

from __future__ import annotations

import shutil
import socket

import pytest

from secure_transfer import crypto
from secure_transfer.config import (
    GNUPGHOME,
    GPG_BINARY,
    SFTP_HOST,
    SFTP_PORT,
    Paths,
)


def _gpg_available() -> bool:
    return shutil.which(GPG_BINARY) is not None or shutil.os.path.exists(GPG_BINARY)


def _sftp_available() -> bool:
    try:
        with socket.create_connection((SFTP_HOST, SFTP_PORT), timeout=2):
            return True
    except OSError:
        return False


@pytest.fixture(scope="session")
def demo_keyring():
    """Ensure the demo GPG keyring exists; yield its GNUPGHOME path."""
    if not _gpg_available():
        pytest.skip("gpg binary not available")
    crypto.generate_demo_keyring(GNUPGHOME)
    yield GNUPGHOME
    crypto.kill_agent(GNUPGHOME)


@pytest.fixture
def run_paths(tmp_path) -> Paths:
    """Isolated per-test working dirs under pytest's tmp_path."""
    return Paths(
        outbox=tmp_path / "clinic_outbox",
        staging=tmp_path / "clinic_staging",
        inbox=tmp_path / "processor_inbox",
        delivered=tmp_path / "processor_delivered",
        quarantine=tmp_path / "processor_quarantine",
    ).ensure()


@pytest.fixture
def sftp_up():
    """Skip a test unless the demo SFTP container is reachable."""
    if not _sftp_available():
        pytest.skip(f"SFTP not reachable at {SFTP_HOST}:{SFTP_PORT} (docker compose up)")
    return True
