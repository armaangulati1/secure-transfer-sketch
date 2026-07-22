"""Thin paramiko SFTP client used by both sender and receiver.

Key-based auth only (no passwords). The demo connects to the atmoz/sftp
container on 127.0.0.1:2222.

HOST-KEY NOTE (demo scope): the container regenerates its SSH host key on each
``docker compose up`` unless the host keys are persisted, so this client uses
``AutoAddPolicy`` (trust-on-first-use). A real deployment pins the server host
key in ``known_hosts`` and uses ``RejectPolicy``. This is called out in the
RUNBOOK monitoring section.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterator
from pathlib import Path

import paramiko

from .config import (
    SFTP_HOST,
    SFTP_PORT,
    SFTP_PRIVATE_KEY,
    SFTP_REMOTE_DIR,
    SFTP_USER,
)


@contextlib.contextmanager
def sftp_session(
    host: str = SFTP_HOST,
    port: int = SFTP_PORT,
    user: str = SFTP_USER,
    key_path: Path = SFTP_PRIVATE_KEY,
) -> Iterator[paramiko.SFTPClient]:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    pkey = paramiko.Ed25519Key.from_private_key_file(str(key_path))
    client.connect(
        hostname=host,
        port=port,
        username=user,
        pkey=pkey,
        look_for_keys=False,
        allow_agent=False,
        timeout=15,
    )
    sftp = client.open_sftp()
    try:
        yield sftp
    finally:
        sftp.close()
        client.close()


def _ensure_remote_dir(sftp: paramiko.SFTPClient, remote_dir: str) -> None:
    try:
        sftp.stat(remote_dir)
    except FileNotFoundError:
        sftp.mkdir(remote_dir)


def upload_files(files: list[Path], remote_dir: str = SFTP_REMOTE_DIR, **session_kw) -> list[str]:
    """Upload each file into ``remote_dir``. Returns remote paths."""
    remote_paths: list[str] = []
    with sftp_session(**session_kw) as sftp:
        _ensure_remote_dir(sftp, remote_dir)
        for f in files:
            remote = f"{remote_dir}/{f.name}"
            sftp.put(str(f), remote)
            remote_paths.append(remote)
    return remote_paths


def download_dir(local_dir: Path, remote_dir: str = SFTP_REMOTE_DIR, **session_kw) -> list[Path]:
    """Download every file from ``remote_dir`` into ``local_dir``."""
    local_dir.mkdir(parents=True, exist_ok=True)
    downloaded: list[Path] = []
    with sftp_session(**session_kw) as sftp:
        for name in sftp.listdir(remote_dir):
            remote = f"{remote_dir}/{name}"
            # Skip subdirectories; this demo is flat.
            if _is_dir(sftp, remote):
                continue
            local = local_dir / name
            sftp.get(remote, str(local))
            downloaded.append(local)
    return downloaded


def _is_dir(sftp: paramiko.SFTPClient, remote: str) -> bool:
    import stat

    return stat.S_ISDIR(sftp.stat(remote).st_mode)


def corrupt_remote_file(name: str, remote_dir: str = SFTP_REMOTE_DIR, **session_kw) -> None:
    """Deliberately flip bytes in a remote file to simulate in-transit tampering.

    Used only by the tamper demo. Overwrites the middle of the file with a
    marker so the on-disk bytes no longer match the manifest digest.
    """
    remote = f"{remote_dir}/{name}"
    with sftp_session(**session_kw) as sftp:
        with sftp.open(remote, "r") as fh:
            data = bytearray(fh.read())
        if not data:
            data = bytearray(b"\x00")
        mid = len(data) // 2
        # XOR a run of bytes so this is a real content change, not a truncation.
        for i in range(mid, min(mid + 16, len(data))):
            data[i] ^= 0xFF
        with sftp.open(remote, "w") as fh:
            fh.write(bytes(data))
