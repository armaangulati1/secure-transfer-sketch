"""Full SFTP round-trip integration tests.

Gated on a live atmoz/sftp container (``docker compose up -d``) AND gpg. Both
the ``sftp_up`` and ``demo_keyring`` fixtures skip cleanly when unavailable, so
this file is a no-op in a CI environment without docker.

Each test uploads into a unique remote subdirectory so parallel/leftover runs
do not collide.
"""

from __future__ import annotations

import uuid

import pytest

from secure_transfer import receiver, sender, sftp_client
from secure_transfer.synth_data import SYNTHETIC_BANNER, generate

pytestmark = [pytest.mark.integration, pytest.mark.gpg]


@pytest.fixture
def remote_dir():
    return f"upload/it-{uuid.uuid4().hex[:8]}"


def test_full_roundtrip_over_sftp(sftp_up, demo_keyring, run_paths, remote_dir):
    generate(run_paths.outbox, hl7_count=3, csv_count=1)
    send_res = sender.send(run_paths, gnupghome=demo_keyring, remote_dir=remote_dir)
    assert len(send_res.uploaded) == 6  # 4 encrypted + manifest + signature

    recv_res = receiver.receive(run_paths, gnupghome=demo_keyring, remote_dir=remote_dir)
    assert recv_res.ok, recv_res.summary()
    assert len(recv_res.delivered) == 4
    assert not recv_res.quarantined
    for out in recv_res.delivered:
        assert SYNTHETIC_BANNER in out.read_text()


def test_tamper_in_transit_is_caught_over_sftp(sftp_up, demo_keyring, run_paths, remote_dir):
    generate(run_paths.outbox, hl7_count=3, csv_count=0)
    sender.send(run_paths, gnupghome=demo_keyring, remote_dir=remote_dir)

    # Attacker corrupts one encrypted file while it sits on the server.
    victim = "lab_result_001.hl7.gpg"
    sftp_client.corrupt_remote_file(victim, remote_dir=remote_dir)

    recv_res = receiver.receive(run_paths, gnupghome=demo_keyring, remote_dir=remote_dir)
    assert not recv_res.ok
    assert any("TAMPER DETECTED" in a and victim in a for a in recv_res.alerts)
    assert (run_paths.quarantine / victim).exists()
    assert not (run_paths.delivered / victim[:-4]).exists()
    assert len(recv_res.delivered) == 2
