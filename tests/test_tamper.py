"""End-to-end tamper detection through the local pipeline (no SFTP).

Exercises sender.encrypt_and_manifest + receiver.verify_and_decrypt over a
staging->inbox copy, which is where all the defense-in-depth logic lives. The
SFTP hop is covered separately by the docker-gated integration test.
"""

from __future__ import annotations

import shutil

import pytest

from secure_transfer import receiver, sender
from secure_transfer.config import MANIFEST_NAME
from secure_transfer.synth_data import generate

pytestmark = pytest.mark.gpg


def _stage_to_inbox(paths):
    """Simulate transport: copy staged (encrypted) batch into the inbox."""
    for f in paths.staging.iterdir():
        if f.is_file():
            shutil.copy2(f, paths.inbox / f.name)


def test_clean_batch_delivers(demo_keyring, run_paths):
    generate(run_paths.outbox, hl7_count=3, csv_count=1)
    sender.encrypt_and_manifest(run_paths, gnupghome=demo_keyring)
    _stage_to_inbox(run_paths)

    res = receiver.verify_and_decrypt(run_paths, gnupghome=demo_keyring)
    assert res.ok, res.summary()
    assert res.manifest_signature_ok
    assert len(res.delivered) == 4
    assert not res.quarantined
    assert not res.alerts
    # Delivered plaintext round-trips to the original banner.
    from secure_transfer.synth_data import SYNTHETIC_BANNER

    for out in res.delivered:
        assert SYNTHETIC_BANNER in out.read_text()


def test_tampered_ciphertext_is_quarantined(demo_keyring, run_paths):
    generate(run_paths.outbox, hl7_count=3, csv_count=1)
    sender.encrypt_and_manifest(run_paths, gnupghome=demo_keyring)
    _stage_to_inbox(run_paths)

    # Corrupt one encrypted file in the inbox (simulates in-transit tamper).
    victim = next(f for f in run_paths.inbox.iterdir() if f.name.endswith(".gpg"))
    data = bytearray(victim.read_bytes())
    mid = len(data) // 2
    for i in range(mid, min(mid + 16, len(data))):
        data[i] ^= 0xFF
    victim.write_bytes(bytes(data))

    res = receiver.verify_and_decrypt(run_paths, gnupghome=demo_keyring)
    assert not res.ok
    assert res.manifest_signature_ok  # manifest itself untouched
    assert any("TAMPER DETECTED" in a and victim.name in a for a in res.alerts)
    assert (run_paths.quarantine / victim.name).exists()
    # The tampered file was NEVER decrypted.
    decrypted_name = victim.name[:-4]
    assert not (run_paths.delivered / decrypted_name).exists()
    # The other three files still delivered.
    assert len(res.delivered) == 3


def test_forged_manifest_quarantines_batch(demo_keyring, run_paths):
    generate(run_paths.outbox, hl7_count=2, csv_count=0)
    sender.encrypt_and_manifest(run_paths, gnupghome=demo_keyring)
    _stage_to_inbox(run_paths)

    # Attacker rewrites the manifest (without a valid signature over the change).
    # Change a digest so the manifest content no longer matches the signature.
    man_path = run_paths.inbox / MANIFEST_NAME
    text = man_path.read_text().replace('"digest": "', '"digest": "0', 1)
    man_path.write_text(text, encoding="utf-8")

    res = receiver.verify_and_decrypt(run_paths, gnupghome=demo_keyring)
    assert not res.ok
    assert res.manifest_signature_ok is False
    assert any("signature INVALID" in a for a in res.alerts)
    # Whole batch quarantined; nothing delivered.
    assert not res.delivered
    assert len(res.quarantined) >= 1


def test_missing_signature_refuses(demo_keyring, run_paths):
    generate(run_paths.outbox, hl7_count=1, csv_count=0)
    sender.encrypt_and_manifest(run_paths, gnupghome=demo_keyring)
    _stage_to_inbox(run_paths)
    # Drop the signature file.
    from secure_transfer.config import MANIFEST_SIG_NAME

    (run_paths.inbox / MANIFEST_SIG_NAME).unlink()

    res = receiver.verify_and_decrypt(run_paths, gnupghome=demo_keyring)
    assert not res.ok
    assert res.manifest_signature_ok is False
    assert any("signature missing" in a for a in res.alerts)
    assert not res.delivered


def test_unexpected_file_quarantined(demo_keyring, run_paths):
    generate(run_paths.outbox, hl7_count=2, csv_count=0)
    sender.encrypt_and_manifest(run_paths, gnupghome=demo_keyring)
    _stage_to_inbox(run_paths)
    # Smuggle an extra file not covered by the (signed) manifest.
    (run_paths.inbox / "smuggled.gpg").write_bytes(b"payload-not-in-manifest")

    res = receiver.verify_and_decrypt(run_paths, gnupghome=demo_keyring)
    assert not res.ok
    assert any("unexpected file smuggled.gpg" in a for a in res.alerts)
    assert (run_paths.quarantine / "smuggled.gpg").exists()
    # Legitimate files still delivered.
    assert len(res.delivered) == 2
