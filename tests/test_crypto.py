"""GPG encrypt/decrypt/sign/verify against the sandboxed demo keyring."""

from __future__ import annotations

import pytest

from secure_transfer import crypto
from secure_transfer.synth_data import SYNTHETIC_BANNER, generate

pytestmark = pytest.mark.gpg


def test_encrypt_decrypt_roundtrip(demo_keyring, tmp_path):
    src = generate(tmp_path, hl7_count=1, csv_count=0)[0]
    original = src.read_bytes()
    enc = tmp_path / (src.name + ".gpg")
    crypto.encrypt_file(src, enc, gnupghome=demo_keyring)

    # Ciphertext must differ from plaintext and not leak the banner.
    ct = enc.read_bytes()
    assert ct != original
    assert SYNTHETIC_BANNER.encode() not in ct

    out = tmp_path / "decrypted.hl7"
    crypto.decrypt_file(enc, out, gnupghome=demo_keyring)
    assert out.read_bytes() == original


def test_sign_and_verify_detached(demo_keyring, tmp_path):
    payload = tmp_path / "manifest.json"
    payload.write_text('{"batch_id": "x"}', encoding="utf-8")
    sig = tmp_path / "manifest.json.sig"
    crypto.sign_detached(payload, sig, gnupghome=demo_keyring)
    assert crypto.verify_detached(payload, sig, gnupghome=demo_keyring) is True


def test_verify_fails_on_altered_payload(demo_keyring, tmp_path):
    payload = tmp_path / "manifest.json"
    payload.write_text('{"batch_id": "x"}', encoding="utf-8")
    sig = tmp_path / "manifest.json.sig"
    crypto.sign_detached(payload, sig, gnupghome=demo_keyring)
    # Tamper with the signed payload after signing.
    payload.write_text('{"batch_id": "TAMPERED"}', encoding="utf-8")
    assert crypto.verify_detached(payload, sig, gnupghome=demo_keyring) is False


def test_decrypt_fails_on_corrupt_ciphertext(demo_keyring, tmp_path):
    src = generate(tmp_path, hl7_count=1, csv_count=0)[0]
    enc = tmp_path / (src.name + ".gpg")
    crypto.encrypt_file(src, enc, gnupghome=demo_keyring)
    data = bytearray(enc.read_bytes())
    # Flip bytes in the encrypted payload body.
    for i in range(len(data) // 2, min(len(data) // 2 + 16, len(data))):
        data[i] ^= 0xFF
    enc.write_bytes(bytes(data))
    out = tmp_path / "out"
    with pytest.raises(crypto.GpgError):
        crypto.decrypt_file(enc, out, gnupghome=demo_keyring)


def test_export_public_key_is_armored(demo_keyring, tmp_path):
    from secure_transfer.config import PROCESSOR_EMAIL

    out = tmp_path / "pub.asc"
    crypto.export_public_key(PROCESSOR_EMAIL, out, gnupghome=demo_keyring)
    text = out.read_text()
    assert "BEGIN PGP PUBLIC KEY BLOCK" in text
    assert "PRIVATE" not in text
