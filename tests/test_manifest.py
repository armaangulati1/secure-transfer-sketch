"""Manifest generation and verification (pure, no gpg / no docker needed)."""

from __future__ import annotations

from secure_transfer import manifest as m
from secure_transfer.synth_data import generate


def _make_files(directory, n=3):
    files = generate(directory, hl7_count=n, csv_count=0)
    return files


def test_sha256_file_stable(tmp_path):
    p = tmp_path / "a.txt"
    p.write_bytes(b"synthetic-bytes")
    d1 = m.sha256_file(p)
    d2 = m.sha256_file(p)
    assert d1 == d2
    assert len(d1) == 64  # sha256 hex
    # Known-answer: sha256("synthetic-bytes")
    import hashlib

    assert d1 == hashlib.sha256(b"synthetic-bytes").hexdigest()


def test_build_and_verify_ok(tmp_path):
    files = _make_files(tmp_path)
    man = m.build_manifest(files)
    assert man["file_count"] == len(files)
    assert man["algo"] == "sha256"
    res = m.verify_manifest(man, tmp_path)
    assert res.ok, res.summary()
    assert set(res.verified) == {f.name for f in files}
    assert not res.tampered and not res.missing and not res.unexpected


def test_verify_detects_tamper(tmp_path):
    files = _make_files(tmp_path)
    man = m.build_manifest(files)
    # Corrupt one file after the manifest was built.
    victim = files[0]
    victim.write_bytes(victim.read_bytes() + b"TAMPERED")
    res = m.verify_manifest(man, tmp_path)
    assert not res.ok
    assert victim.name in res.tampered
    assert victim.name not in res.verified


def test_verify_detects_missing(tmp_path):
    files = _make_files(tmp_path)
    man = m.build_manifest(files)
    files[1].unlink()
    res = m.verify_manifest(man, tmp_path)
    assert not res.ok
    assert files[1].name in res.missing


def test_verify_detects_unexpected(tmp_path):
    files = _make_files(tmp_path)
    man = m.build_manifest(files)
    (tmp_path / "smuggled.gpg").write_bytes(b"not-in-manifest")
    res = m.verify_manifest(man, tmp_path)
    assert not res.ok
    assert "smuggled.gpg" in res.unexpected


def test_manifest_roundtrip_json(tmp_path):
    files = _make_files(tmp_path)
    man = m.build_manifest(files, batch_id="batch-fixed")
    path = m.write_manifest(man, tmp_path / "manifest.json")
    loaded = m.load_manifest(path)
    assert loaded == man
    assert loaded["batch_id"] == "batch-fixed"
