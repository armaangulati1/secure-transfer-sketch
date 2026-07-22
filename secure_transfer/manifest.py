"""SHA-256 integrity manifest generation and verification.

The manifest is the integrity source of truth for a batch. It records, for each
file that is uploaded, the SHA-256 of the exact bytes that were uploaded (the
ENCRYPTED bytes, so integrity is checked before anything is decrypted). The
manifest is itself signed by the clinic (see crypto.sign_detached), so an
attacker cannot silently rewrite it to match a tampered file.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from .config import MANIFEST_HASH_ALGO

_CHUNK = 1024 * 1024


def sha256_file(path: Path) -> str:
    """Streaming SHA-256 of a file's bytes as a lowercase hex digest."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class ManifestEntry:
    filename: str
    algo: str
    digest: str
    size_bytes: int


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    verified: list[str]
    missing: list[str]  # in manifest but not on disk
    tampered: list[str]  # present but digest mismatch
    unexpected: list[str]  # on disk but not in manifest

    def summary(self) -> str:
        return (
            f"ok={self.ok} verified={len(self.verified)} tampered={len(self.tampered)} "
            f"missing={len(self.missing)} unexpected={len(self.unexpected)}"
        )


def build_manifest(files: list[Path], *, batch_id: str | None = None) -> dict:
    """Build a manifest dict over the given files (hashing their current bytes)."""
    entries = [
        ManifestEntry(
            filename=f.name,
            algo=MANIFEST_HASH_ALGO,
            digest=sha256_file(f),
            size_bytes=f.stat().st_size,
        )
        for f in sorted(files, key=lambda p: p.name)
    ]
    return {
        "batch_id": batch_id or datetime.now(UTC).strftime("batch-%Y%m%dT%H%M%SZ"),
        "created_utc": datetime.now(UTC).isoformat(),
        "algo": MANIFEST_HASH_ALGO,
        "file_count": len(entries),
        "files": [asdict(e) for e in entries],
    }


def write_manifest(manifest: dict, path: Path) -> Path:
    """Write manifest as canonical JSON (sorted keys) so signatures are stable."""
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return path


def load_manifest(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_manifest(manifest: dict, directory: Path, *, strict_extra: bool = True) -> VerifyResult:
    """Verify files in ``directory`` against ``manifest``.

    ``strict_extra``: when True, files present in the directory but absent from
    the manifest are reported as ``unexpected`` and fail the batch. The manifest
    and its signature themselves are always ignored for the extra-file check.
    """
    verified: list[str] = []
    missing: list[str] = []
    tampered: list[str] = []

    expected = {e["filename"]: e for e in manifest["files"]}
    for name, entry in expected.items():
        fpath = directory / name
        if not fpath.exists():
            missing.append(name)
            continue
        actual = sha256_file(fpath)
        if actual == entry["digest"]:
            verified.append(name)
        else:
            tampered.append(name)

    unexpected: list[str] = []
    if strict_extra:
        from .config import MANIFEST_NAME, MANIFEST_SIG_NAME

        ignore = set(expected) | {MANIFEST_NAME, MANIFEST_SIG_NAME}
        for f in directory.iterdir():
            if f.is_file() and f.name not in ignore:
                unexpected.append(f.name)

    ok = not tampered and not missing and not unexpected
    return VerifyResult(
        ok=ok,
        verified=sorted(verified),
        missing=sorted(missing),
        tampered=sorted(tampered),
        unexpected=sorted(unexpected),
    )
