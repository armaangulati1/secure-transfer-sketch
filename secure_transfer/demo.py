"""Narrated end-to-end demo: clean transfer, then a tamper-in-transit alarm.

Run via scripts/run_demo.sh (which manages the docker SFTP container). Assumes
the container is already up and the demo keyring exists.
"""

from __future__ import annotations

import shutil
import uuid

from . import crypto, receiver, sender, sftp_client
from .config import REPO_ROOT, default_paths


def _rule(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def _fresh_paths(tag: str):
    base = REPO_ROOT / "data" / "run" / tag
    if base.exists():
        shutil.rmtree(base)
    return default_paths(base).ensure()


def scenario_clean(remote_dir: str) -> bool:
    _rule("SCENARIO 1  Clean transfer (clinic -> SFTP -> processor)")
    from .synth_data import generate

    paths = _fresh_paths("clean")
    files = generate(paths.outbox, hl7_count=3, csv_count=1)
    print(f"[clinic]    generated {len(files)} synthetic files:")
    for f in files:
        print(f"            - {f.name} ({f.stat().st_size} bytes)")

    send_res = sender.send(paths, remote_dir=remote_dir)
    print(f"[clinic]    encrypted + signed manifest, uploaded {len(send_res.uploaded)} objects")
    print(f"            manifest: {send_res.manifest_path.name} + {send_res.signature_path.name}")

    recv_res = receiver.receive(paths, remote_dir=remote_dir)
    print(f"[processor] downloaded {len(recv_res.downloaded)} objects")
    print(f"[processor] manifest signature valid: {recv_res.manifest_signature_ok}")
    print(f"[processor] integrity: {recv_res.integrity.summary()}")
    print(f"[processor] delivered {len(recv_res.delivered)} decrypted files:")
    for d in recv_res.delivered:
        first_line = d.read_text().splitlines()[0]
        print(f"            - {d.name}  (first line: {first_line[:48]})")
    ok = recv_res.ok and len(recv_res.delivered) == 4 and not recv_res.quarantined
    print(f"[result]    CLEAN TRANSFER {'PASS' if ok else 'FAIL'}")
    return ok


def scenario_tamper(remote_dir: str) -> bool:
    _rule("SCENARIO 2  Tamper in transit (attacker flips bytes on the server)")
    from .synth_data import generate

    paths = _fresh_paths("tamper")
    generate(paths.outbox, hl7_count=3, csv_count=0)
    sender.send(paths, remote_dir=remote_dir)
    print("[clinic]    uploaded 3 encrypted files + signed manifest")

    victim = "lab_result_002.hl7.gpg"
    sftp_client.corrupt_remote_file(victim, remote_dir=remote_dir)
    print(f"[attacker]  flipped 16 bytes inside {victim} on the SFTP server")

    recv_res = receiver.receive(paths, remote_dir=remote_dir)
    print(f"[processor] manifest signature valid: {recv_res.manifest_signature_ok}")
    print(f"[processor] integrity: {recv_res.integrity.summary()}")
    print("[processor] ALERTS:")
    for a in recv_res.alerts:
        print(f"            !! {a}")
    print(f"[processor] quarantined {len(recv_res.quarantined)} file(s):")
    for q in recv_res.quarantined:
        print(f"            - {q.name} -> {q.parent.name}/")
    print(
        f"[processor] delivered {len(recv_res.delivered)} clean file(s); "
        "tampered file was NOT decrypted"
    )

    fired = any("TAMPER DETECTED" in a and victim in a for a in recv_res.alerts)
    quarantined = (paths.quarantine / victim).exists()
    not_decrypted = not (paths.delivered / victim[:-4]).exists()
    ok = fired and quarantined and not_decrypted and len(recv_res.delivered) == 2
    print(f"[result]    TAMPER ALARM {'FIRED CORRECTLY (PASS)' if ok else 'FAILED (FAIL)'}")
    return ok


def main() -> int:
    crypto.generate_demo_keyring()
    run_id = uuid.uuid4().hex[:8]
    ok1 = scenario_clean(f"upload/demo-clean-{run_id}")
    ok2 = scenario_tamper(f"upload/demo-tamper-{run_id}")
    _rule("DEMO SUMMARY")
    print(f"Scenario 1 (clean transfer):   {'PASS' if ok1 else 'FAIL'}")
    print(f"Scenario 2 (tamper detection): {'PASS' if ok2 else 'FAIL'}")
    crypto.kill_agent()
    return 0 if (ok1 and ok2) else 1


if __name__ == "__main__":
    raise SystemExit(main())
