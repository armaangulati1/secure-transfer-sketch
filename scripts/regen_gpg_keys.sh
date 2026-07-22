#!/usr/bin/env bash
# Regenerate the DEMO-ONLY GPG keyring (clinic signing key + processor
# encryption key) inside keys/gpg via GNUPGHOME.
#
# DEMO-ONLY: keys are generated with NO passphrase (%no-protection) so the demo
# runs headless. The entire keyring is gitignored and never committed. This
# script drives the same code path the pipeline uses (crypto.generate_demo_keyring).
#
# It sets GNUPGHOME to keys/gpg and NEVER touches the operator's ~/.gnupg.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export GNUPGHOME="$REPO_ROOT/keys/gpg"
PY="$REPO_ROOT/.venv/bin/python"
[ -x "$PY" ] || PY=python3

mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"

"$PY" - <<'PYEOF'
from secure_transfer import crypto
from secure_transfer.config import GNUPGHOME, CLINIC_EMAIL, PROCESSOR_EMAIL
from pathlib import Path

crypto.generate_demo_keyring(GNUPGHOME)
# Export public keys as shareable artifacts (safe to inspect; still gitignored).
crypto.export_public_key(CLINIC_EMAIL, GNUPGHOME / "clinic_public.asc", GNUPGHOME)
crypto.export_public_key(PROCESSOR_EMAIL, GNUPGHOME / "processor_public.asc", GNUPGHOME)
print("keyring UIDs:", sorted(crypto.list_uids(GNUPGHOME)))
crypto.kill_agent(GNUPGHOME)
PYEOF

echo "Wrote demo GPG keyring under: $GNUPGHOME (gitignored)"
