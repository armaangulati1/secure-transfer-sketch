#!/usr/bin/env bash
# 60-second end-to-end demo: clean transfer + tamper-in-transit alarm.
#
# Manages the docker SFTP container lifecycle, regenerates demo keys if missing,
# then runs the narrated demo (secure_transfer.demo). Sandboxed entirely to the
# repo: GNUPGHOME=keys/gpg, demo SSH keys in keys/sftp. Never touches ~/.gnupg
# or ~/.ssh.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
export GNUPGHOME="$REPO_ROOT/keys/gpg"
PY="$REPO_ROOT/.venv/bin/python"
[ -x "$PY" ] || PY=python3

echo "### secure-transfer-sketch demo ###"
echo "repo: $REPO_ROOT"
echo "GNUPGHOME (sandboxed): $GNUPGHOME"

# 1. Keys.
if [ ! -f "$REPO_ROOT/keys/sftp/clinic_ed25519.pub" ]; then
  echo ">> regenerating demo SFTP keypair"
  bash "$REPO_ROOT/scripts/regen_sftp_keys.sh"
fi
echo ">> ensuring demo GPG keyring"
bash "$REPO_ROOT/scripts/regen_gpg_keys.sh"

# 2. Container.
echo ">> starting SFTP container (docker compose up -d)"
docker compose up -d
echo ">> waiting for SFTP on 127.0.0.1:2222"
for i in $(seq 1 30); do
  if nc -z 127.0.0.1 2222 2>/dev/null; then echo "   SFTP is up"; break; fi
  sleep 1
  if [ "$i" -eq 30 ]; then echo "   ERROR: SFTP did not come up"; exit 1; fi
done
# Give sshd a beat to finish generating host keys.
sleep 2

# 3. Demo.
set +e
"$PY" -m secure_transfer.demo
DEMO_RC=$?
set -e

# 4. Teardown.
echo ">> stopping SFTP container (docker compose down)"
docker compose down

echo ">> demo exit code: $DEMO_RC"
exit $DEMO_RC
