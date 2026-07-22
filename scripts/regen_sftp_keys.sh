#!/usr/bin/env bash
# Regenerate the DEMO-ONLY SFTP client keypair.
#
# DEMO-ONLY: these keys authenticate the demo clinic user to the local
# atmoz/sftp container. They are throwaway. The PRIVATE key is gitignored and
# must NEVER be committed. Only the PUBLIC key (clinic_ed25519.pub) is committed
# so the docker-compose mount has something to authorize.
#
# This writes ONLY into keys/sftp inside the repo. It does not touch ~/.ssh.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEYDIR="$REPO_ROOT/keys/sftp"
KEYFILE="$KEYDIR/clinic_ed25519"

mkdir -p "$KEYDIR"
rm -f "$KEYFILE" "$KEYFILE.pub"

ssh-keygen -t ed25519 -N "" -C "clinic@demo.local DEMO-ONLY-DO-NOT-REUSE" -f "$KEYFILE"
chmod 600 "$KEYFILE"
chmod 644 "$KEYFILE.pub"

echo "Wrote demo SFTP keypair:"
echo "  private (gitignored): $KEYFILE"
echo "  public  (committed):  $KEYFILE.pub"
