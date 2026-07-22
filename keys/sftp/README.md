# SFTP demo keys

`clinic_ed25519.pub` is a **DEMO-ONLY** public key, committed so docker-compose
can authorize the demo `clinic` user. The matching PRIVATE key
(`clinic_ed25519`) is **gitignored** and regenerated locally.

Regenerate the pair:

```
bash scripts/regen_sftp_keys.sh
```

These keys authenticate only to the local throwaway container. Never reuse them
anywhere real.
