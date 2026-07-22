# RUNBOOK: secure-transfer-sketch

Operational runbook for the clinic-to-processor secure file transfer. This is a
demo, so paths and hosts are local, but the procedures are written the way a real
on-call would use them: what normal looks like, how to rotate keys, and exactly
what to do when integrity or transfer fails.

> Demo-scope reminders live in [README.md](README.md#demo-scope-read-this). The
> big ones: demo keys have no passphrase, the SFTP host key is trust-on-first-use,
> and clinic + processor keys share one local keyring. Do not carry those choices
> into anything real.

---

## 1. Normal operation

### What a healthy run looks like

Sender (clinic) side, per batch:

1. Plaintext files land in the outbox (`data/run/<tag>/clinic_outbox`).
2. Each file is PGP-encrypted to the processor key into staging.
3. A SHA-256 manifest is built over the encrypted files and signed by the clinic.
4. Encrypted files + `manifest.json` + `manifest.json.sig` are uploaded via SFTP.

Receiver (processor) side, per batch:

1. All objects are downloaded from the SFTP `upload/` dir into the inbox.
2. Manifest signature is verified (must be from the clinic).
3. Every ciphertext hash is checked against the manifest, before any decryption.
4. Verified files are decrypted into `delivered/`. Anything that fails any gate
   goes to `quarantine/` and raises an alert.

### Commands

```bash
# one-time: keys + venv
python3 -m venv .venv && source .venv/bin/activate && pip install -e ".[dev]"
bash scripts/regen_sftp_keys.sh
bash scripts/regen_gpg_keys.sh

# bring the transfer server up / down
docker compose up -d
docker compose down

# full narrated demo (clean + tamper), manages docker itself
bash scripts/run_demo.sh
```

### Healthy signals

- `run_demo.sh` exits `0`; both scenarios print `PASS`.
- Receiver summary shows `ok=True`, `tampered=0 missing=0 unexpected=0`, and
  `delivered` equals the file count.
- `quarantine/` is empty and `alerts` is empty on a clean batch.

---

## 2. Key rotation

Two independent key sets. Rotate them on a schedule and immediately on any
suspected compromise. Rotate one at a time and run a clean-batch test between.

### 2a. SFTP transport keypair (clinic -> server auth)

1. Regenerate: `bash scripts/regen_sftp_keys.sh`. This overwrites
   `keys/sftp/clinic_ed25519{,.pub}`. The private key stays gitignored.
2. Recreate the server so it picks up the new public key:
   `docker compose down && docker compose up -d`.
   (docker-compose mounts `clinic_ed25519.pub` into the user's authorized keys.)
3. Verify: `docker compose up -d && pytest -m integration`. A passing round trip
   confirms the new key authenticates.
4. In a real deployment: add the new public key to the server's authorized_keys
   BEFORE removing the old one, confirm the new key works, then remove the old
   one. Never leave a window with no working key.

### 2b. PGP encryption / signing keys (clinic sign, processor encrypt)

Because these protect confidentiality and authenticity, rotate with overlap so
in-flight batches keep verifying:

1. Generate the new keypair(s) in the keyring (the demo does both at once via
   `crypto.generate_demo_keyring`; in production generate per-party on the party's
   own machine).
2. Distribute the new PUBLIC keys to counterparties: the processor's new public
   key goes to the clinic (so it can encrypt to it); the clinic's new public key
   goes to the processor (so it can verify signatures).
3. Overlap window: keep the old private keys installed so any batch already
   encrypted to / signed by the old key still decrypts / verifies.
4. Cut over: clinic starts encrypting to the new processor key and signing with
   the new clinic key.
5. Retire: once no in-flight batch uses the old keys, revoke and remove them.
   Keep the revocation certificate (GnuPG writes one to `openpgp-revocs.d/`).

Rotation trigger events: scheduled interval, employee offboarding, any suspected
private-key exposure, or a counterparty reporting a verification failure that is
not explained by tampering.

---

## 3. Integrity failure response

An integrity alert means a file's signature or hash did not check out. Treat it
as potential tampering until proven otherwise. The pipeline has already failed
closed (the file is in `quarantine/` and was NOT decrypted or delivered), so
there is no rush to "fix" it by bypassing a check. Never do that.

### 3a. `TAMPER DETECTED ... ciphertext hash mismatch`

Meaning: a file's encrypted bytes do not match the signed manifest.

1. Do NOT decrypt or hand off the quarantined file. It is already isolated.
2. Confirm the manifest signature itself was valid (`sig_ok=True` in the
   summary). If the signature was valid but one file's hash failed, the manifest
   is trustworthy and exactly that file was altered or corrupted in transit.
3. Request retransmission of the affected file(s) from the clinic. Do not accept
   a "corrected manifest" for the same bytes; require a fresh signed batch.
4. Preserve the quarantined file and the alert log for investigation.
5. If retransmission also fails the check, escalate: this points at a persistent
   tamper or a broken transport, not a one-off flip.

### 3b. `manifest signature INVALID`

Meaning: the manifest cannot be proven to come from the clinic. The whole batch
is quarantined.

1. Do not trust any hash in that manifest; it may be attacker-authored.
2. Verify you hold the CURRENT clinic public key (a failed signature can also
   mean a key rotation you did not pick up, see section 2b). Confirm out of band.
3. If the key is current and the signature still fails, treat it as a forged or
   altered manifest. Contact the clinic through a separate channel and request a
   fresh signed batch. Escalate to security.

### 3c. `unexpected file ... not in manifest`

Meaning: a file is on the server that the signed manifest does not list. It could
be a smuggled payload or a leftover from a prior run.

1. The file is quarantined, not delivered. Do not open or execute it.
2. Confirm with the clinic whether it was intended. If not, treat the drop
   directory as possibly compromised and rotate SFTP credentials (section 2a).

### 3d. `file ... listed in manifest but missing`

Meaning: the manifest expects a file that did not arrive. Usually a truncated or
interrupted upload.

1. Request retransmission of the full batch.
2. If it recurs, check transport (section 4) and disk/quota on the server.

---

## 4. Transfer failure response

These are transport problems, not integrity problems. The data is not
necessarily compromised, but nothing was delivered.

### 4a. Cannot connect to the SFTP server

Symptoms: connection refused / timeout, integration tests skip with
"SFTP not reachable".

1. Is the container up? `docker compose ps`. If not: `docker compose up -d`.
2. Is the port mapped? `nc -z 127.0.0.1 2222` should succeed.
3. Container logs: `docker compose logs sftp`. Look for sshd errors or a failed
   authorized-keys mount.
4. On a real host: check network path, firewall, and that the server host key
   has not changed unexpectedly (an unexpected host-key change is itself a
   security event, investigate before trusting the new key).

### 4b. Authentication fails

Symptoms: `AuthenticationException`, permission denied.

1. Confirm the private key exists at `keys/sftp/clinic_ed25519` and matches the
   committed public key. If unsure, regenerate and recreate the server
   (section 2a).
2. Confirm the public key actually mounted into the container:
   `docker compose exec sftp cat /home/clinic/.ssh/keys/clinic_ed25519.pub`.

### 4c. Upload or download interrupted

Symptoms: partial batch, or a `missing` file alert on the receiver.

1. Re-run the sender for the whole batch. The manifest makes a partial batch
   detectable on the receiver, which is the point: a half-delivered batch fails
   the integrity check rather than being silently accepted.
2. There is no automatic retry/backoff in this demo (a stated limitation). In
   production, wrap `sftp_client` calls in a bounded retry with exponential
   backoff and idempotent re-upload (the manifest already makes re-processing
   safe).

---

## 5. Monitoring points

What to watch, and what "bad" looks like for each.

| Signal | Where | Alert when |
|--------|-------|-----------|
| Tamper alerts | receiver `alerts` / logs | any `TAMPER DETECTED` or `signature INVALID` |
| Quarantine growth | `quarantine/` file count | any file appears; sustained growth is an incident |
| Delivered vs expected | receiver summary `delivered` vs manifest `file_count` | mismatch on a batch that reported `sig_ok=True` |
| SFTP reachability | `nc -z host 2222` / connect timeouts | repeated connect failures |
| SFTP auth failures | server sshd logs | spikes (possible credential attack) |
| Host-key change | client known_hosts / TOFU cache | any unexpected change (investigate before trusting) |
| Key age | key metadata | past rotation interval, or an approaching expiry |
| Batch latency | send-to-deliver time | batches stalling in the inbox undelivered |

Escalation: a single tampered file is a retransmission event; a manifest
signature failure, an unexpected-file alert, or repeated tamper alerts across
batches is a security incident. Rotate SFTP credentials (2a) on any sign the drop
directory or transport is compromised, and PGP keys (2b) on any sign a private
key is exposed.

---

## 6. Recovery checklist (quick reference)

- [ ] Failing file is in `quarantine/`, not `delivered/` (pipeline failed closed)
- [ ] Manifest signature status known (`sig_ok` true/false) before deciding cause
- [ ] Current counterparty public keys confirmed (rule out a missed rotation)
- [ ] Retransmission requested for tampered/missing files (fresh SIGNED batch)
- [ ] Quarantined files and alert logs preserved for investigation
- [ ] Credentials rotated if transport or drop dir is suspected compromised
- [ ] Clean-batch test (`run_demo.sh` -> both PASS) after any key or server change
