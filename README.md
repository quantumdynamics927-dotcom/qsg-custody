# QSG Custody

**Beta pública.** Sin auditoría externa independiente. No usar como única
protección de datos críticos.

QSG Custody is a custody toolkit for encrypted evidence and detached ledger
signing.

- **Hybrid envelope:** ML-KEM-768 (FIPS 203) + ECDH P-256, SHA3-256 composite
  secret, HKDF-SHA256, AES-256-KW, and AES-256-GCM.
- **Keystore:** passphrase-protected ML-KEM-768, P-256, and ML-DSA-65 (FIPS 204)
  keys using PBKDF2-HMAC-SHA256 (600,000 iterations by default; Argon2id
  optional).
- **Ledger signing:** RFC 8785 JCS with floats rejected, RFC 9162 Merkle
  inclusion/consistency proofs, detached ML-DSA-65 heads, and an external
  rollback anchor.
- **Files and folders:** deterministic tar archives sealed with the v3
  envelope, with safe, non-escaping extraction.
- **Offline evidence bundles:** portable `.qsgevidence` packages that prove
  inclusion and integrity against a signed head without a keystore, passphrase,
  or network.
- **CLI:** `keystore`, `encrypt`, `decrypt`, `sign`, `verify`, `bundle`, and
  `doctor`.

AES-256-GCM is the authenticated encryption algorithm used for the data. AES-256 retains a large security margin against known quantum algorithms (Grover's algorithm roughly halves effective key strength); key establishment uses ML-KEM-768 (FIPS 203) combined with ECDH P-256. This is not a claim that AES-256 is quantum-safe or unbreakable.

There is no passphrase recovery. If you lose it, encrypted data cannot be
recovered.

Planned, not yet available: `/custody/` and `/v1/custody/`.

## Quickstart: files, folders and evidence bundles

```bash
# Encrypt a single file (only the public keystore is needed).
qsg-custody encrypt report.pdf --keystore ~/.qsg-custody/keystore.json
qsg-custody decrypt report.pdf.enc.json --output report.pdf

# Encrypt a folder as one deterministic archive.
qsg-custody encrypt ./evidence --keystore ~/.qsg-custody/keystore.json
qsg-custody decrypt evidence.dir.enc.json --output ./evidence-restored --force

# Create and verify an offline evidence bundle.
qsg-custody bundle create ./evidence --out evidence.qsgevidence \
  --passphrase-file pass.txt --include-raw
qsg-custody bundle verify evidence.qsgevidence --report text
```

A bundle demonstrates that the recorded files are included in an RFC 9162
Merkle tree and unchanged relative to a signed ML-DSA-65 head. It does not
demonstrate that the data is true, nor — without an external anchor — when it
existed. Verification runs fully offline and never opens the keystore. This is
still a beta, without an independent audit, distributed under `GPL-3.0-only`.

## Distribution policy

Only the wheel is published. The sdist is not a supported distribution
artifact; the wheel contains custody modules only. CI builds the wheel,
installs it outside the source tree, and exercises version, doctor, keystore,
encrypt/decrypt, sign, and verify.
