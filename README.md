# QSG Custody

**Public beta.** No independent external audit. Do not use as the sole protection for critical data.

QSG Custody is a custody toolkit for encrypted evidence and detached ledger
signing.

- **Hybrid envelope:** hybrid ML-KEM-768 + ECDH P-256 key establishment, SHA3-256 combiner, HKDF-SHA256, AES-256-KW, and AES-256-GCM.
- **Keystore:** passphrase-protected ML-KEM-768, P-256, and ML-DSA-65 (FIPS 204)
  keys using PBKDF2-HMAC-SHA256 (600,000 iterations by default; Argon2id
  optional).
- **Ledger signing:** RFC 8785 JCS with floats rejected, RFC 9162 Merkle
  inclusion/consistency proofs, detached ML-DSA-65 heads, and a local
  anti-rollback anchor file.
- **Files and folders:** deterministic tar archives sealed with the v3
  envelope, with safe, non-escaping extraction.
- **Offline evidence bundles:** portable `.qsgevidence` packages that prove
  inclusion and integrity against a signed head without a keystore, passphrase,
  or network.
- **Scientific lab profile:** deterministic `.qsgevidence` bundles for FASTA,
  spectrum CSV, and simulation JSON, with a float-free JCS manifest, raw-file
  SHA-256 digests, RFC 9162 inclusion proofs, and an ML-DSA-65 signed head.
- **CLI:** `keystore`, `encrypt`, `decrypt`, `sign`, `verify`, `bundle`, and
  `doctor`.

AES-256-GCM is the authenticated encryption algorithm used for the data. AES-256 retains a large security margin against known quantum algorithms (Grover's algorithm roughly halves effective key strength); key establishment uses ML-KEM-768 (FIPS 203) combined with ECDH P-256. This is not a claim that AES-256 is quantum-safe or unbreakable.

There is no passphrase recovery. If you lose it, encrypted data cannot be
recovered.

Today there is no independent external anchor. The anti-rollback anchor is a
local file.

Planned, not yet available: the managed /v1/custody/ API. The /custody/ page documents the local toolkit.

## Security

pqcrypto 1.0.0 is used only for SLH-DSA (FIPS 205) checkpoint verification. It has not had a formal third-party security audit.

`pqcrypto` is an optional `checkpoints` extra, not a core dependency: receipt
(ML-DSA) verification works without it, and checkpoint verification raises a
clear install hint when it is absent. To install the backend with every pqcrypto
1.0.0 file pinned by SHA-256:

```bash
pip install --require-hashes -r constraints/checkpoints.txt
```

The `constraints/checkpoints.txt` file ships in the source distribution
(`qsg_custody-0.7.0b5.tar.gz`), so the pinned install works from an unpacked
sdist without cloning the repository. The wheel does not carry it; use the
`checkpoints` extra below when installing from the wheel.

or let the package resolve it:

```bash
pip install 'qsg-custody[checkpoints]'
```

## Installation

QSG Custody requires Python 3.12 or newer.

```bash
pip install --pre qsg-custody
qsg-custody --version
```

## Quickstart: files, folders and evidence bundles

Create `pass.txt` with your passphrase on one line, and keep it out of version
control.

```bash
# Create the keystore once.
qsg-custody keystore init --keystore ~/.qsg-custody/keystore.json \
  --passphrase-file pass.txt

# Encrypt a single file (only the public keystore is needed).
qsg-custody encrypt report.pdf --keystore ~/.qsg-custody/keystore.json

# Commands that open the keystore read the same passphrase file.
qsg-custody decrypt report.pdf.enc.json --output report.pdf \
  --passphrase-file pass.txt

# Encrypt a folder as one deterministic archive.
qsg-custody encrypt ./evidence --keystore ~/.qsg-custody/keystore.json
qsg-custody decrypt evidence.dir.enc.json --output ./evidence-restored \
  --force --passphrase-file pass.txt

# Create and verify an offline evidence bundle.
qsg-custody bundle create ./evidence --out evidence.qsgevidence \
  --passphrase-file pass.txt --include-raw
qsg-custody bundle verify evidence.qsgevidence --report text
```

A bundle demonstrates that the recorded files are included in an RFC 9162
Merkle tree and unchanged relative to a signed ML-DSA-65 head. It does not
demonstrate that the data is true, nor, without an external anchor, when it
existed. Verification runs fully offline and never opens the keystore. This is still a beta, without an independent audit, distributed under `AGPL-3.0-only`. See the Licensing section below.

## Scientific lab profile

`qsg-custody bundle lab` packages local scientific artifacts into a
deterministic, verifiable `.qsgevidence` archive. Inputs may be FASTA, spectrum
CSV/TSV, simulation JSON, or any other file; the profile records the artifact
bytes and an extension-based media type without parsing the scientific content.

```bash
qsg-custody bundle lab ./measurements --out measurements.qsgevidence \
  --passphrase-file pass.txt \
  --metadata instrument=sim-alpha \
  --metadata temperature_milli_kelvin=298150

qsg-custody bundle verify measurements.qsgevidence --report json
```

Per-file metadata can be supplied with `--metadata-file`:

```json
{
  "bundle": {"instrument": "sim-alpha", "temperature_milli_kelvin": 298150},
  "files": {
    "reference.fasta": {"sample_id": "S-1", "replicate": 1},
    "spectra/peaks.csv": {"replicate": 2}
  }
}
```

The manifest is canonical RFC 8785 JCS without floats: metadata values must be
integers or exact strings. Artifacts are ordered by relative POSIX path, a
context leaf binds the profile, domain schema, and bundle metadata, and each
artifact leaf binds its path, media type, raw size, and raw SHA-256 digest. The
raw bytes are always included. A fixed set of files and metadata therefore
produces the same Merkle root regardless of file creation order or metadata
insertion order. The head is signed with ML-DSA-65 using the lab domain schema
as the ML-DSA context, and every leaf carries an RFC 9162 inclusion proof.

Use `bundle verify --pinned-fingerprint <sha256>` to compare the signing key
with an ML-DSA-65 fingerprint obtained through an independent channel. Without
a pin, the embedded public key proves internal integrity and inclusion only; it
does not establish who signed the bundle.

**Scope.** The lab profile seals integrity, inclusion, and offline
traceability. It does **not** establish scientific truth, validate an
experimental method, certify a measurement, or constitute external
certification, accreditation, or trusted timestamping. The profile remains
beta, without an external audit or external time/witness anchoring.
Verification is byte-level: it does not parse or validate FASTA, FASTQ, or any
other scientific format. It is not a GDPR/RGPD compliance mechanism and does
not replace the legal, consent, anonymization, or transfer requirements that
apply to human sequence data.

## Distribution policy

CI builds the wheel, installs it outside the source tree, and exercises version, doctor, keystore, encrypt/decrypt, sign, and verify.

## Licensing

Copyright 2026 Peter Matejka.

QSG Custody is dual-licensed. It is available under the GNU Affero General Public License, version 3 only (`AGPL-3.0-only`). If you distribute QSG Custody, whether modified or unmodified, you must meet the source and notice requirements of that license. If you modify it and enable users to interact with your modified version remotely through a computer network, you must also offer those users the Corresponding Source. See [LICENSE](https://github.com/quantumdynamics927-dotcom/qsg-custody/blob/main/LICENSE) and [LICENSING.md](https://github.com/quantumdynamics927-dotcom/qsg-custody/blob/main/LICENSING.md).

A commercial license is available only through a separate written agreement with Peter Matejka for embedding QSG Custody in proprietary software, redistributing it without AGPL obligations, or deploying it in hosted services. It covers only the rights held by the copyright holder of QSG Custody; third-party dependencies remain subject to their own licenses. For commercial licensing, contact `contact@quantumsecuregateway.com`.

QSG Custody is a public beta and is provided "as is", without warranty. The commercial license does not by itself include support, a service level agreement, or any warranty.
