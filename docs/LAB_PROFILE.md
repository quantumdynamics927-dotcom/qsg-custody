# Lab evidence profile

`qsg-custody bundle lab` creates a deterministic `.qsgevidence` archive for
local scientific artifacts. It reuses the custody primitives already in this
repository and adds no new cryptography and no scientific model.

## Scope and non-claims

A successful verification proves:

- every recorded artifact is present under `raw/` and hashes to the SHA-256
  digest in the signed Merkle tree;
- the artifact paths, media types, sizes, and caller metadata are bound to the
  same signed tree;
- the manifest is canonical RFC 8785 JCS and contains no floats;
- the tree head is signed by the ML-DSA-65 key whose public fingerprint is
  recorded, under the ML-DSA context `qsg-custody/lab-evidence/v1`, and every
  leaf has a valid RFC 9162 inclusion proof;
- when `--pinned-fingerprint` is supplied, the signing key matches a
  fingerprint obtained through an independent channel;
- verification ran entirely offline, without a keystore, passphrase, or
  network access.

A successful verification does **not** prove:

- that the data is scientifically true or physically meaningful;
- that the acquisition method, instrument calibration, or analysis code is
  valid;
- that the bundle was created at a particular wall-clock time without an
  external anchor;
- that any external body certified, accredited, audited, or witnessed the
  result;
- the identity of the signer when no external fingerprint pin is supplied.

The profile is content-agnostic. It does not parse FASTA, CSV, TSV, or JSON
payloads and does not add physics, units, or simulation semantics.

## Signer identity and pinning

`verify_lab_bundle(..., pinned_fingerprint=...)` and
`qsg-custody bundle verify --pinned-fingerprint <sha256>` compare the public
key embedded in the bundle with an ML-DSA-65 SHA-256 fingerprint obtained
through an independent channel. A mismatch returns `SIGNER_MISMATCH` and the
report records `external_pin_mismatch`.

Without a pin, the embedded public key proves that the head, proofs, manifest,
and raw bytes are internally consistent and unchanged. It does **not** establish
who signed the bundle, because an attacker who replaces the whole bundle can
also replace the embedded public key.

## Domain separation

The lab head is signed with ML-DSA-65 using the lab domain schema bytes
(`qsg-custody/lab-evidence/v1`) as the ML-DSA context. The standard ledger head
uses the separate ledger context. The Merkle root also commits to a context
leaf containing the same `domain_schema`. A lab head signature therefore does
not verify as a standard ledger head, and a standard head signature does not
verify as a lab head, preventing cross-profile replay.

## Beta and data-protection limits

This profile is beta and has no external audit. It does not provide external
time anchoring or an external witness. Verification is byte-level: it checks
hashes and signatures, not FASTA/FASTQ syntax, record structure, alignments, or
any other scientific semantics. It is not a GDPR/RGPD compliance mechanism and
does not replace the legal basis, consent, anonymization, access-control, or
transfer requirements that apply to human sequence data. Those obligations
remain with the data controller and the scientific reviewers.

## Bundle layout

| Member | Content |
| --- | --- |
| `manifest.json` | Canonical JCS manifest. |
| `head.json` | Canonical JCS RFC 9162 tree head. |
| `head.sig` | Detached ML-DSA-65 signature over `head.json`. |
| `public_key.json` | ML-DSA-65 public key and its SHA-256 fingerprint. |
| `proofs.json` | One RFC 9162 inclusion proof per leaf. |
| `raw/<path>` | Original artifact bytes, always included. |

The archive is a deterministic PAX tar: entries are sorted by name, timestamps
are zero, ownership is anonymous, and names are validated relative POSIX paths.
Extraction outside a destination directory is not part of verification.

## Manifest

Top-level fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `bundle_format_version` | integer | `2` for this profile. |
| `profile` | string | `LAB_SCIENTIFIC_V1`. |
| `domain_schema` | string | `qsg-custody/lab-evidence/v1`. |
| `crypto_suite` | string | `ML-DSA-65-RFC9162-SHA256`. |
| `log_id` | string | Signed head log identifier. |
| `tree_size` | integer | Number of leaves: one context leaf plus one per artifact. |
| `merkle_root_sha256` | string | RFC 9162 root, lowercase SHA-256 hex. |
| `head_sha256` | string | SHA-256 of the canonical head bytes. |
| `signer_mldsa65_fingerprint` | string | SHA-256 of the raw ML-DSA-65 public key. |
| `context_leaf` | object | Leaf index 0; binds profile, schema, suite, and bundle metadata. |
| `artifacts` | array | Leaf records, indices `1..n`, sorted by path. |
| `evidence_status` | string | `COMPLETE` because raw artifacts are included. |
| `raw_included` | boolean | Always `true`. |
| `missing_raw` | array | Always empty. |

`context_leaf`:

```json
{
  "index": 0,
  "kind": "lab-context",
  "profile": "LAB_SCIENTIFIC_V1",
  "domain_schema": "qsg-custody/lab-evidence/v1",
  "crypto_suite": "ML-DSA-65-RFC9162-SHA256",
  "bundle_metadata": {"instrument": "sim-alpha", "temperature_milli_kelvin": 298150}
}
```

Each artifact record:

```json
{
  "index": 1,
  "kind": "artifact",
  "path": "reference.fasta",
  "media_type": "text/x-fasta",
  "raw_sha256": "…64 lowercase hex…",
  "raw_size": 1234,
  "metadata": {"sample_id": "S-1", "replicate": 1}
}
```

Metadata is a flat mapping. Keys are non-empty strings; values are integers
within the I-JSON safe range or exact strings. Floats, booleans, `null`, nested
objects, and arrays are rejected before signing.

## Determinism

For a fixed set of files and metadata:

1. artifacts are sorted by relative POSIX path;
2. `index` values are assigned sequentially;
3. dict keys are sorted by RFC 8785 JCS;
4. leaf bytes contain only raw digests, sizes, paths, media types, and
   metadata, never randomized ciphertext;
5. no timestamp enters the Merkle root.

Two independent runs therefore produce the same Merkle root, the same
`manifest.json`, `proofs.json`, `head.json`, and `public_key.json`. The ML-DSA-65
signature may differ if the implementation uses randomized signing; the signed
head and the root remain identical. Passing `--signed-at-utc` also makes the
head reproducible.

## Verification results

`bundle verify` dispatches automatically: format version `2` uses the lab
verifier, and format version `1` keeps the standard evidence-bundle behavior.
The stable result codes are:

`OK`, `MALFORMED_BUNDLE`, `UNSUPPORTED_BUNDLE_VERSION`, `UNKNOWN_PROFILE`,
`DOMAIN_SCHEMA_MISMATCH`, `UNKNOWN_SUITE`, `SIGNATURE_INVALID`,
`HEAD_MISMATCH`, `ROOT_MISMATCH`, `INCLUSION_FAIL`, `TAMPERED_FILE`,
`MISSING_FILE`, `UNEXPECTED_FILE`, `SIGNER_MISMATCH`, and
`NON_CANONICAL_JSON`.

The text and JSON reports include `PROFILE`, `DOMAIN_SCHEMA`, `TREE_SIZE`,
`FILES_VERIFIED`, and `SCOPE`. `SCOPE` is always
`integrity_and_offline_traceability_only`.

## Falsifiable checks

The test suite verifies:

- identical Merkle roots across independent runs with reordered files and
  metadata;
- 100% detection of a one-bit mutation in every fixed member and every raw
  payload after rebuilding the archive;
- rejection of metadata-only manifest edits through the signed context leaf;
- rejection of non-canonical JSON members;
- a CPU benchmark that fails if lab creation is more than 5% slower or larger
  than a standard `bundle create --include-raw` over the same artifacts.
