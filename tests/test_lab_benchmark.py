"""CPU benchmark: lab profile overhead versus the standard evidence bundle.

The benchmark is falsifiable: it fails if the lab bundle is more than 5%
slower or larger than a standard ``bundle create --include-raw`` over the same
artifact bytes. Because the lab profile records the raw artifacts once instead
of also storing a randomized sealed copy per file, both ratios are expected to
be below zero; the assertion is the upper bound, not a requirement to be
slower.

Run directly for a machine-readable report::

    PYTHONPATH=. python tests/test_lab_benchmark.py
"""

from __future__ import annotations

import json
import statistics
import tempfile
import time
from pathlib import Path

import pytest

from qsg_custody.bundle import RESULT_OK, create_bundle, verify_bundle
from qsg_custody.crypto import VaultKeystore
from qsg_custody.lab import create_lab_bundle, verify_lab_bundle

PASSPHRASE = b"lab benchmark passphrase"
FAST_PBKDF2 = 100_000
FIXED_TIME = "2026-01-01T00:00:00Z"
OVERHEAD_LIMIT = 0.05


@pytest.fixture(scope="module")
def key_pair(tmp_path_factory: pytest.TempPathFactory):
    path = tmp_path_factory.mktemp("lab-benchmark-keystore") / "keystore.json"
    keystore = VaultKeystore.create(
        path,
        PASSPHRASE,
        kdf="pbkdf2",
        pbkdf2_iterations=FAST_PBKDF2,
    )
    return keystore.unlock(PASSPHRASE)


def _build_dataset(root: Path) -> Path:
    """Create a deterministic, CPU-meaningful scientific artifact set."""
    root.mkdir(parents=True, exist_ok=True)
    sequence = "ACGT" * 4000
    for sample in range(3):
        body = "".join(
            f">sequence-{sample}-{read}\n{sequence}\n" for read in range(4)
        )
        (root / f"sample-{sample}.fasta").write_text(body, encoding="utf-8")

    csv_body = "\n".join(
        ["mz_milli,intensity"]
        + [f"{100_000 + row * 1_000},{row % 997}" for row in range(8_000)]
    )
    for spectrum in range(3):
        (root / f"spectrum-{spectrum}.csv").write_text(
            csv_body + "\n", encoding="utf-8"
        )

    for simulation in range(2):
        payload = {
            "method": "synthetic-simulation",
            "iterations": 100_000,
            "seed": simulation,
            "peaks": [
                {"mz_milli": 100_000 + offset, "intensity": offset}
                for offset in range(2_000)
            ],
        }
        (root / f"simulation-{simulation}.json").write_text(
            json.dumps(payload, sort_keys=True), encoding="utf-8"
        )
    return root


def measure_overhead(
    tmp_path: Path,
    key_pair,
    *,
    iterations: int = 3,
) -> dict[str, float | int | str]:
    """Measure median wall time and final size for both bundle profiles."""
    source = _build_dataset(tmp_path / "dataset")
    artifact_count = len([path for path in source.rglob("*") if path.is_file()])
    standard_path = tmp_path / "standard.qsgevidence"
    lab_path = tmp_path / "lab.qsgevidence"

    # Warm caches and the PQC backend before the timed runs.
    create_bundle(
        source,
        standard_path,
        key_pair=key_pair,
        include_raw=True,
        signed_at_utc=FIXED_TIME,
    )
    create_lab_bundle(
        source,
        lab_path,
        key_pair=key_pair,
        signed_at_utc=FIXED_TIME,
    )

    standard_times: list[float] = []
    lab_times: list[float] = []
    for _ in range(iterations):
        started = time.perf_counter()
        create_bundle(
            source,
            standard_path,
            key_pair=key_pair,
            include_raw=True,
            signed_at_utc=FIXED_TIME,
        )
        standard_times.append(time.perf_counter() - started)

        started = time.perf_counter()
        create_lab_bundle(
            source,
            lab_path,
            key_pair=key_pair,
            signed_at_utc=FIXED_TIME,
        )
        lab_times.append(time.perf_counter() - started)

    standard_seconds = statistics.median(standard_times)
    lab_seconds = statistics.median(lab_times)
    standard_size = standard_path.stat().st_size
    lab_size = lab_path.stat().st_size

    return {
        "artifact_count": artifact_count,
        "iterations": iterations,
        "standard_time_seconds": standard_seconds,
        "lab_time_seconds": lab_seconds,
        "time_overhead_pct": (lab_seconds / standard_seconds - 1.0) * 100.0,
        "standard_size_bytes": standard_size,
        "lab_size_bytes": lab_size,
        "size_overhead_pct": (lab_size / standard_size - 1.0) * 100.0,
        "overhead_limit_pct": OVERHEAD_LIMIT * 100.0,
    }


def test_lab_overhead_is_under_five_percent(
    tmp_path: Path, key_pair
) -> None:
    metrics = measure_overhead(tmp_path, key_pair)
    print("LAB_BENCHMARK=" + json.dumps(metrics, sort_keys=True))

    assert metrics["lab_time_seconds"] <= (
        metrics["standard_time_seconds"] * (1.0 + OVERHEAD_LIMIT)
    )
    assert metrics["lab_size_bytes"] <= (
        metrics["standard_size_bytes"] * (1.0 + OVERHEAD_LIMIT)
    )
    assert verify_bundle(
        (tmp_path / "standard.qsgevidence").read_bytes()
    ).code == RESULT_OK
    assert verify_lab_bundle(
        (tmp_path / "lab.qsgevidence").read_bytes()
    ).code == RESULT_OK


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="qsg-lab-benchmark-") as tmp:
        root = Path(tmp)
        keystore = VaultKeystore.create(
            root / "keystore.json",
            PASSPHRASE,
            kdf="pbkdf2",
            pbkdf2_iterations=FAST_PBKDF2,
        )
        key_pair = keystore.unlock(PASSPHRASE)
        metrics = measure_overhead(root, key_pair)
        print(json.dumps(metrics, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
