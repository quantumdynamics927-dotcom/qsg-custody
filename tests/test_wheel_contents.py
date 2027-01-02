"""Assert the published wheel contains only custody modules and metadata."""

from __future__ import annotations

import subprocess
import sys
import zipfile
from pathlib import Path

EXPECTED_MODULES = {
    "qsg_custody/__init__.py",
    "qsg_custody/bundle.py",
    "qsg_custody/cli_bundle.py",
    "qsg_custody/cli_crypto.py",
    "qsg_custody/cli_qsg.py",
    "qsg_custody/files.py",
    "qsg_custody/lab.py",
    "qsg_custody/output.py",
    "qsg_custody/receipts.py",
    "qsg_custody/receipts_v2/__init__.py",
    "qsg_custody/receipts_v2/algorithms.py",
    "qsg_custody/receipts_v2/checkpoint.py",
    "qsg_custody/receipts_v2/encoding.py",
    "qsg_custody/receipts_v2/keys.py",
    "qsg_custody/receipts_v2/merkle.py",
    "qsg_custody/receipts_v2/policy.py",
    "qsg_custody/receipts_v2/receipt.py",
    "qsg_custody/receipts_v2/registry.py",
    "qsg_custody/receipts_v2/strictjson.py",
    "qsg_custody/receipts_v2/transition.py",
    "qsg_custody/receipts_v2/suites/__init__.py",
    "qsg_custody/receipts_v2/suites/s_ckp_1.py",
    "qsg_custody/receipts_v2/suites/s_ckp_1f.py",
    "qsg_custody/receipts_v2/suites/s_legacy_v1.py",
    "qsg_custody/receipts_v2/suites/s_sig_1.py",
    "qsg_custody/receipts_v2/data/policy.json",
    "qsg_custody/receipts_v2/data/suites.json",
    "qsg_custody/crypto/__init__.py",
    "qsg_custody/crypto/hybrid.py",
    "qsg_custody/crypto/jcs.py",
    "qsg_custody/crypto/keystore.py",
    "qsg_custody/crypto/ledger_signing.py",
    "qsg_custody/crypto/merkle.py",
    "qsg_custody/crypto/suite.py",
    "qsg_custody/crypto/vault_encryptor.py",
    "qsg_custody/crypto/vector_guard.py",
}

EXPECTED_METADATA = {
    "METADATA",
    "RECORD",
    "WHEEL",
    "entry_points.txt",
    "top_level.txt",
    "licenses/LICENSE",
    "licenses/NOTICE",
}


def test_wheel_contains_exactly_the_custody_modules(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            ".",
            "--no-deps",
            "-w",
            str(tmp_path),
        ],
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr

    wheel = next(tmp_path.glob("*.whl"))
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())

    modules = {name for name in names if name.startswith("qsg_custody/")}
    assert modules == EXPECTED_MODULES, modules.symmetric_difference(
        EXPECTED_MODULES
    )

    dist_info = {name for name in names if ".dist-info/" in name}
    dist_roots = {name.split(".dist-info/", 1)[0] for name in dist_info}
    assert len(dist_roots) == 1, dist_roots
    metadata = {name.split(".dist-info/", 1)[1] for name in dist_info}
    assert metadata == EXPECTED_METADATA, metadata.symmetric_difference(
        EXPECTED_METADATA
    )

    assert names == modules | dist_info, names - (modules | dist_info)
