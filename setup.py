"""Setuptools hook: ship only the custody modules in the published wheel."""

from __future__ import annotations

from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py

ALLOWED_QSC_FILES = {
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
    "qsg_custody/crypto/suite.py",
    "qsg_custody/crypto/keystore.py",
    "qsg_custody/crypto/hybrid.py",
    "qsg_custody/crypto/vault_encryptor.py",
    "qsg_custody/crypto/jcs.py",
    "qsg_custody/crypto/merkle.py",
    "qsg_custody/crypto/ledger_signing.py",
    "qsg_custody/crypto/vector_guard.py",
}


class BuildPyCustodyOnly(_build_py):
    def run(self) -> None:
        super().run()
        root = Path(self.build_lib)
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            if (
                relative.startswith("qsg_custody/")
                and relative not in ALLOWED_QSC_FILES
            ):
                path.unlink()


setup(cmdclass={"build_py": BuildPyCustodyOnly})
