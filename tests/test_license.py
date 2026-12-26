"""Distribution metadata: AGPL-3.0-only and dual-licensing documentation."""

from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def test_pyproject_declares_agpl_only() -> None:
    pyproject = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    assert 'license = "AGPL-3.0-only"' in pyproject


def test_license_is_agpl_v3_text() -> None:
    license_text = (REPO / "LICENSE").read_text(encoding="utf-8")
    assert "GNU AFFERO GENERAL PUBLIC LICENSE" in license_text
    assert "Version 3, 19 November 2007" in license_text
    assert "GNU GENERAL PUBLIC LICENSE" not in license_text.splitlines()[0]


def test_notice_and_licensing_are_consistent() -> None:
    notice = (REPO / "NOTICE").read_text(encoding="utf-8")
    licensing = (REPO / "LICENSING.md").read_text(encoding="utf-8")
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    for text in (notice, licensing, readme):
        assert "AGPL-3.0-only" in text
    assert "commercial license" in licensing.lower()
    assert "Section 13" in licensing
