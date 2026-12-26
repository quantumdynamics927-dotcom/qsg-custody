"""Clean-install wheel smoke test for the QSG Custody CLI."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import zipfile
from pathlib import Path


def test_wheel_runs_custody_flow_without_source_tree(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    dist = tmp_path / "dist"
    site = tmp_path / "site"
    work = tmp_path / "work"
    for path in (dist, site, work):
        path.mkdir()

    build = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            ".",
            "--no-deps",
            "-w",
            str(dist),
        ],
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
    )
    assert build.returncode == 0, build.stderr
    wheel = next(dist.glob("*.whl"))
    with zipfile.ZipFile(wheel) as archive:
        assert not any(
            name.startswith("qsg_custody/cli.py") for name in archive.namelist()
        )

    install = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-deps",
            "--target",
            str(site),
            str(wheel),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert install.returncode == 0, install.stderr

    passphrase = work / "passphrase.txt"
    passphrase.write_text("smoke passphrase\n", encoding="utf-8")
    root = work / "vault"
    ledger = root / "evidence_ledger" / "hardware_evidence_ledger_v2.json"
    ledger.parent.mkdir(parents=True)
    ledger.write_text('{"ledger": "payload"}', encoding="utf-8")
    entries = work / "entries.json"
    entries.write_text(
        '[{"event":"genesis","seq":0},{"event":"append","seq":1}]',
        encoding="utf-8",
    )
    proof = work / "proof.json"
    proof.write_text("[]", encoding="utf-8")

    script = textwrap.dedent("""
        import json
        import sys
        from pathlib import Path
        from typer.testing import CliRunner
        import qsg_custody
        from qsg_custody.cli_qsg import app

        site = Path(sys.argv[1]).resolve()
        assert Path(qsg_custody.__file__).resolve().is_relative_to(site), qsg_custody.__file__
        work = Path(sys.argv[2])
        runner = CliRunner()
        env = {}

        def run(args):
            result = runner.invoke(app, args, env=env)
            assert result.exit_code == 0, (args, result.output)
            return result

        version = run(["--version"])
        assert version.output.startswith("qsg-custody ")
        run(["doctor"])

        ks = work / "keystore.json"
        run(["keystore", "init", "--keystore", str(ks), "--passphrase-file", str(work / "passphrase.txt")])
        info = run(["keystore", "info", "--keystore", str(ks), "--json"])
        pinned = json.loads(info.output)["mldsa65_fingerprint"]

        out = work / "out"
        run([
            "encrypt", "--root", str(work / "vault"), "--output-dir", str(out),
            "--keystore", str(ks),
        ])
        artifact = out / "hardware_evidence_ledger_v2.enc.json"
        decrypted = work / "decrypted.json"
        run([
            "decrypt", str(artifact), "--keystore", str(ks),
            "--passphrase-file", str(work / "passphrase.txt"), "--output", str(decrypted),
        ])
        assert decrypted.read_text(encoding="utf-8") == '{"ledger": "payload"}'

        payload = work / "payload.txt"
        payload.write_text("file custody payload", encoding="utf-8")
        run(["encrypt", str(payload), "--keystore", str(ks), "--json"])
        roundtrip = work / "roundtrip.txt"
        run([
            "decrypt", str(work / "payload.txt.enc.json"), "--keystore", str(ks),
            "--passphrase-file", str(work / "passphrase.txt"),
            "--output", str(roundtrip), "--json",
        ])
        assert roundtrip.read_text(encoding="utf-8") == "file custody payload"

        bundle = work / "evidence.qsgevidence"
        run([
            "bundle", "create", str(payload), "--out", str(bundle),
            "--keystore", str(ks),
            "--passphrase-file", str(work / "passphrase.txt"),
            "--include-raw", "--json",
        ])
        verified_bundle = run(["bundle", "verify", str(bundle), "--report", "json"])
        assert '"result":"OK"' in verified_bundle.output

        lab_data = work / "lab"
        (lab_data / "spectra").mkdir(parents=True)
        (lab_data / "reference.fasta").write_text(
            ">sequence-1\\nACGTACGT\\n", encoding="utf-8"
        )
        (lab_data / "spectra" / "peaks.csv").write_text(
            "mz,intensity\\n100,20\\n", encoding="utf-8"
        )
        lab_bundle = work / "lab.qsgevidence"
        run([
            "bundle", "lab", str(lab_data), "--out", str(lab_bundle),
            "--keystore", str(ks),
            "--passphrase-file", str(work / "passphrase.txt"),
            "--metadata", "instrument=smoke",
            "--signed-at-utc", "2026-01-01T00:00:00Z",
            "--json",
        ])
        lab_verified = run([
            "bundle", "verify", str(lab_bundle), "--report", "json"
        ])
        assert '"result":"OK"' in lab_verified.output
        assert '"profile":"LAB_SCIENTIFIC_V1"' in lab_verified.output

        head = work / "head.json"
        sig = work / "head.sig"
        anchor = work / "anchor.json"
        run([
            "sign", str(work / "entries.json"), "--head", str(head), "--sig", str(sig),
            "--keystore", str(ks), "--passphrase-file", str(work / "passphrase.txt"),
            "--evidence-status", "COMPLETE", "--anchor", str(anchor),
        ])
        run([
            "verify", str(head), str(sig), "--keystore", str(ks),
            "--pinned-fingerprint", pinned, "--anchor", str(anchor),
            "--consistency-proof", str(work / "proof.json"),
        ])
        print("WHEEL_SMOKE_OK")
        """)
    script_path = work / "smoke.py"
    script_path.write_text(script, encoding="utf-8")

    env = dict(os.environ)
    env["PYTHONPATH"] = str(site)
    env.pop("QSG_CUSTODY_PASSPHRASE", None)
    result = subprocess.run(
        [sys.executable, str(script_path), str(site), str(work)],
        cwd=work,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "WHEEL_SMOKE_OK" in result.stdout
