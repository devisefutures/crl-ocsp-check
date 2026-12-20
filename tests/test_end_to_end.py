# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Devise Futures, Lda.
# Author: José Miranda
import csv

from crl_ocsp_check import cli
from crl_ocsp_check.i18n import set_lang


def run(config, out, *extra):
    return cli.main([str(config), "--out-dir", str(out), "--rps", "0", "--quiet", "--no-html", *extra])


def rows(out):
    with (out / "discrepancies.csv").open() as f:
        return {r["serial_hex"]: r for r in csv.DictReader(f)}


def test_full_run(config, fake_http, tmp_path):
    out = tmp_path / "out"
    assert run(config, out) == 1  # discrepancies found
    r = rows(out)
    assert set(r) == {"2", "4", "5", "6"}  # 1 ok, 3 tolerated (+1 s)
    assert r["6"]["problems"] == "ocsp_future_revocation_time;revocation_time_mismatch;ocsp_revocation_over_24h"
    assert r["2"]["problems"] == "ocsp_good"
    assert r["4"]["problems"] == "revocation_time_mismatch" and r["4"]["time_diff_s"] == "30"
    assert r["5"]["problems"] == "revocation_reason_mismatch"
    assert len(fake_http.calls) == 6
    assert "Revoked in the CRL but not as" in (out / "summary.md").read_text()


def test_resume_makes_no_new_requests(config, fake_http, tmp_path):
    out = tmp_path / "out"
    run(config, out)
    fake_http.calls.clear()
    assert run(config, out, "--resume") == 1
    assert fake_http.calls == []


def test_report_only_makes_no_requests(config, fake_http, tmp_path):
    out = tmp_path / "out"
    run(config, out)
    fake_http.calls.clear()
    assert run(config, out, "--report-only", "--time-tolerance", "0") == 1  # implies --resume
    assert fake_http.calls == []
    assert "3" in rows(out)  # +1 s is a discrepancy with tolerance 0


def test_portuguese_output(config, fake_http, tmp_path):
    out = tmp_path / "out"
    try:
        run(config, out, "--lang", "pt")
        assert "Verificação CRL ↔ OCSP" in (out / "summary.md").read_text()
    finally:
        set_lang("en")


def test_html_report_generated(config, fake_http, tmp_path):
    out = tmp_path / "out"
    assert cli.main([str(config), "--out-dir", str(out), "--rps", "0", "--quiet"]) == 1
    html = (out / "report.html").read_text()
    assert "<html" in html and "test-ca" in html


def test_report_only_keeps_results(config, fake_http, tmp_path):
    out = tmp_path / "out"
    run(config, out)
    before = (out / "results-test-ca.jsonl").read_text()
    run(config, out, "--report-only")
    assert (out / "results-test-ca.jsonl").read_text() == before


def test_connection_errors_are_flagged_at_the_end(config, monkeypatch, tmp_path, capsys):
    def boom(url, data=None, headers=None, timeout=30, retries=3, tor=False):
        raise RuntimeError("ConnectTimeout")

    monkeypatch.setattr(cli, "http", boom)
    out = tmp_path / "out"
    run(config, out)
    text = capsys.readouterr().out.rstrip()
    assert "CONNECTION ERRORS" in text.splitlines()[-6] or "CONNECTION ERRORS" in text[-600:]
    assert "--resume" in text.splitlines()[-2] or "--resume" in text[-300:]
    assert "CONNECTION ERRORS" in (out / "summary.md").read_text()
