# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Devise Futures, Lda.
# Author: José Miranda
from crl_ocsp_check import report_html
from crl_ocsp_check.i18n import set_lang


def row(diff, ocsp_t="2036-01-01T00:00:00Z", problems="revocation_time_mismatch"):
    return {"serial_hex": "abc", "crl_revocation_time": "2026-01-01T00:00:00Z", "crl_reason": "unspecified",
            "ocsp_status": "revoked", "ocsp_revocation_time": ocsp_t, "ocsp_reason": "unspecified",
            "time_diff_s": diff, "problems": problems}


def test_case_box_states_facts_only():
    set_lang("en")
    html = report_html.case_box(row(315618600), "2026-12-20T00:00:00Z")
    assert "3,652 days" in html and "after the date of this report" in html
    assert "cause" not in html.lower()


def test_timeline_axis_is_thinned():
    pts = [{"t": f"{y}-{m:02d}-15T00:00:00Z", "lane": "l3", "tip": "x"} for y in range(2018, 2027) for m in range(1, 13)]
    svg = report_html.svg_timeline(pts)
    labels = [t for t in svg.split("text-anchor=\"middle\">")[1:] if t[:4].isdigit()]
    assert len(labels) <= 10 and all(len(t.split("<")[0]) == 4 for t in labels)  # years only


def test_bars_thin_labels():
    labels = [f"2020-{m:02d}" for m in range(1, 13)] + [f"2021-{m:02d}" for m in range(1, 13)]
    svg = report_html.svg_vbars(labels, list(range(1, 25)), "var(--s1)")
    assert svg.count("rotate(-40") <= 12
