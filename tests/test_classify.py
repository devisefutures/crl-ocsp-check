# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Devise Futures, Lda.
# Author: José Miranda
from crl_ocsp_check import cli


def entry(reason=None, t="2026-01-01T00:00:00Z"):
    import datetime as dt
    return {"serial": 1, "time": dt.datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ"), "reason": reason}


def test_ok():
    o = {"status": "revoked", "time": "2026-01-01T00:00:00Z", "reason": "unspecified"}
    assert cli.classify(entry(), o) == []


def test_good_and_unknown():
    assert cli.classify(entry(), {"status": "good"}) == ["ocsp_good"]
    assert cli.classify(entry(), {"status": "unknown"}) == ["ocsp_unknown"]


def test_future_revocation_time_is_flagged():
    o = {"status": "revoked", "time": "2030-01-01T00:00:00Z", "reason": "unspecified"}
    assert cli.FUTURE in cli.classify(entry(), o, "2026-12-20T00:00:00Z")
    assert cli.FUTURE not in cli.classify(entry(), o, "2031-01-01T00:00:00Z")  # relative to the response time


def test_over_24h_is_flagged_in_both_directions():
    e = entry()
    t0 = cli.iso(e["time"])
    import datetime as dt
    t = dt.datetime.strptime(t0, "%Y-%m-%dT%H:%M:%SZ")
    f = lambda d: (t + d).strftime("%Y-%m-%dT%H:%M:%SZ")
    ok = {"status": "revoked", "reason": cli.reason_name(e["reason"])}
    assert cli.LATE not in cli.classify(e, {**ok, "time": f(dt.timedelta(hours=24))}, "2030-01-01T00:00:00Z")
    assert cli.LATE in cli.classify(e, {**ok, "time": f(dt.timedelta(hours=24, seconds=1))}, "2030-01-01T00:00:00Z")
    assert cli.LATE in cli.classify(e, {**ok, "time": f(-dt.timedelta(days=3))}, "2030-01-01T00:00:00Z")


def test_error_short_circuits():
    assert cli.classify(entry(), {"status": "error", "error": "x"}) == ["ocsp_error"]


def test_time_tolerance(monkeypatch):
    o = {"status": "revoked", "time": "2026-01-01T00:00:01Z", "reason": "unspecified"}
    monkeypatch.setattr(cli, "TIME_TOLERANCE", 1.0)
    assert cli.classify(entry(), o) == []
    monkeypatch.setattr(cli, "TIME_TOLERANCE", 0.0)
    assert cli.classify(entry(), o) == ["revocation_time_mismatch"]


def test_reason_mismatch():
    o = {"status": "revoked", "time": "2026-01-01T00:00:00Z", "reason": "superseded"}
    assert cli.classify(entry(), o) == ["revocation_reason_mismatch"]


def test_buckets():
    assert cli.bucket(2) == "up to 2 s"
    assert cli.bucket(-30) == "11–60 s"
    assert cli.bucket(7200) == "over 1 h"
    assert cli.hist_bin(-5) == "OCSP earlier"
