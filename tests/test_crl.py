# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Devise Futures, Lda.
# Author: José Miranda
import pytest

from crl_ocsp_check import cli


def test_collect_revoked(pki):
    ca = cli.load_cert(str(pki["dir"] / "ca.pem"), pki["dir"])
    info, warns = [], []
    rev = cli.collect_revoked({"crl_file": str(pki["dir"] / "ca.crl")}, ca, pki["dir"], warns, info)
    assert sorted(rev) == [1, 2, 3, 4, 5, 6]
    assert warns == [] and "no. 7" in info[0]


def test_wrong_signature_rejected(pki):
    ca = cli.load_cert(str(pki["dir"] / "ca.pem"), pki["dir"])
    with pytest.raises(ValueError, match="invalid CRL signature"):
        cli.collect_revoked({"crl_file": str(pki["dir"] / "bad.crl")}, ca, pki["dir"], [], [])


def test_base_given_as_delta_rejected(pki):
    ca = cli.load_cert(str(pki["dir"] / "ca.pem"), pki["dir"])
    with pytest.raises(ValueError, match="not a delta CRL"):
        cli.collect_revoked({"crl_file": str(pki["dir"] / "ca.crl"),
                             "delta_file": str(pki["dir"] / "ca.crl")}, ca, pki["dir"], [], [])
