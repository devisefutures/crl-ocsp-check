# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Devise Futures, Lda.
# Author: José Miranda
"""Fixtures: a throw-away CA, a CRL and a fake OCSP responder (no network)."""
import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID

from crl_ocsp_check import cli

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
T0 = NOW - dt.timedelta(days=30)
URL = "http://ocsp.test/"

# serial -> (CRL time, CRL reason, OCSP behaviour)
CASES = {
    0x01: "ok",            # identical in CRL and OCSP
    0x02: "good",          # OCSP says good
    0x03: "plus1",         # OCSP time = CRL + 1 s (tolerated)
    0x04: "plus30",        # OCSP time = CRL + 30 s (mismatch)
    0x05: "reason",        # different reason
    0x06: "future",        # OCSP revocation time in the future (serious)
}


@pytest.fixture(scope="session")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(1).not_valid_before(NOW - dt.timedelta(days=365))
          .not_valid_after(NOW + dt.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(key, hashes.SHA256()))
    crb = (x509.CertificateRevocationListBuilder().issuer_name(name)
           .last_update(NOW - dt.timedelta(hours=1)).next_update(NOW + dt.timedelta(days=1))
           .add_extension(x509.CRLNumber(7), critical=False))
    for s in CASES:
        crb = crb.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(s).revocation_date(T0)
            .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False).build())
    crl = crb.sign(key, hashes.SHA256())
    other = ec.generate_private_key(ec.SECP256R1())
    bad_crl = crb.sign(other, hashes.SHA256())  # wrong signer
    (d / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (d / "ca.crl").write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    (d / "bad.crl").write_bytes(bad_crl.public_bytes(serialization.Encoding.PEM))
    return {"dir": d, "key": key, "ca": ca, "crl": crl}


def make_response(pki, req_der: bytes) -> bytes:
    req = ocsp.load_der_ocsp_request(req_der)
    serial = req.serial_number
    kind = CASES[serial]
    b = ocsp.OCSPResponseBuilder()
    if kind == "good":
        b = b.add_response_by_hash(req.issuer_name_hash, req.issuer_key_hash, serial, req.hash_algorithm,
                                   ocsp.OCSPCertStatus.GOOD, NOW, NOW + dt.timedelta(days=1), None, None)
    else:
        t = {"plus1": T0 + dt.timedelta(seconds=1), "plus30": T0 + dt.timedelta(seconds=30),
             "future": NOW + dt.timedelta(days=900)}.get(kind, T0)
        reason = x509.ReasonFlags.superseded if kind == "reason" else x509.ReasonFlags.key_compromise
        b = b.add_response_by_hash(req.issuer_name_hash, req.issuer_key_hash, serial, req.hash_algorithm,
                                   ocsp.OCSPCertStatus.REVOKED, NOW, NOW + dt.timedelta(days=1), t, reason)
    b = b.responder_id(ocsp.OCSPResponderEncoding.HASH, pki["ca"])
    return b.sign(pki["key"], hashes.SHA256()).public_bytes(serialization.Encoding.DER)


@pytest.fixture
def fake_http(monkeypatch, pki):
    calls = []

    def fake(url, data=None, headers=None, timeout=30, retries=3, tor=False):
        calls.append(url)
        if url == URL:
            return make_response(pki, data)
        raise RuntimeError(f"unexpected URL {url}")

    monkeypatch.setattr(cli, "http", fake)
    fake.calls = calls
    return fake


@pytest.fixture
def config(pki, tmp_path):
    p = tmp_path / "config.yaml"
    p.write_text(f"cas:\n  - name: test-ca\n    issuer_cert: {pki['dir'] / 'ca.pem'}\n"
                 f"    crl_file: {pki['dir'] / 'ca.crl'}\n    ocsp_url: {URL}\n")
    return p
