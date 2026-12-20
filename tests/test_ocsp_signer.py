# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Devise Futures, Lda.
# Author: José Miranda
"""The signer of an OCSP response is the certificate named by the responderID, not any certificate in the response."""
import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from crl_ocsp_check import cli

from conftest import NOW, T0


def _responder(pki, bad_eku=False):
    key = ec.generate_private_key(ec.SECP256R1())
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test OCSP")]))
         .issuer_name(pki["ca"].subject).public_key(key.public_key()).serial_number(77)
         .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=30)))
    if not bad_eku:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
    return key, b.sign(pki["key"], hashes.SHA256())


def _resp(pki, signer_key, signer_cert, certs):
    ca = pki["ca"]
    h = cli.OcspChecker(ca, "http://x/", 5)
    b = ocsp.OCSPResponseBuilder().add_response_by_hash(
        h.name_hash, h.key_hash, 1, hashes.SHA1(), ocsp.OCSPCertStatus.REVOKED, NOW, NOW + dt.timedelta(days=1),
        T0, x509.ReasonFlags.key_compromise)
    b = b.responder_id(ocsp.OCSPResponderEncoding.HASH, signer_cert)
    b = b.certificates(certs) if certs else b
    return h, ocsp.load_der_ocsp_response(b.sign(signer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))


def test_delegated_responder_with_ca_certificate_in_chain(pki):
    key, cert = _responder(pki)
    h, resp = _resp(pki, key, cert, [cert, pki["ca"]])  # CA cert present only as chain
    assert h._verify_response(resp) is None


def test_ca_cert_in_chain_does_not_hide_foreign_responder(pki):
    key = ec.generate_private_key(ec.SECP256R1())
    foreign = ec.generate_private_key(ec.SECP256R1())  # responder certificate issued by another CA
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Evil OCSP")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Other CA")])).public_key(key.public_key())
            .serial_number(5).not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=30))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
            .sign(foreign, hashes.SHA256()))
    h, resp = _resp(pki, key, cert, [cert, pki["ca"]])
    assert h._verify_response(resp) is not None


def test_responder_without_ocsp_signing_eku_is_rejected(pki):
    key, cert = _responder(pki, bad_eku=True)
    h, resp = _resp(pki, key, cert, [cert, pki["ca"]])
    assert "OCSPSigning" in h._verify_response(resp)
