# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Devise Futures, Lda.
# Author: José Miranda
"""Generate a report from SYNTHETIC data (throw-away CA, CRL and a simulated OCSP responder).

No network access and no real CA are involved. Usage:
    python examples/generate_example.py [--lang en|pt] [--out-dir DIR]
The report is written to DIR/report.html (default: examples/out).
"""
from __future__ import annotations

import argparse
import datetime as dt
import random
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID

from crl_ocsp_check import cli

NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
URL = "http://ocsp.synthetic.invalid/"
N = 3000


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lang", choices=["en", "pt"], default="en")
    ap.add_argument("--out-dir", default=str(Path(__file__).parent / "out"))
    args = ap.parse_args()
    rnd = random.Random(7)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Example CA")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(1).not_valid_before(NOW - dt.timedelta(days=700))
          .not_valid_after(NOW + dt.timedelta(days=700))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .sign(key, hashes.SHA256()))
    # a delegated responder whose certificate was issued by ANOTHER CA (used for the "badresp" cases)
    rkey = ec.generate_private_key(ec.SECP256R1())
    other = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Another Synthetic CA")])
    rcert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic VA")]))
             .issuer_name(other).public_key(rkey.public_key()).serial_number(9)
             .not_valid_before(NOW - dt.timedelta(days=30)).not_valid_after(NOW + dt.timedelta(days=150))
             .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
             .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()))
    plan: dict[int, tuple[dt.datetime, x509.ReasonFlags, str]] = {}
    reasons = [x509.ReasonFlags.unspecified, x509.ReasonFlags.key_compromise,
               x509.ReasonFlags.cessation_of_operation, x509.ReasonFlags.superseded]
    crb = (x509.CertificateRevocationListBuilder().issuer_name(name)
           .last_update(NOW - dt.timedelta(hours=1)).next_update(NOW + dt.timedelta(days=1))
           .add_extension(x509.CRLNumber(1), critical=False))
    for i in range(N):
        s = 0x1000 + i * 7 + rnd.randrange(7)
        t = (NOW - dt.timedelta(days=rnd.randrange(20, 330), seconds=rnd.randrange(86400))).replace(microsecond=0)
        r = rnd.choice(reasons)
        u = rnd.random()
        kind = ("good" if u < 0.004 else "plus1" if u < 0.20 else "plus5" if u < 0.23
                else "plus40" if u < 0.235 else "plus4000" if u < 0.236 else "reason" if u < 0.24
                else "future" if u < 0.27 else "badresp" if u < 0.285 else "err" if u < 0.287 else "ok")
        plan[s] = (t, r, kind)
        b = x509.RevokedCertificateBuilder().serial_number(s).revocation_date(t)
        if r != x509.ReasonFlags.unspecified:
            b = b.add_extension(x509.CRLReason(r), critical=False)
        crb = crb.add_revoked_certificate(b.build())
    crl = crb.sign(key, hashes.SHA256())

    def fake_http(url, data=None, headers=None, timeout=30, retries=3, tor=False):
        req = ocsp.load_der_ocsp_request(data)
        t, r, kind = plan[req.serial_number]
        if kind == "err":
            raise RuntimeError("ConnectTimeout: synthetic connection error")
        extra = {"plus1": 1, "plus5": 5, "plus40": 40, "plus4000": 4000}.get(kind, 0)
        if kind == "future":  # OCSP revocation time ~2-4 years after "now"
            extra = int((NOW - t).total_seconds()) + 86400 * (700 + rnd.randrange(700))
        rb = ocsp.OCSPResponseBuilder()
        if kind == "good":
            rb = rb.add_response_by_hash(req.issuer_name_hash, req.issuer_key_hash, req.serial_number,
                                         req.hash_algorithm, ocsp.OCSPCertStatus.GOOD, NOW,
                                         NOW + dt.timedelta(days=1), None, None)
        else:
            if kind == "reason":
                r = x509.ReasonFlags.superseded if r != x509.ReasonFlags.superseded else x509.ReasonFlags.key_compromise
            rb = rb.add_response_by_hash(req.issuer_name_hash, req.issuer_key_hash, req.serial_number,
                                         req.hash_algorithm, ocsp.OCSPCertStatus.REVOKED, NOW,
                                         NOW + dt.timedelta(days=1), t + dt.timedelta(seconds=extra), r)
        if kind == "badresp":
            rb = rb.responder_id(ocsp.OCSPResponderEncoding.HASH, rcert).certificates([rcert, ca])
            return rb.sign(rkey, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        rb = rb.responder_id(ocsp.OCSPResponderEncoding.HASH, ca)
        return rb.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    cli.http = fake_http
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        (td / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        (td / "ca.crl").write_bytes(crl.public_bytes(serialization.Encoding.PEM))
        (td / "config.yaml").write_text(f"cas:\n  - name: synthetic-example-ca\n    issuer_cert: ca.pem\n"
                                        f"    crl_file: ca.crl\n    ocsp_url: {URL}\n")
        out = Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        cli.main([str(td / "config.yaml"), "--out-dir", str(out), "--rps", "0", "--quiet",
                  "--lang", args.lang])
    for f in out.glob("results-*.jsonl"):
        f.unlink()
    print(f"Synthetic example written to {out / 'report.html'}")


if __name__ == "__main__":
    main()
