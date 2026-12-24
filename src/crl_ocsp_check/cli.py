#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Devise Futures, Lda.
# Author: José Miranda
"""Check that every serial number revoked in a CRL is also reported as revoked by OCSP.

For each configured CA:
  1. download the CRL and validate its signature (by the issuing CA) and validity (nextUpdate);
  2. for each revoked serial, query the OCSP responder (by-hash request, no certificate
     needed) and validate the response signature;
  3. compare status (revoked), revocation time and reason between CRL and OCSP.

Outputs (in --out-dir): discrepancies.csv, summary.md, report.html and results-<ca>.jsonl
(checkpoint used by --resume).
Exit codes: 0 no discrepancies; 1 discrepancies found; 2 operational error; 130 interrupted.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import queue
import random
import sys
import threading
import time
import urllib.error
import urllib.request
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import yaml
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID

from . import __version__
from .i18n import _, loc, set_lang

warnings.filterwarnings("ignore", message="Attribute's length")  # CA names with CN > 64 chars
USER_AGENT = f"crl-ocsp-check/{__version__}"
UNSPECIFIED = "unspecified"


# ---------------------------------------------------------------- utilities
def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def utc_attr(obj, name: str):
    """Timezone-aware attribute (cryptography >= 42: ``<name>_utc``); falls back to the naive one only
    when the library has no ``_utc`` variant (``x or x.name`` would also touch the deprecated property
    whenever the value is None, e.g. an OCSP response without nextUpdate)."""
    if hasattr(obj, name + "_utc"):
        return getattr(obj, name + "_utc")
    return getattr(obj, name)


def aware(t: dt.datetime | None) -> dt.datetime | None:
    if t is None:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def iso(t: dt.datetime | None) -> str:
    t = aware(t)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else ""


class TorRotator:
    """SOCKS5 (Tor) proxy that switches circuit (and usually exit IP) every N requests.

    Tor isolates circuits by SOCKS credentials (IsolateSOCKSAuth, on by default):
    changing the SOCKS username forces a new circuit, no ControlPort needed.
    Each new circuit is announced (stdout and tor-circuits.log) with its exit IP and location,
    obtained through a request made over that same circuit (only the Tor exit IP is revealed).
    """

    GEO_URL = "https://ipwho.is/"             # returns caller IP, country, region and city
    GEO_URL2 = "https://ipinfo.io/json"
    IP_FALLBACK = "https://check.torproject.org/api/ip"

    def __init__(self, host: str, port: int, every: int, quiet: bool = False,
                 log_path: Path | None = None, geo: bool = True):
        self.host, self.port, self.every = host, port, max(1, every)
        self.quiet, self.log_path, self.geo = quiet, log_path, geo
        self.n = 0
        self.gen = 0
        self.tag = f"{id(self) & 0xffff:04x}"
        self._announced: set[int] = set()
        self._lock = threading.Lock()
        self.bump_min = 10.0
        self._last_bump = 0.0
        self._q: queue.Queue = queue.Queue(maxsize=30)
        for _i in range(3):  # few workers: never more than 3 concurrent IP lookups
            threading.Thread(target=self._announcer, daemon=True).start()
        self._announce(0)

    def _proxy_url(self, gen: int) -> dict:
        u = f"socks5h://cocsp{gen}-{self.tag}:x@{self.host}:{self.port}"  # socks5h: DNS via Tor
        return {"http": u, "https": u}

    def proxies(self) -> dict:
        with self._lock:
            self.n += 1
            if self.n > self.every:
                self.n, self.gen = 1, self.gen + 1
            gen = self.gen
        self._announce(gen)
        return self._proxy_url(gen)

    def bump(self) -> None:
        """Ask for a new circuit after an error. At most once every `bump_min` s, so that thousands of
        circuits (and IP lookups) are not created when Tor or the target is failing."""
        with self._lock:
            now = time.monotonic()
            if now - self._last_bump < self.bump_min:
                return
            self._last_bump = now
            self.gen += 1
            self.n = 0

    def _announce(self, gen: int) -> None:
        with self._lock:
            if gen in self._announced:
                return
            self._announced.add(gen)
        try:
            self._q.put_nowait(gen)
        except queue.Full:  # too many circuits too fast: log without looking up the IP
            self._emit(_("Tor: circuit #{gen} → exit IP not looked up (queue full)", gen=gen), quiet=True)

    def _announcer(self) -> None:
        while True:
            self._announce_now(self._q.get())

    def _lookup(self, gen: int) -> str:
        import requests
        px = self._proxy_url(gen)
        hdr = {"User-Agent": USER_AGENT}
        if self.geo:
            try:
                j = requests.get(self.GEO_URL, proxies=px, timeout=25, headers=hdr).json()
                if j.get("success", True) and j.get("ip"):
                    place = ", ".join(x for x in (j.get("city"), j.get("region"), j.get("country"),
                                                  j.get("continent")) if x)
                    return f"{j['ip']} ({place})"
            except Exception:  # noqa: BLE001
                pass
            try:  # fallback: ipinfo.io (country as ISO code)
                j = requests.get(self.GEO_URL2, proxies=px, timeout=25, headers=hdr).json()
                if j.get("ip"):
                    place = ", ".join(x for x in (j.get("city"), j.get("region"), j.get("country")) if x)
                    return f"{j['ip']} ({place})"
            except Exception:  # noqa: BLE001
                pass  # last resort: IP only
        j = requests.get(self.IP_FALLBACK, proxies=px, timeout=25, headers=hdr).json()
        return _("{ip} (location unavailable)", ip=j.get("IP", "?")) if self.geo else str(j.get("IP", "?"))

    def _announce_now(self, gen: int) -> None:
        try:
            msg = _("Tor: circuit #{gen} → exit IP {ip}", gen=gen, ip=self._lookup(gen))
        except Exception as e:  # noqa: BLE001
            msg = _("Tor: circuit #{gen} → exit IP unknown ({err})", gen=gen, err=type(e).__name__)
        self._emit(msg)

    def _emit(self, msg: str, quiet: bool = False) -> None:
        if not self.quiet and not quiet:
            print(f"[{dt.datetime.now():%H:%M:%S}] {msg}", flush=True)
        if self.log_path:
            try:
                with self._lock, self.log_path.open("a") as f:
                    f.write(f"{dt.datetime.now().isoformat(timespec='seconds')} {msg}\n")
            except OSError:
                pass  # logging must never bring the run down


ROTATOR: TorRotator | None = None
TIME_TOLERANCE = 1.0  # seconds of difference accepted in the revocation time (some CAs report OCSP = CRL + 1 s)


def http(url: str, data: bytes | None = None, headers: dict | None = None,
         timeout: float = 30, retries: int = 3, tor: bool = False) -> bytes:
    h = {"User-Agent": USER_AGENT}
    h.update(headers or {})
    last: Exception | None = None
    for attempt in range(retries):
        try:
            if tor and ROTATOR:
                import requests  # only needed with --tor (pip install requests[socks])
                r = requests.request("POST" if data is not None else "GET", url, data=data,
                                     headers=h, timeout=timeout, proxies=ROTATOR.proxies())
                if r.status_code >= 400:
                    raise urllib.error.HTTPError(url, r.status_code, r.reason, None, None)
                return r.content
            req = urllib.request.Request(url, data=data, headers=h)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            last = e
            if tor and ROTATOR and e.code in (403, 429):
                ROTATOR.bump()  # rate-limited/blocked: retry on another circuit
            elif e.code < 500 and e.code != 429:
                break
        except Exception as e:  # noqa: BLE001  (includes requests/SOCKS errors)
            last = e
            if tor and ROTATOR:
                ROTATOR.bump()
        time.sleep(min(2 ** attempt, 8))
    raise RuntimeError(f"{type(last).__name__}: {last}")


def load_bytes(ref: str, base: Path) -> bytes:
    if ref.startswith(("http://", "https://")):
        return http(ref)
    p = Path(ref)
    return (p if p.is_absolute() else base / p).read_bytes()


def load_cert(ref: str, base: Path) -> x509.Certificate:
    raw = load_bytes(ref, base)
    if b"-----BEGIN" in raw:
        return x509.load_pem_x509_certificate(raw)
    return x509.load_der_x509_certificate(raw)


def load_crl(raw: bytes) -> x509.CertificateRevocationList:
    if b"-----BEGIN" in raw:
        return x509.load_pem_x509_crl(raw)
    return x509.load_der_x509_crl(raw)


def verify_signature(pub, signature: bytes, data: bytes, hash_alg, pss_params=None) -> None:
    """Raise InvalidSignature if the signature is not valid."""
    if isinstance(pub, rsa.RSAPublicKey):
        pad = pss_params or padding.PKCS1v15()
        pub.verify(signature, data, pad, hash_alg)
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(signature, data, ec.ECDSA(hash_alg))
    elif isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        pub.verify(signature, data)
    else:
        raise InvalidSignature(f"unsupported key type: {type(pub).__name__}")


def ocsp_url_from_cert(cert: x509.Certificate) -> str | None:
    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except x509.ExtensionNotFound:
        return None
    for d in aia:
        if d.access_method == AuthorityInformationAccessOID.OCSP:
            return d.access_location.value
    return None


def reason_name(r) -> str:
    return r.name if r is not None else UNSPECIFIED


# ------------------------------------------------------------------ CRL
def load_and_check_crl(src: dict, key: str, issuer: x509.Certificate, base: Path,
                       warnings: list[str], delta: bool = False):
    """Load a CRL (src[key+'_url'] or src[key+'_file']) and validate signature, issuer and validity."""
    if src.get(key + "_url"):
        raw = http(src[key + "_url"], timeout=120)
    elif src.get(key + "_file"):
        raw = load_bytes(src[key + "_file"], base)
    else:
        raise ValueError(_("missing {key}_url/{key}_file", key=key))
    crl = load_crl(raw)
    label = src.get(key + "_url") or src.get(key + "_file")
    if not crl.is_signature_valid(issuer.public_key()):
        raise ValueError(_("invalid CRL signature for the given CA certificate ({label})", label=label))
    if crl.issuer != issuer.subject:
        raise ValueError(_("CRL issuer differs from the CA certificate subject ({label})", label=label))
    nxt = aware(utc_attr(crl, "next_update"))
    if nxt is None:
        warnings.append(_("CRL has no nextUpdate ({label})", label=label))
    elif nxt < utcnow():
        warnings.append(_("CRL expired (nextUpdate {nxt}): {label}", nxt=iso(nxt), label=label))
    is_delta = True
    try:
        crl.extensions.get_extension_for_class(x509.DeltaCRLIndicator)
    except x509.ExtensionNotFound:
        is_delta = False
    if delta != is_delta:
        raise ValueError(_("{label} is not a delta CRL", label=label) if delta
                         else _("{label} is a delta CRL", label=label))
    try:
        idp = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
        if idp.indirect_crl or idp.only_contains_ca_certs or idp.only_contains_attribute_certs:
            warnings.append(_("indirect/restricted CRL: coverage may be partial ({label})", label=label))
    except x509.ExtensionNotFound:
        pass
    return crl


def crl_number(crl) -> int | None:
    try:
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        return None


def crl_entries(crl) -> dict[int, dict]:
    out = {}
    for e in crl:
        try:
            rsn = e.extensions.get_extension_for_class(x509.CRLReason).value.reason
        except x509.ExtensionNotFound:
            rsn = None
        t = utc_attr(e, "revocation_date")
        out[e.serial_number] = {"serial": e.serial_number, "time": aware(t), "reason": rsn}
    return out


def collect_revoked(ca: dict, issuer: x509.Certificate, base: Path, warnings: list[str],
                    info: list[str]) -> dict[int, dict]:
    """Merge all base CRLs (partitions) and apply deltas. Returns serial -> entry."""
    sources = list(ca.get("crls") or [])
    if ca.get("crl_url") or ca.get("crl_file"):
        sources.append({k: v for k, v in ca.items() if k in ("crl_url", "crl_file", "delta_url", "delta_file")})
    if not sources:
        raise ValueError(_("CA has no crls/crl_url/crl_file"))
    revoked: dict[int, dict] = {}
    for src in sources:
        crl = load_and_check_crl(src, "crl", issuer, base, warnings)
        entries = crl_entries(crl)
        label = src.get("crl_url") or src.get("crl_file")
        info.append(_("CRL {label}: {n} serials · no. {num} · thisUpdate {tu}", label=label, n=len(entries),
                      num=crl_number(crl), tu=iso(utc_attr(crl, "last_update"))))
        if src.get("delta_url") or src.get("delta_file"):
            d = load_and_check_crl(src, "delta", issuer, base, warnings, delta=True)
            ind = d.extensions.get_extension_for_class(x509.DeltaCRLIndicator).value.crl_number
            base_n, delta_n = crl_number(crl), crl_number(d)
            if base_n is not None and ind > base_n:
                raise ValueError(_("delta CRL requires base no. {ind}, but the base is no. {base_n}", ind=ind, base_n=base_n))
            if base_n is not None and delta_n is not None and delta_n <= base_n:
                raise ValueError(_("delta CRL number is <= the base number"))
            de = {}
            removed = 0
            for e in d:
                try:
                    rsn = e.extensions.get_extension_for_class(x509.CRLReason).value.reason
                except x509.ExtensionNotFound:
                    rsn = None
                if rsn == x509.ReasonFlags.remove_from_crl:
                    entries.pop(e.serial_number, None)
                    removed += 1
                else:
                    t = utc_attr(e, "revocation_date")
                    entries[e.serial_number] = {"serial": e.serial_number, "time": aware(t), "reason": rsn}
                    de[e.serial_number] = 1
            info.append(_("  delta no. {num}: {added} added/changed, {removed} removed (thisUpdate {tu})",
                          num=delta_n, added=len(de), removed=removed,
                          tu=iso(utc_attr(d, "last_update"))))
        dup = revoked.keys() & entries.keys()
        if dup:
            warnings.append(_("{n} serials repeated across partitions ({label})", n=len(dup), label=label))
        revoked.update(entries)
    return revoked


# ------------------------------------------------------------------ OCSP
class OcspChecker:
    def __init__(self, issuer: x509.Certificate, url: str, timeout: float,
                 skew: dt.timedelta = dt.timedelta(minutes=5)):
        self.issuer = issuer
        self.url = url
        self.timeout = timeout
        self.skew = skew
        h = hashes.SHA1()  # CertID by SHA-1 (RFC 6960 4.1.1; compatible with all responders)
        self.h = h
        d = hashes.Hash(h)
        d.update(issuer.subject.public_bytes())
        self.name_hash = d.finalize()
        # issuerKeyHash is the hash of the subjectPublicKey BIT STRING (without the SPKI header)
        self.key_hash = self._key_hash(issuer)
        self._signers: dict[bytes, str | None] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _key_hash(issuer: x509.Certificate) -> bytes:
        pub = issuer.public_key()
        raw = pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint) \
            if isinstance(pub, ec.EllipticCurvePublicKey) else \
            pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1) \
            if isinstance(pub, rsa.RSAPublicKey) else \
            pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        d = hashes.Hash(hashes.SHA1())
        d.update(raw)
        return d.finalize()

    def _signer_ok(self, cert: x509.Certificate) -> str | None:
        """None if the delegated responder certificate is acceptable; otherwise the reason."""
        key = cert.fingerprint(hashes.SHA256())
        with self._lock:
            if key in self._signers:
                return self._signers[key]
        err = None
        try:
            cert.verify_directly_issued_by(self.issuer)
            now = utcnow()
            nb = aware(utc_attr(cert, "not_valid_before"))
            na = aware(utc_attr(cert, "not_valid_after"))
            if not nb <= now <= na:
                err = _("responder certificate outside its validity period")
            else:
                eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                if ExtendedKeyUsageOID.OCSP_SIGNING not in eku:
                    err = _("responder certificate without EKU id-kp-OCSPSigning")
        except x509.ExtensionNotFound:
            err = _("responder certificate without EKU id-kp-OCSPSigning")
        except Exception as e:  # noqa: BLE001
            err = _("responder certificate not issued by the CA: {e}", e=e)
        with self._lock:
            self._signers[key] = err
        return err

    def _is_responder(self, c: x509.Certificate, resp: ocsp.OCSPResponse) -> bool:
        """Does `c` match the responderID of the response (by key hash or by name)?"""
        if resp.responder_key_hash is not None:
            return self._key_hash(c) == resp.responder_key_hash
        try:
            return c.subject == resp.responder_name
        except Exception:  # noqa: BLE001
            return False

    def _verify_response(self, resp: ocsp.OCSPResponse) -> str | None:
        signer_pub = None
        issuer_fp = self.issuer.fingerprint(hashes.SHA256())
        # The signer is the certificate named by the responderID: the CA itself or a delegated
        # responder. Other certificates in the response (e.g. the CA's own, as chain) are not the signer.
        named = [c for c in resp.certificates if self._is_responder(c, resp)]
        if named:
            c = named[0]
            if c.fingerprint(hashes.SHA256()) == issuer_fp:
                signer_pub = self.issuer.public_key()
            else:
                err = self._signer_ok(c)
                if err:
                    return err
                signer_pub = c.public_key()
        elif resp.responder_key_hash == self.key_hash or (resp.responder_key_hash is None and resp.responder_name == self.issuer.subject):
            signer_pub = self.issuer.public_key()  # signed directly by the CA
        else:
            last = _("OCSP response signer not found in the response")
            for c in resp.certificates:  # responderID not matched by any certificate: try delegated ones
                if c.fingerprint(hashes.SHA256()) == issuer_fp:
                    continue
                err = self._signer_ok(c)
                if err is None:
                    signer_pub = c.public_key()
                    break
                last = err
            if signer_pub is None:
                return last
        try:
            params = getattr(resp, "signature_algorithm_parameters", None)
            verify_signature(signer_pub, resp.signature, resp.tbs_response_bytes,
                             resp.signature_hash_algorithm, params if isinstance(params, padding.PSS) else None)
        except InvalidSignature:
            return _("invalid OCSP response signature")
        return None

    def query(self, serial: int) -> dict:
        """Return a dict with status, reason, time and/or error/flags."""
        try:
            req = ocsp.OCSPRequestBuilder().add_certificate_by_hash(
                self.name_hash, self.key_hash, serial, self.h).build()
            raw = http(self.url, data=req.public_bytes(serialization.Encoding.DER),
                       headers={"Content-Type": "application/ocsp-request",
                                "Accept": "application/ocsp-response"}, timeout=self.timeout,
                       tor=True)
            resp = ocsp.load_der_ocsp_response(raw)
        except Exception as e:  # noqa: BLE001
            return {"status": "error", "error": f"{type(e).__name__}: {e}"}
        if resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
            return {"status": "error", "error": f"responseStatus={resp.response_status.name}"}
        out: dict = {}
        if resp.serial_number != serial or resp.issuer_key_hash != self.key_hash:
            return {"status": "error", "error": _("response for a different CertID")}
        sig_err = self._verify_response(resp)
        if sig_err:
            out["sig_error"] = sig_err
        now = utcnow()
        this_u = aware(utc_attr(resp, "this_update"))
        next_u = aware(utc_attr(resp, "next_update"))
        if this_u and this_u > now + self.skew:
            out["stale"] = _("thisUpdate in the future ({t})", t=iso(this_u))
        elif next_u and next_u < now - self.skew:
            out["stale"] = _("response expired (nextUpdate {t})", t=iso(next_u))
        out["status"] = resp.certificate_status.name.lower()
        if resp.certificate_status == ocsp.OCSPCertStatus.REVOKED:
            rt = utc_attr(resp, "revocation_time")
            out["time"] = iso(rt)
            out["reason"] = reason_name(resp.revocation_reason)
        return out


# ------------------------------------------------------------------ comparison
FUTURE = "ocsp_future_revocation_time"
LATE = "ocsp_revocation_over_24h"  # |OCSP revocationTime - CRL date| > 24 h: lack of compliance (EN 319 411-1 REV-6.2.4-03A/03C)
LATE_LIMIT = 24 * 3600
LATE_BUCKETS = [(7 * 86400, "24 h–7 days"), (30 * 86400, "7–30 days"), (365 * 86400, "30 days–1 year"), (float("inf"), "over 1 year")]


def classify(entry: dict, o: dict, ref: str | None = None) -> list[str]:
    """Problems of one serial. `ref` (ISO time of the OCSP response, default: now) dates the future check."""
    problems = []
    st = o.get("status")
    if st == "error":
        return ["ocsp_error"]
    if o.get("sig_error"):
        problems.append("ocsp_signature_invalid")
    if o.get("stale"):
        problems.append("ocsp_stale")
    if st == "good":
        problems.append("ocsp_good")
    elif st == "unknown":
        problems.append("ocsp_unknown")
    elif st == "revoked":
        if o.get("time", "") > (ref or iso(utcnow())):  # revocationTime after the response was obtained
            problems.append(FUTURE)
        try:
            diff = abs((dt.datetime.strptime(o["time"], "%Y-%m-%dT%H:%M:%SZ")
                        - dt.datetime.strptime(iso(entry["time"]), "%Y-%m-%dT%H:%M:%SZ")).total_seconds())
        except (KeyError, ValueError):
            diff = float("inf")
        if diff > TIME_TOLERANCE:
            problems.append("revocation_time_mismatch")
            if LATE_LIMIT < diff < float("inf"):
                problems.append(LATE)
        if o.get("reason") != reason_name(entry["reason"]):
            problems.append("revocation_reason_mismatch")
    return problems


class RateLimiter:
    def __init__(self, rps: float):
        self._lock = threading.Lock()
        self._next = 0.0
        self.set_rate(rps)

    def set_rate(self, rps: float) -> None:
        with self._lock:
            self.rps = rps
            self.interval = 1.0 / rps if rps and rps > 0 else 0.0

    def wait(self):
        with self._lock:
            if not self.interval:
                return
            now = time.monotonic()
            t = max(now, self._next)
            self._next = t + self.interval
        if t > now:
            time.sleep(t - now)


class AutoThrottle:
    """Slow down when there are many recent errors and restore the previous rate on recovery.

    - Window of the last `window` responses; with `max_errors` or more errors (ocsp_error) the rate
      drops to `factor` × the current one (minimum `min_rps`) and, with Tor, the circuit is changed.
    - After `recover_after` consecutive successes the rate rises (÷ factor) until the initial rate is back.
    """

    def __init__(self, limiter: RateLimiter, base_rps: float, window: int, max_errors: int,
                 factor: float, min_rps: float, recover_after: int, say):
        self.lim, self.base = limiter, base_rps
        self.window, self.max_errors = window, max_errors
        self.factor, self.min_rps, self.recover_after = factor, min_rps, recover_after
        self.say = say
        self.recent: list[bool] = []
        self.streak = 0
        self.slowdowns = 0

    def record(self, is_error: bool) -> None:
        self.recent.append(is_error)
        del self.recent[:-self.window]
        self.streak = 0 if is_error else self.streak + 1
        cur = self.lim.rps
        if is_error and sum(self.recent) >= self.max_errors and cur > self.min_rps:
            new = max(self.min_rps, cur * self.factor)
            self.lim.set_rate(new)
            self.slowdowns += 1
            self.say(_("Slowing down: {e}/{w} recent errors → {cur:g} → {new:g} requests/s (initial rate: {base:g})",
                       e=sum(self.recent), w=len(self.recent), cur=cur, new=new, base=self.base))
            self.recent.clear()
            self.streak = 0
            if ROTATOR:
                ROTATOR.bump()  # new circuit (and usually another exit IP)
        elif cur < self.base and self.streak >= self.recover_after:
            new = min(self.base, cur / self.factor)
            self.lim.set_rate(new)
            self.say(_("Recovering: {n} consecutive successes → {cur:g} → {new:g} requests/s",
                       n=self.streak, cur=cur, new=new)
                     + (_(" (initial rate restored)") if new >= self.base else ""))
            self.streak = 0
            self.recent.clear()


def done_count(done: dict, entries: list[dict]) -> int:
    return sum(1 for e in entries if e["serial"] in done)


def slug(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "-" for c in name.lower()).strip("-")


def process_ca(ca: dict, args, base: Path, out_dir: Path) -> dict:
    name = ca["name"]
    load_base = base
    res = {"name": name, "warnings": [], "info": [], "fatal": None, "total": 0, "checked": 0,
           "counts": {}, "rows": [], "ocsp_url": None, "tbuckets": {}, "tmax": 0,
           "monthly": {}, "hist": {}, "per_min": {}, "partial": False, "future": 0, "future_max": "", "ocsp_revoked": 0,
           "future_by_ocsp_year": {}, "future_by_crl_year": {},
           "status_by_crl_year": {}, "late": 0, "late_before": 0, "late_future": 0, "late_buckets": {}, "late_by_crl_year": {}, "late_max_s": 0, "sig": 0, "sig_by_crl_year": {}, "sig_reasons": {}, "ts_min": "", "ts_max": "", "ts_n": 0}
    try:
        issuer = load_cert(ca["issuer_cert"], base)
        revoked = collect_revoked(ca, issuer, load_base, res["warnings"], res["info"])
        url = ca.get("ocsp_url")
        if not url and ca.get("sample_cert"):
            url = ocsp_url_from_cert(load_cert(ca["sample_cert"], base))
        if not url:
            raise ValueError(_("no OCSP URL: set ocsp_url or sample_cert (a certificate issued by the CA "
                               "whose AIA extension names the responder)"))
    except Exception as e:  # noqa: BLE001
        res["fatal"] = f"{type(e).__name__}: {e}"
        return res
    res["ocsp_url"] = url
    entries = sorted(revoked.values(), key=lambda e: e["serial"])
    res["total"] = len(entries)
    if args.sample and args.sample < len(entries):
        entries = random.Random(args.seed).sample(entries, args.sample)
        res["partial"] = True
        res["info"].append(_("Random sample of {n} serials (seed {seed})", n=args.sample, seed=args.seed))
    elif args.limit:
        res["partial"] = True
        entries = entries[: args.limit]

    ckpt = out_dir / f"results-{slug(name)}.jsonl"
    done: dict[int, dict] = {}
    if args.resume and ckpt.exists():
        for line in ckpt.read_text().splitlines():
            try:
                r = json.loads(line)
                if r["ocsp"].get("status") != "error":
                    done[int(r["serial"], 16)] = r
            except Exception:  # noqa: BLE001
                continue
    elif ckpt.exists():
        ckpt.unlink()

    res["untested"] = 0
    if args.report_only:
        res["untested"] = sum(1 for e in entries if e["serial"] not in done)
        entries = [e for e in entries if e["serial"] in done]
        res["total"] = len(entries) + res["untested"]
        res["info"].append(_("--report-only mode: no OCSP requests; only already saved results "
                             "({n} serials; {u} CRL serials without a saved result)",
                             n=len(entries), u=res["untested"]))
    checker = OcspChecker(issuer, url, args.timeout)
    limiter = RateLimiter(args.rps)
    ev_log = out_dir / "rate-changes.log"

    def say(msg: str) -> None:
        line = f"[{dt.datetime.now():%H:%M:%S}] {name}: {msg}"
        if not args.quiet:
            print(line, flush=True)
        with ev_log.open("a") as fh:
            fh.write(f"{dt.datetime.now().isoformat(timespec='seconds')} {name}: {msg}\n")

    throttle = None
    if args.rps > 0 and not args.no_auto_throttle:
        throttle = AutoThrottle(limiter, args.rps, args.throttle_window, args.throttle_errors,
                                args.throttle_factor, min(args.min_rps, args.rps), args.recover_after, say)
    lock = threading.Lock()
    todo = [e for e in entries if e["serial"] not in done]

    def work(e):
        limiter.wait()
        o = checker.query(e["serial"])
        return e, o

    rows: list[dict] = []
    live: dict[str, int] = {}  # serials per problem type (one serial may have several types)
    nbad = [0]  # serials with at least one problem: counted once each
    for e in entries:  # resume: progress includes what was already saved
        if e["serial"] in done:
            probs0 = classify(e, done[e["serial"]]["ocsp"], done[e["serial"]].get("ts"))
            nbad[0] += 1 if probs0 else 0
            for p in probs0 or ["ok"]:
                live[p] = live.get(p, 0) + 1
    t0 = time.monotonic()
    last = [t0]
    total_todo = len(todo)
    already = len(entries) - total_todo

    shown = [0]

    def progress(n: int, force: bool = False) -> None:
        now = time.monotonic()
        if args.quiet or n == shown[0] or not (
                force or n % args.progress_every == 0 or now - last[0] >= args.progress_secs):
            return
        last[0], shown[0] = now, n
        rate = n / (now - t0) if now > t0 else 0
        eta = (total_todo - n) / rate if rate else 0
        bad = {k: v for k, v in live.items() if k != "ok"}
        print(f"[{dt.datetime.now():%H:%M:%S}] {name}: {n + already}/{len(entries)} "
              f"({loc(f'{100 * (n + already) / max(1, len(entries)):.1f}')}%) · OK {live.get('ok', 0)} · "
              + _("discrepancies {n}", n=nbad[0]) + (f" {bad}" if bad else "")
              + " · " + _("{rate} requests/s", rate=loc(f"{rate:.1f}"))
              + (_(" (limit {lim:g}/s, slowed down)", lim=limiter.rps) if throttle and limiter.rps < args.rps else "")
              + " · " + _("~{h}h{m:02d}m left", h=int(eta // 3600), m=int(eta % 3600 // 60)),
              flush=True)

    if already and not args.quiet:
        bad0 = {k: v for k, v in live.items() if k != "ok"}
        print(_("[{name}] resuming: {done} already done (OK {ok}, discrepancies {bad})",
                name=name, done=already, ok=live.get("ok", 0), bad=nbad[0])
              + (f" {bad0}" if bad0 else "") + _(", {todo} to do", todo=total_todo), flush=True)
    with ckpt.open("a") as f, ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(work, e) for e in todo]
        try:
            for n, fu in enumerate(as_completed(futs), 1):
                e, o = fu.result()
                rec = {"serial": format(e["serial"], "x"), "crl_time": iso(e["time"]),
                       "crl_reason": reason_name(e["reason"]), "ocsp": o,
                       "ts": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")}
                with lock:
                    f.write(json.dumps(rec) + "\n")
                    f.flush()
                    done[e["serial"]] = rec
                    probs1 = classify(e, o, rec["ts"])
                    nbad[0] += 1 if probs1 else 0
                    for p in probs1 or ["ok"]:
                        live[p] = live.get(p, 0) + 1
                    if throttle:
                        throttle.record(o.get("status") == "error")
                    progress(n)
        except KeyboardInterrupt:
            # Exit now: do not wait for in-flight requests (may take > 1 min with timeouts and
            # retries). Every result has already been written and flushed above.
            ex.shutdown(wait=False, cancel_futures=True)
            f.flush()
            print("\n" + _("Interrupted ({n}/{total} of {name} tested). Progress saved in results-*.jsonl; "
                          "to resume, run the same command again with --resume "
                          "(without --resume the progress is deleted).",
                          n=done_count(done, entries), total=len(entries), name=name),
                  file=sys.stderr, flush=True)
            os._exit(130)
    progress(total_todo, force=True)
    for e in entries:
        r = done[e["serial"]]
        o = r["ocsp"]
        probs = classify(e, o, r.get("ts"))
        res["checked"] += 1
        if o.get("status") == "revoked":
            res["ocsp_revoked"] += 1
        if FUTURE in probs:
            res["future"] += 1
            res["future_max"] = max(res["future_max"], o["time"])
            for key, year in (("future_by_ocsp_year", o["time"][:4]), ("future_by_crl_year", iso(e["time"])[:4])):
                res[key][year] = res[key].get(year, 0) + 1
        m = res["monthly"].setdefault(iso(e["time"])[:7], [0, 0])
        m[0] += 1
        m[1] += 1 if probs else 0
        if o.get("status") == "revoked":
            tdh = time_diff(r["crl_time"], o.get("time"))
            if tdh is not None:
                hb = hist_bin(tdh)
                res["hist"][hb] = res["hist"].get(hb, 0) + 1
        if r.get("ts"):
            res["ts_n"] += 1
            res["ts_min"] = min(res["ts_min"] or r["ts"], r["ts"])
            res["ts_max"] = max(res["ts_max"], r["ts"])
            mn = r["ts"][:16]
            res["per_min"][mn] = res["per_min"].get(mn, 0) + 1
        if not probs:
            res["counts"]["ok"] = res["counts"].get("ok", 0) + 1
            continue
        for p in probs:
            res["counts"][p] = res["counts"].get(p, 0) + 1
        td = time_diff(r["crl_time"], o.get("time")) if o.get("status") == "revoked" else None
        if "revocation_time_mismatch" in probs and td is not None:
            b = bucket(td)
            res["tbuckets"][b] = res["tbuckets"].get(b, 0) + 1
            res["tmax"] = max(res["tmax"], td, key=abs)
        if "ocsp_good" in probs or "ocsp_unknown" in probs:
            y = iso(e["time"])[:4]
            res["status_by_crl_year"][y] = res["status_by_crl_year"].get(y, 0) + 1
        if "ocsp_signature_invalid" in probs:
            res["sig"] += 1
            y = iso(e["time"])[:4]
            res["sig_by_crl_year"][y] = res["sig_by_crl_year"].get(y, 0) + 1
            why = str(o.get("sig_error") or "")
            res["sig_reasons"][why] = res["sig_reasons"].get(why, 0) + 1
        if LATE in probs and td is not None:
            res["late"] += 1
            res["late_before"] += 1 if td < 0 else 0
            res["late_future"] += 1 if FUTURE in probs else 0
            lb = next(label for lim, label in LATE_BUCKETS if abs(td) <= lim)
            res["late_buckets"][lb] = res["late_buckets"].get(lb, 0) + 1
            y = iso(e["time"])[:4]
            res["late_by_crl_year"][y] = res["late_by_crl_year"].get(y, 0) + 1
            res["late_max_s"] = max(res["late_max_s"], abs(td))
        res["rows"].append({
            "ca": name, "serial_hex": r["serial"], "problems": ";".join(probs),
            "crl_revocation_time": r["crl_time"], "crl_reason": r["crl_reason"],
            "ocsp_status": o.get("status", ""), "ocsp_revocation_time": o.get("time", ""),
            "ocsp_reason": o.get("reason", ""),
            "time_diff_s": "" if td is None else td,
            "detail": o.get("error") or o.get("sig_error") or o.get("stale") or "",
        })
    return res


CSV_FIELDS = ["ca", "serial_hex", "problems", "crl_revocation_time", "crl_reason",
              "ocsp_status", "ocsp_revocation_time", "ocsp_reason", "time_diff_s", "detail"]

# Buckets of the revocation-time difference (OCSP − CRL), in seconds
TIME_BUCKETS = [(2, "up to 2 s"), (10, "3–10 s"), (60, "11–60 s"), (600, "1–10 min"),
                (3600, "10–60 min"), (float("inf"), "over 1 h")]


def time_diff(crl_time: str, ocsp_time: str) -> int | None:
    try:
        f = "%Y-%m-%dT%H:%M:%SZ"
        return int((dt.datetime.strptime(ocsp_time, f) - dt.datetime.strptime(crl_time, f)).total_seconds())
    except (TypeError, ValueError):
        return None


HIST_BINS = ["OCSP earlier", "0 s", "1 s", "2 s", "3–10 s", "11–60 s", "1–10 min", "10–60 min", "over 1 h"]


def hist_bin(diff: int) -> str:
    if diff < 0:
        return HIST_BINS[0]
    for lim, label in ((0, "0 s"), (1, "1 s"), (2, "2 s"), (10, "3–10 s"), (60, "11–60 s"),
                       (600, "1–10 min"), (3600, "10–60 min")):
        if diff <= lim:
            return label
    return "over 1 h"


def bucket(diff: int) -> str:
    a = abs(diff)
    return next(label for lim, label in TIME_BUCKETS if a <= lim)


def write_reports(results: list[dict], out_dir: Path, started: dt.datetime) -> None:
    with (out_dir / "discrepancies.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, CSV_FIELDS)
        w.writeheader()
        for r in results:
            w.writerows(r["rows"])
    L = ["# " + _("CRL ↔ OCSP check"), "",
         "- " + _("Run: {t}", t=iso(started)), "- " + _("Program: {p}", p=USER_AGENT),
         "- " + _("Revocation time tolerance: {tol:g} s", tol=TIME_TOLERANCE), "",
         "| " + " | ".join([_("CA"), _("Revoked in CRL"), _("Checked"), _("OK"), _("Discrepancies"), _("Status")]) + " |",
         "|---|---:|---:|---:|---:|---|"]
    for r in results:
        bad = len(r["rows"])
        state = _("ERROR: {e}", e=r["fatal"]) if r["fatal"] else ("OK" if not bad else _("DISCREPANCIES"))
        L.append(f"| {r['name']} | {r['total']} | {r['checked']} | {r['counts'].get('ok', 0)} | {bad} | {state} |")
    def yr_table(key: str, first: str) -> list[str]:
        years = sorted({y for r in results for y in r[key]})
        out = ["", "| " + " | ".join([first] + [r["name"] for r in results] + [_("Total")]) + " |", "|---|" + "---:|" * (len(results) + 1)]
        for y in years:
            vals = [r[key].get(y, 0) for r in results]
            out.append(f"| {y} | " + " | ".join(str(v) for v in vals) + f" | {sum(vals)} |")
        return out

    def pct(a: int, b: int) -> str:
        return loc(f"{100 * a / max(1, b):.1f}")

    L += ["", "## " + _("SERIOUS ERROR: different status in the CRL and in OCSP"), "",
          _("Serials revoked in the CRL for which OCSP answers good or unknown (EN 319 411-1, CSS-6.3.10-08 and -09)."), "",
          "| " + " | ".join([_("CA"), _("Tested"), "good", "unknown", "%"]) + " |", "|---|---:|---:|---:|---:|"]
    for r in results:
        g, u = r["counts"].get("ocsp_good", 0), r["counts"].get("ocsp_unknown", 0)
        L.append(f"| {r['name']} | {r['checked']} | {g} | {u} | {pct(g + u, r['checked'])} |")
    L += yr_table("status_by_crl_year", _("Year of the CRL revocation date"))
    L += ["", "## " + _("SERIOUS ERROR: OCSP revocation date in the future"), "",
          _("OCSP reports status revoked but a revocationTime after the date of the response (RFC 6960, 2.4: the time at which the certificate was revoked)."), "",
          "| " + " | ".join([_("CA"), _("Revoked in OCSP"), _("With a future date"), "%", _("Latest date")]) + " |", "|---|---:|---:|---:|---|"]
    for r in results:
        L.append(f"| {r['name']} | {r['ocsp_revoked']} | {r['future']} | {pct(r['future'], r['ocsp_revoked'])} | {r['future_max'] or '—'} |")
    L += yr_table("future_by_ocsp_year", _("Year of the OCSP date"))
    L += ["", "## " + _("LACK OF COMPLIANCE: difference over 24 hours between the CRL date and the OCSP revocation time"), "",
          _("EN 319 411-1, REV-6.2.4-03A and -03C: the 24 hour maximum delay applies to both CRL and OCSP."), "",
          "| " + " | ".join([_("CA"), _("Revoked in OCSP"), _("Over 24 h"), "%", _("OCSP earlier than CRL"), _("Of which future date"), _("Largest difference (days)")]) + " |",
          "|---|---:|---:|---:|---:|---:|---:|"]
    for r in results:
        L.append(f"| {r['name']} | {r['ocsp_revoked']} | {r['late']} | {pct(r['late'], r['ocsp_revoked'])} | {r['late_before']} | {r['late_future']} | {r['late_max_s'] // 86400} |")
    L += ["", "| " + " | ".join([_("Difference")] + [r["name"] for r in results]) + " |", "|---|" + "---:|" * len(results)]
    for _lim, label in LATE_BUCKETS:
        L.append(f"| {_(label)} | " + " | ".join(str(r["late_buckets"].get(label, 0)) for r in results) + " |")
    L += yr_table("late_by_crl_year", _("Year of the CRL revocation date"))
    if any(r.get("sig") for r in results):
        L += ["", "## " + _("SERIOUS ERROR: OCSP response whose signature or responder certificate does not validate"), "",
              _("The OCSP response is not signed by the CA or by a responder certificate issued directly by it (RFC 6960, 4.2.2.2)."), "",
              "| " + " | ".join([_("CA"), _("Tested"), _("Invalid signature"), "%"]) + " |", "|---|---:|---:|---:|"]
        for r in results:
            L.append(f"| {r['name']} | {r['checked']} | {r['sig']} | {pct(r['sig'], r['checked'])} |")
        L += ["", "| " + " | ".join([_("CA"), _("Reason"), _("Serials")]) + " |", "|---|---|---:|"]
        for r in results:
            for why, n in sorted(r["sig_reasons"].items(), key=lambda kv: -kv[1]):
                L.append(f"| {r['name']} | {why.replace('|', '/')} | {n} |")
        L += yr_table("sig_by_crl_year", _("Year of the CRL revocation date"))
    errs = [(r["name"], r["counts"].get("ocsp_error", 0), r.get("untested", 0)) for r in results if r["counts"].get("ocsp_error", 0) + r.get("untested", 0)]
    if errs:
        L += ["", "## " + _("SERIALS NOT CHECKED"), "",
              _("These serials have no valid OCSP result: the OCSP request failed (connection or responder errors), or the serial was added to the CRL after the last test, or the run was interrupted. Run crl-ocsp-check again with --resume (same command, same --out-dir): only these serials are queried."), "",
              "| " + " | ".join([_("CA"), _("Connection errors"), _("Not yet tested")]) + " |", "|---|---:|---:|"] + [f"| {n} | {e} | {u} |" for n, e, u in errs]
    for r in results:
        L += ["", f"## {r['name']}", ""]
        if r["fatal"]:
            L.append("- " + _("Error: {e}", e=r["fatal"]))
            continue
        L.append("- " + _("OCSP responder: {u}", u=r["ocsp_url"]))
        for i in r["info"]:
            L.append(f"- {i}")
        if r["checked"] < r["total"]:
            L.append("- " + _("Only {c} of {t} checked (--limit/--sample)", c=r["checked"], t=r["total"]))
        for wmsg in r["warnings"]:
            L.append("- " + _("Warning: {w}", w=wmsg))
        if r["tbuckets"]:
            L += ["", _("Revocation time differences above {tol:g} s (OCSP − CRL; positive = OCSP later; "
                        "largest: {mx:+d} s):", tol=TIME_TOLERANCE, mx=r["tmax"]), "",
                  "| " + _("Difference") + " | " + _("Serials") + " |", "|---|---:|"]
            L += [f"| {_(label)} | {r['tbuckets'][label]} |" for _lim, label in TIME_BUCKETS if label in r["tbuckets"]]
            L.append("")
        def md_list(rows_: list[dict], head: str) -> None:
            if not rows_:
                return
            L.extend(["", "### " + head, "",
                      "| " + " | ".join([_("Serial (hex)"), _("Problem"), _("Revoked in CRL"), _("CRL reason"), _("OCSP"), _("Detail")]) + " |",
                      "|---|---|---|---|---|---|"])
            for x in sorted(rows_, key=lambda x: x["crl_revocation_time"])[:500]:
                L.append(f"| `{x['serial_hex']}` | {x['problems']} | {x['crl_revocation_time']} | "
                         f"{x['crl_reason']} | {x['ocsp_status']} | {str(x['detail']).replace('|', '/')} |")
            if len(rows_) > 500:
                L.append("\n" + _("(showing 500 of {n}; full list in discrepancies.csv)", n=len(rows_)))

        has = lambda x, k: k in x["problems"].split(";")
        st_rows = [x for x in r["rows"] if has(x, "ocsp_good") or has(x, "ocsp_unknown")]
        md_list(st_rows, _("Revoked in the CRL but not as `revoked` in OCSP ({n})", n=len(st_rows)))
        sg_rows = [x for x in r["rows"] if has(x, "ocsp_signature_invalid")]
        md_list(sg_rows, _("OCSP responses whose signature or responder certificate does not validate ({n})", n=len(sg_rows)))
        er_rows = [x for x in r["rows"] if has(x, "ocsp_error")]
        md_list(er_rows, _("Not checked: connection or responder errors ({n})", n=len(er_rows)))
        tdiffs = [x for x in r["rows"] if x["time_diff_s"] != "" and "revocation_time_mismatch" in x["problems"]]
        if tdiffs:
            L += ["", "### " + _("Largest revocation time differences (OCSP − CRL)"), "",
                  "| " + " | ".join([_("Serial (hex)"), _("Date in CRL"), _("Date in OCSP"), _("Difference (s)")]) + " |",
                  "|---|---|---|---:|"]
            for x in sorted(tdiffs, key=lambda x: -abs(int(x["time_diff_s"])))[:20]:
                L.append(f"| `{x['serial_hex']}` | {x['crl_revocation_time']} | {x['ocsp_revocation_time']} | "
                         f"{int(x['time_diff_s']):+d} |")
            L.append("")
        kinds = {k: v for k, v in r["counts"].items() if k != "ok"}
        if kinds:
            L.append("- " + _("Discrepancies by type: ") + ", ".join(f"{k}={v}" for k, v in sorted(kinds.items())))
    (out_dir / "summary.md").write_text("\n".join(L) + "\n")


def main(argv=None) -> int:
    pre = argparse.ArgumentParser(add_help=False)  # --lang is needed before building the real parser
    pre.add_argument("--lang", choices=["en", "pt"], default=os.environ.get("CRL_OCSP_CHECK_LANG", "en"))
    known, _rest = pre.parse_known_args(argv)
    set_lang(known.lang)
    ap = argparse.ArgumentParser(description=_(__doc__), formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lang", choices=["en", "pt"], default=known.lang,
                    help=_("language of messages and reports (default: en; env CRL_OCSP_CHECK_LANG)"))
    ap.add_argument("config", help=_("YAML file with the list of CAs (see config.example.yaml)"))
    ap.add_argument("--out-dir", default="crl-ocsp-check-out", help=_("output folder"))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--rps", type=float, default=10, help=_("max OCSP requests/s per CA (0 = unlimited)"))
    ap.add_argument("--no-auto-throttle", action="store_true",
                    help=_("disable automatic slowdown when there are many errors"))
    ap.add_argument("--throttle-window", type=int, default=20, help=_("number of recent responses evaluated"))
    ap.add_argument("--throttle-errors", type=int, default=5,
                    help=_("number of ocsp_error in the window that triggers a slowdown"))
    ap.add_argument("--throttle-factor", type=float, default=0.5, help=_("rate reduction factor (0–1)"))
    ap.add_argument("--min-rps", type=float, default=1.0, help=_("minimum rate when slowing down (requests/s)"))
    ap.add_argument("--recover-after", type=int, default=100,
                    help=_("consecutive successes needed to step the rate back up towards the initial rate"))
    ap.add_argument("--timeout", type=float, default=20)
    ap.add_argument("--limit", type=int, default=0, help=_("check only the first N serials (testing)"))
    ap.add_argument("--time-tolerance", type=float, default=1.0,
                    help=_("maximum difference (s) accepted between CRL and OCSP revocation time (0 = exact)"))
    ap.add_argument("--no-html", action="store_true", help=_("do not generate report.html"))
    ap.add_argument("--report-only", action="store_true",
                    help=_("regenerate reports from results-*.jsonl without making OCSP requests"))
    ap.add_argument("--sample", type=int, default=0, help=_("random sample of N serials per CA"))
    ap.add_argument("--seed", type=int, default=1, help=_("sample seed (reproducible)"))
    ap.add_argument("--resume", action="store_true", help=_("resume from results-*.jsonl"))
    ap.add_argument("--only", help=_("process only the CA with this name"))
    ap.add_argument("--quiet", action="store_true", help=_("no progress on stdout"))
    ap.add_argument("--progress-every", type=int, default=200, help=_("progress line every N requests"))
    ap.add_argument("--progress-secs", type=float, default=30, help=_("or every N seconds"))
    ap.add_argument("--tor", action="store_true",
                    help=_("OCSP requests via Tor (SOCKS5), changing circuit/IP every --rotate-every requests"))
    ap.add_argument("--tor-host", default="127.0.0.1")
    ap.add_argument("--tor-port", type=int, default=9050, help=_("9050 (tor daemon) or 9150 (Tor Browser)"))
    ap.add_argument("--no-geo", action="store_true",
                    help=_("do not look up the exit IP location (IP only, via check.torproject.org)"))
    ap.add_argument("--rotate-every", type=int, default=50, help=_("requests per Tor circuit"))
    args = ap.parse_args(argv)
    if args.report_only:  # never delete saved results when only regenerating reports
        args.resume = True

    global ROTATOR, TIME_TOLERANCE
    try:  # macOS: low default limit (256); raise it to the maximum allowed
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = 10240 if hard == resource.RLIM_INFINITY else min(10240, hard)
        if soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except (ImportError, ValueError, OSError):
        pass
    TIME_TOLERANCE = args.time_tolerance
    if args.tor:
        try:
            import requests  # noqa: F401
            import socks  # noqa: F401
        except ImportError:
            print(_("--tor requires: pip install 'requests[socks]'"), file=sys.stderr)
            return 2
        pass
    cfg_path = Path(args.config).resolve()
    cfg = yaml.safe_load(cfg_path.read_text())
    cas = cfg.get("cas") or []
    n_cas_cfg = len(cas)
    if args.only:
        cas = [c for c in cas if c.get("name") == args.only]
    if not cas:
        print(_("No CA to process."), file=sys.stderr)
        return 2
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if args.tor:
        ROTATOR = TorRotator(args.tor_host, args.tor_port, args.rotate_every, quiet=args.quiet,
                             log_path=out_dir / "tor-circuits.log", geo=not args.no_geo)
    started = utcnow()
    try:
        results = [process_ca(ca, args, cfg_path.parent, out_dir) for ca in cas]
    except KeyboardInterrupt:
        print("\n" + _("Interrupted. Progress is saved in results-*.jsonl; to resume, run the same "
                      "command again with --resume (without --resume the progress is deleted)."), file=sys.stderr)
        return 130
    write_reports(results, out_dir, started)
    if not args.no_html:
        from . import report_html
        report_html.write(results, out_dir, {
            "started": iso(started), "tolerance": TIME_TOLERANCE, "tor": bool(args.tor),
            "command": " ".join(sys.argv), "program": USER_AGENT, "resumed": bool(args.resume),
            "report_only": bool(args.report_only),
            "cas_configured": n_cas_cfg, "lang": known.lang})
        print(_("HTML report: {p}", p=out_dir / "report.html"), file=sys.stderr)
    print((out_dir / "summary.md").read_text())
    errs = [(r["name"], r["counts"].get("ocsp_error", 0), r.get("untested", 0)) for r in results if r["counts"].get("ocsp_error", 0) + r.get("untested", 0)]
    if errs:
        bold = "\033[1;31m" if sys.stdout.isatty() else ""
        end = "\033[0m" if sys.stdout.isatty() else ""
        bar = "=" * 78
        print(f"\n{bold}{bar}\n" + _("⚠ NOT CHECKED: {n} serials without a valid OCSP result", n=sum(e + u for _n, e, u in errs))
              + f"\n{bar}{end}")
        for n, e, u in errs:
            print(f"  {n}: " + _("{e} connection errors, {u} not yet tested (new in the CRL or run interrupted)", e=e, u=u))
        print(f"\n{bold}" + _("Run crl-ocsp-check again with --resume (same command, same --out-dir): only these serials are queried.")
              + f"{end}\n" + _("The results already obtained are kept; the reports are regenerated at the end.") + "\n")
    if any(r["fatal"] for r in results):
        return 2
    return 1 if any(r["rows"] for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
