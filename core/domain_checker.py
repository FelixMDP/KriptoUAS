"""
Pengecekan apakah varian domain sudah terdaftar / aktif, plus enrichment
(sertifikat SSL/TLS dan umur domain via RDAP) dan perhitungan skor risiko.

Catatan:
  - Cek DNS memakai resolver bawaan OS (socket.getaddrinfo), dijalankan
    paralel dengan ThreadPoolExecutor dan dibatasi jumlah worker-nya
    (rate-limit sederhana) supaya tidak membanjiri DNS server.
  - Hasil disimpan di cache dalam memori supaya pengecekan ulang cepat.
  - RDAP adalah pengganti modern WHOIS (format JSON, lewat HTTPS).
"""

from __future__ import annotations

import json
import socket
import ssl
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from .domain_generator import Variant

_DNS_CACHE: dict[str, list[str]] = {}


def resolve(domain_puny: str, timeout: float = 3.0) -> list[str]:
    """Kembalikan daftar IP jika domain resolve, list kosong jika tidak."""
    if domain_puny in _DNS_CACHE:
        return _DNS_CACHE[domain_puny]
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(domain_puny, None)
        ips = sorted({i[4][0] for i in infos})
    except (socket.gaierror, socket.timeout, UnicodeError, OSError):
        ips = []
    finally:
        socket.setdefaulttimeout(old)
    _DNS_CACHE[domain_puny] = ips
    return ips


def check_registered(variants: list[Variant], max_workers: int = 20,
                     limit: int = 200) -> list[dict]:
    """Cek DNS untuk `limit` varian teratas (paling mirip) secara paralel."""
    targets = variants[:limit]
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        all_ips = list(pool.map(lambda v: resolve(v.punycode), targets))
    results = []
    for v, ips in zip(targets, all_ips):
        row = v.to_dict()
        row["registered"] = bool(ips)
        row["ips"] = ips
        row["risk"], row["risk_level"] = risk_score(v, bool(ips))
        results.append(row)
    results.sort(key=lambda r: (-r["registered"], -r["risk"]))
    return results


# --- Enrichment ---------------------------------------------------------------
def ssl_info(domain_puny: str, timeout: float = 4.0) -> dict:
    """Ambil sertifikat TLS dari port 443. Ini bagian 'kripto'-nya:
    sertifikat X.509 ditandatangani CA memakai kriptografi kunci publik
    (RSA/ECDSA). Situs phishing sering memakai sertifikat gratis yang baru
    diterbitkan, sehingga umur sertifikat yang sangat muda = mencurigakan."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain_puny, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain_puny) as tls:
                cert = tls.getpeercert()
                cipher = tls.cipher()
                version = tls.version()
    except ssl.SSLCertVerificationError as e:
        return {"ok": False, "error": f"Sertifikat TIDAK valid: {e.verify_message}"}
    except Exception as e:  # noqa: BLE001 - demo: tampilkan error apa pun
        return {"ok": False, "error": f"Tidak bisa konek HTTPS: {type(e).__name__}"}

    def _name(seq):
        return {k: v for tup in seq for (k, v) in tup}

    not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    age_days = (datetime.now(timezone.utc) - not_before).days
    return {
        "ok": True,
        "subject": _name(cert.get("subject", ())).get("commonName", "-"),
        "issuer": _name(cert.get("issuer", ())).get("organizationName", "-"),
        "valid_from": not_before.date().isoformat(),
        "valid_until": not_after.date().isoformat(),
        "cert_age_days": age_days,
        "san": [v for (k, v) in cert.get("subjectAltName", ()) if k == "DNS"][:8],
        "tls_version": version,
        "cipher": cipher[0] if cipher else "-",
    }


def rdap_info(domain_puny: str, timeout: float = 6.0) -> dict:
    """Tanggal registrasi domain via RDAP (rdap.org mengarahkan ke registry)."""
    url = f"https://rdap.org/domain/{domain_puny}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "phish-demo/1.0",
                                                   "Accept": "application/rdap+json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.load(resp)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"RDAP gagal: {type(e).__name__}"}
    created = None
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration":
            created = ev.get("eventDate", "")[:10]
    registrar = "-"
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            vcard = ent.get("vcardArray", [None, []])[1]
            for item in vcard:
                if item[0] == "fn":
                    registrar = item[3]
    age_days = None
    if created:
        age_days = (datetime.now(timezone.utc).date() - datetime.fromisoformat(created).date()).days
    return {"ok": True, "created": created, "domain_age_days": age_days, "registrar": registrar}


def enrich(domain_puny: str) -> dict:
    start = time.time()
    info = {"domain": domain_puny, "ips": resolve(domain_puny)}
    info["ssl"] = ssl_info(domain_puny) if info["ips"] else {"ok": False, "error": "Tidak resolve"}
    info["rdap"] = rdap_info(domain_puny)
    info["elapsed"] = round(time.time() - start, 2)
    return info


# --- Skor risiko -------------------------------------------------------------
TECHNIQUE_WEIGHT = {
    "homoglyph-idn": 25, "homoglyph": 20, "subdomain": 15, "tld-swap": 10,
    "omission": 10, "repetition": 10, "transposition": 10, "keyboard": 8,
    "vowel-swap": 8, "hyphenation": 8, "bitflip": 5,
}


def risk_score(v: Variant, registered: bool) -> tuple[int, str]:
    """Skor 0-100: kemiripan visual (maks 50) + bobot teknik (maks 25) + terdaftar (25)."""
    score = v.similarity * 0.5 + TECHNIQUE_WEIGHT.get(v.technique, 5)
    if registered:
        score += 25
    score = int(min(100, round(score)))
    level = "TINGGI" if score >= 75 else "SEDANG" if score >= 55 else "RENDAH"
    return score, level
