"""
Analisis URL hasil decode QR code untuk mencari indikator phishing (quishing).

Setiap pemeriksaan menghasilkan "temuan" dengan poin risiko. Total poin
dibatasi 0-100 lalu dikonversi ke level AMAN / WASPADA / BAHAYA.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
import urllib.request

from .domain_generator import skeleton, split_domain, visual_similarity

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "s.id", "shorturl.at", "rb.gy", "tiny.cc",
    "qrco.de", "lnkd.in", "t.ly", "v.gd", "short.io",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "zip", "mov", "click", "link", "tk", "ml", "ga", "cf", "gq",
    "work", "rest", "cam", "monster", "icu", "support", "online", "site",
}

PHISH_KEYWORDS = [
    "login", "signin", "verify", "verifikasi", "account", "akun", "update",
    "secure", "password", "bank", "wallet", "confirm", "suspend", "reward",
    "hadiah", "gratis", "bonus", "invoice", "payment", "pembayaran", "otp",
]

# Merek yang sering ditiru (dipakai untuk deteksi lookalike).
KNOWN_BRANDS = [
    "google.com", "microsoft.com", "office.com", "apple.com", "paypal.com",
    "facebook.com", "instagram.com", "whatsapp.com", "amazon.com", "netflix.com",
    "bca.co.id", "klikbca.com", "bankmandiri.co.id", "bri.co.id", "bni.co.id",
    "tokopedia.com", "shopee.co.id", "gojek.com", "dana.id", "ovo.id",
    "pajak.go.id", "binance.com", "coinbase.com", "linkedin.com",
]


def _finding(points: int, title: str, detail: str) -> dict:
    return {"points": points, "title": title, "detail": detail}


def analyze_url(raw: str, follow_redirects: bool = False) -> dict:
    """Analisis isi QR. `raw` bisa URL, teks biasa, data:, javascript:, dll."""
    raw = raw.strip()
    findings: list[dict] = []
    result = {"input": raw, "findings": findings, "redirects": []}

    lower = raw.lower()
    # 1. Skema berbahaya
    if lower.startswith("javascript:"):
        findings.append(_finding(90, "Skema javascript:", "QR menjalankan kode JavaScript, hampir pasti berbahaya."))
    if lower.startswith("data:"):
        findings.append(_finding(70, "Data URI", "Halaman disisipkan langsung di dalam QR (data:), sering dipakai untuk menyembunyikan form login palsu."))
    if not re.match(r"^[a-z][a-z0-9+.-]*:", lower):
        result["type"] = "text"
        if re.match(r"^[\w.-]+\.[a-z]{2,}(/|$)", lower):
            raw = "http://" + raw      # domain tanpa skema, anggap URL
        else:
            result.update(score=0, level="INFO", host=None)
            findings.append(_finding(0, "Bukan URL", "Isi QR berupa teks biasa."))
            return result
    if lower.startswith(("data:", "javascript:")):
        return _finalize(result)

    parsed = urllib.parse.urlsplit(raw)
    result["type"] = parsed.scheme
    if parsed.scheme in ("tel", "sms", "mailto", "wifi"):
        findings.append(_finding(10, f"Skema {parsed.scheme}:", "QR akan membuka aplikasi telepon/SMS/email/WiFi. Periksa tujuannya."))
        return _finalize(result)

    host = (parsed.hostname or "").lower()
    result["host"] = host

    # 2. HTTP tanpa enkripsi
    if parsed.scheme == "http":
        findings.append(_finding(15, "Tanpa HTTPS", "Koneksi tidak dienkripsi TLS, data bisa disadap/dimodifikasi."))

    # 3. Karakter '@' (userinfo) untuk menyamarkan host
    if parsed.username or "@" in parsed.netloc:
        fake = parsed.netloc.rsplit("@", 1)[0]
        pts = 60 if any(b in fake for b in KNOWN_BRANDS) else 45
        findings.append(_finding(pts, "Simbol @ di URL", f"Terlihat seperti '{fake}', padahal browser akan membuka '{host}'."))

    # 4. Host berupa alamat IP
    try:
        ipaddress.ip_address(host)
        findings.append(_finding(30, "Host berupa IP", "Situs resmi hampir tidak pernah memakai alamat IP langsung."))
        is_ip = True
    except ValueError:
        is_ip = False
    if not is_ip:
        _check_domain(host, result, findings)
    _check_rest(raw, parsed, host, result, findings, follow_redirects)
    return _finalize(result)


def _check_domain(host: str, result: dict, findings: list) -> None:

    # 5. Punycode / IDN (homograph)
    try:
        unicode_host = host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError:
        unicode_host = host
    if "xn--" in host or any(ord(c) > 127 for c in host):
        findings.append(_finding(35, "Domain IDN / punycode", f"Domain mengandung karakter non-Latin: '{unicode_host}' (DNS: '{host.encode('idna').decode() if any(ord(c) > 127 for c in host) else host}')."))
        result["unicode_host"] = unicode_host
        try:
            result["punycode_host"] = unicode_host.encode("idna").decode("ascii")
        except UnicodeError:
            result["punycode_host"] = host

    # 6. URL shortener
    try:
        name, tld = split_domain(host)
    except ValueError:
        name, tld = host, ""
    registrable = f"{name.split('.')[-1]}.{tld}" if tld else host
    result["registrable_domain"] = registrable
    if registrable in URL_SHORTENERS or host in URL_SHORTENERS:
        findings.append(_finding(25, "URL shortener", f"'{host}' menyembunyikan tujuan asli. Ekspansi link sebelum dibuka."))

    # 7. TLD mencurigakan
    if tld in SUSPICIOUS_TLDS:
        findings.append(_finding(15, "TLD mencurigakan", f".{tld} sering dipakai kampanye phishing karena murah."))

    # 8. Subdomain berlapis / brand di subdomain (apple.com.evil.xyz)
    labels = host.split(".")
    if len(labels) >= 5:
        findings.append(_finding(10, "Subdomain berlapis", f"{len(labels)} level subdomain."))
    for brand in KNOWN_BRANDS:
        bname = brand.split(".")[0]
        if host != brand and not host.endswith("." + brand) and (brand in host or f"{bname}." in host.replace(registrable, "")):
            findings.append(_finding(40, "Merek di posisi yang salah", f"'{brand}' muncul di URL, tapi domain sebenarnya adalah '{registrable}'."))
            break

    # 9. Lookalike / typosquat merek terkenal
    best = max(KNOWN_BRANDS, key=lambda b: visual_similarity(b, _registrable_unicode(unicode_host)))
    sim = visual_similarity(best, _registrable_unicode(unicode_host))
    result["closest_brand"] = {"brand": best, "similarity": sim}
    reg_u = _registrable_unicode(unicode_host)
    if reg_u != best and not host.endswith("." + best):
        if skeleton(reg_u) == skeleton(best):
            findings.append(_finding(60, "Homograph merek", f"'{reg_u}' secara visual IDENTIK dengan '{best}'."))
        elif sim >= 80:
            findings.append(_finding(45, "Mirip merek terkenal", f"'{reg_u}' mirip {sim}% dengan '{best}' (kemungkinan typosquat)."))



def _check_rest(raw, parsed, host, result, findings, follow_redirects) -> None:
    # 10. Kata kunci phishing di path/query
    path_q = (parsed.path + "?" + parsed.query).lower()
    hits = [k for k in PHISH_KEYWORDS if k in path_q or k in host]
    if hits:
        findings.append(_finding(min(5 * len(hits), 20), "Kata kunci phishing", ", ".join(hits)))

    # 11. URL sangat panjang / banyak encoding
    if len(raw) > 120:
        findings.append(_finding(5, "URL sangat panjang", f"{len(raw)} karakter"))
    if raw.count("%") > 5:
        findings.append(_finding(10, "Banyak percent-encoding", "Bisa dipakai menyembunyikan isi URL."))

    # 12. Opsional: ikuti redirect (berguna untuk URL shortener)
    if follow_redirects and parsed.scheme in ("http", "https"):
        chain = follow_redirect_chain(raw)
        result["redirects"] = chain
        if len(chain) > 1:
            final = chain[-1]["url"]
            findings.append(_finding(10 if len(chain) <= 2 else 20, "Redirect chain",
                                     f"{len(chain) - 1} kali redirect, tujuan akhir: {final}"))
            if final != raw:
                sub = analyze_url(final, follow_redirects=False)
                result["final_analysis"] = sub
                if sub["score"] > 0:
                    findings.append(_finding(sub["score"] // 2, "Tujuan akhir berisiko",
                                             f"Skor tujuan akhir {sub['score']} ({sub['level']})"))


def _registrable_unicode(host: str) -> str:
    try:
        name, tld = split_domain(host)
        return f"{name.split('.')[-1]}.{tld}"
    except ValueError:
        return host


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # jangan ikuti otomatis
        return None


def follow_redirect_chain(url: str, max_hops: int = 8, timeout: float = 5.0) -> list[dict]:
    """Ikuti redirect satu per satu dengan HEAD request (tidak mengunduh isi halaman)."""
    opener = urllib.request.build_opener(_NoRedirect)
    chain = []
    for _ in range(max_hops):
        try:
            req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Mozilla/5.0 quishing-scanner-demo"})
            resp = opener.open(req, timeout=timeout)
            chain.append({"url": url, "status": resp.status})
            break
        except urllib.error.HTTPError as e:
            chain.append({"url": url, "status": e.code})
            loc = e.headers.get("Location")
            if e.code in (301, 302, 303, 307, 308) and loc:
                url = urllib.parse.urljoin(url, loc)
                continue
            break
        except Exception as e:  # noqa: BLE001
            chain.append({"url": url, "status": f"error: {type(e).__name__}"})
            break
    return chain


def _finalize(result: dict) -> dict:
    score = min(100, sum(f["points"] for f in result["findings"]))
    result["score"] = score
    result["level"] = "BAHAYA" if score >= 60 else "WASPADA" if score >= 25 else "AMAN"
    return result
