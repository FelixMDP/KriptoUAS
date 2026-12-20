"""
Demo web: Phishing Domain Generator & Quishing Scanner
Jalankan:  python app.py   lalu buka http://127.0.0.1:5000
"""

from __future__ import annotations

import base64
import csv
import hmac
import ipaddress
import io
import json
import os
import re
from collections import Counter

from flask import Flask, Response, render_template, request

from core.domain_checker import check_registered, enrich, resolve, risk_score
from core.domain_generator import TECHNIQUES, generate_variants, to_punycode
from core.qr_tools import SAMPLE_PAYLOADS, decode_qr, make_qr_png
from core.url_analyzer import analyze_url


def _normalize_dns_domain(value: str) -> str | None:
    value = value.strip()
    if value.endswith("."):
        value = value[:-1]
    try:
        domain = value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = domain.split(".")
    if (len(domain) > 253 or len(labels) < 2
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in labels)):
        return None
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    return None


def _load_public_dns_allowlist() -> frozenset[str]:
    domains = set()
    for entry in os.environ.get("PUBLIC_DNS_ALLOWLIST", "").split(","):
        if not entry.strip():
            continue
        domain = _normalize_dns_domain(entry)
        if domain is None:
            raise RuntimeError("PUBLIC_DNS_ALLOWLIST berisi domain yang tidak valid.")
        domains.add(domain)
    return frozenset(domains)


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 15 * 1024 * 1024  # batas upload 15 MB
app.config["PUBLIC_DEMO"] = os.environ.get("PUBLIC_DEMO", "").lower() in {"1", "true", "yes"}
app.config["PUBLIC_DNS_ALLOWLIST"] = _load_public_dns_allowlist()
app.config["PUBLIC_DNS_CHECK_TOKEN"] = os.environ.get("PUBLIC_DNS_CHECK_TOKEN", "")
if app.config["PUBLIC_DNS_CHECK_TOKEN"] and len(app.config["PUBLIC_DNS_CHECK_TOKEN"]) < 32:
    raise RuntimeError("PUBLIC_DNS_CHECK_TOKEN harus berisi minimal 32 karakter.")

ALL_TECHNIQUES = list(TECHNIQUES) + ["tld-swap", "subdomain"]


@app.context_processor
def inject_runtime_flags():
    return {"public_demo": app.config["PUBLIC_DEMO"]}


def _b64png(data: bytes) -> str:
    return "data:image/png;base64," + base64.b64encode(data).decode()


@app.route("/")
def index():
    return render_template("index.html")


# ---------------------------------------------------------------- Domain ----
def _is_training_domain(domain: str) -> bool:
    domain = domain.strip().lower().rstrip(".")
    if len(domain) > 253 or not domain.endswith(".test"):
        return False
    labels = domain.split(".")
    return all(
        0 < len(label) <= 63
        and label[0] != "-"
        and label[-1] != "-"
        and all(char.isascii() and (char.isalnum() or char == "-") for char in label)
        for label in labels
    )


def _run_domain(form, public_demo=False):
    domain = form.get("domain", "").strip()
    if public_demo:
        if not _is_training_domain(domain):
            raise ValueError("Mode latihan publik hanya menerima domain berakhiran .test, misalnya bank-latihan.test.")
        selected = form.getlist("tech")
        techniques = [tech for tech in selected if tech in TECHNIQUES] or list(TECHNIQUES)
        check_dns = False
        limit = 100
    else:
        techniques = form.getlist("tech") or ALL_TECHNIQUES
        check_dns = form.get("check_dns") == "on"
        limit = int(form.get("limit", 100) or 100)
    variants = generate_variants(domain, techniques)
    if check_dns:
        rows = check_registered(variants, limit=limit)
    else:
        rows = []
        for v in variants:
            r = v.to_dict()
            r["registered"] = None
            r["ips"] = []
            r["risk"], r["risk_level"] = risk_score(v, False)
            rows.append(r)
    return domain, techniques, check_dns, limit, variants, rows


@app.route("/domain", methods=["GET", "POST"])
def domain_page():
    techniques = list(TECHNIQUES) if app.config["PUBLIC_DEMO"] else ALL_TECHNIQUES
    ctx = {"all_techniques": techniques, "selected": techniques,
           "check_dns": False, "limit": 100,
           "dns_allowlist": sorted(app.config["PUBLIC_DNS_ALLOWLIST"]),
           "public_dns_check_enabled": bool(app.config["PUBLIC_DNS_CHECK_TOKEN"])}
    if request.method == "POST":
        try:
            domain, techniques, check_dns, limit, variants, rows = _run_domain(
                request.form, public_demo=app.config["PUBLIC_DEMO"]
            )
        except ValueError as e:
            ctx["error"] = str(e)
            return render_template("domain.html", **ctx)
        ctx.update(
            domain=domain, selected=techniques, check_dns=check_dns, limit=limit,
            rows=rows, total=len(variants),
            per_tech=Counter(v.technique for v in variants).most_common(),
            registered=sum(1 for r in rows if r["registered"]),
        )
    return render_template("domain.html", **ctx)


@app.route("/domain/dns-check", methods=["POST"])
def domain_dns_check():
    ctx = {
        "all_techniques": list(TECHNIQUES),
        "selected": list(TECHNIQUES),
        "check_dns": False,
        "limit": 100,
        "dns_allowlist": sorted(app.config["PUBLIC_DNS_ALLOWLIST"]),
        "public_dns_check_enabled": bool(app.config["PUBLIC_DNS_CHECK_TOKEN"]),
    }
    domain = _normalize_dns_domain(request.form.get("domain", "")) or ""
    token = request.form.get("token", "")
    if not app.config["PUBLIC_DEMO"]:
        ctx["error"] = "DNS check terbatas ini hanya tersedia pada mode demo publik."
    elif not app.config["PUBLIC_DNS_CHECK_TOKEN"]:
        ctx["error"] = "DNS check belum dikonfigurasi oleh pengelola."
    elif len(token) > 512 or not hmac.compare_digest(token, app.config["PUBLIC_DNS_CHECK_TOKEN"]):
        ctx["error"] = "Token DNS check tidak valid."
    elif domain not in app.config["PUBLIC_DNS_ALLOWLIST"]:
        ctx["error"] = "Domain tidak ada dalam allowlist."
    else:
        ctx["dns_result"] = {"domain": domain, "ips": resolve(to_punycode(domain))}
    return render_template("domain.html", **ctx)


@app.route("/domain/export.<fmt>", methods=["POST"])
def domain_export(fmt):
    if fmt not in {"json", "csv"}:
        return "Format ekspor tidak didukung.", 404
    try:
        domain, *_, rows = _run_domain(request.form, public_demo=app.config["PUBLIC_DEMO"])
    except ValueError as e:
        return str(e), 400
    fname = f"typosquat_{domain.replace('.', '_')}"
    if fmt == "json":
        return Response(json.dumps({"domain": domain, "variants": rows}, ensure_ascii=False, indent=2),
                        mimetype="application/json",
                        headers={"Content-Disposition": f"attachment; filename={fname}.json"})
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["domain", "punycode", "technique", "similarity", "registered", "ips", "risk", "risk_level"])
    for r in rows:
        w.writerow([r["domain"], r["punycode"], r["technique"], r["similarity"], r["registered"],
                    " ".join(r["ips"]), r["risk"], r["risk_level"]])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={fname}.csv"})


@app.route("/enrich")
def enrich_page():
    d = request.args.get("d", "")
    if app.config["PUBLIC_DEMO"]:
        return render_template("enrich.html", info=None, d="",
                               error="Enrichment domain dinonaktifkan pada demo publik.")
    return render_template("enrich.html", info=enrich(d) if d else None, d=d)


# -------------------------------------------------------------- QR scan ----
@app.route("/qr", methods=["GET", "POST"])
def qr_page():
    results, errors = [], []
    follow = request.form.get("follow") == "on" and not app.config["PUBLIC_DEMO"]
    if request.method == "POST":
        manual = request.form.get("manual", "").strip()
        if manual:
            results.append({"source": "Input manual", "analysis": analyze_url(manual, follow)})
        for f in request.files.getlist("images"):
            if not f or not f.filename:
                continue
            data = f.read()
            try:
                texts = decode_qr(data)
            except Exception as e:  # noqa: BLE001
                errors.append(f"{f.filename}: gagal dibaca ({type(e).__name__})")
                continue
            if not texts:
                errors.append(f"{f.filename}: tidak ditemukan QR code")
            for t in texts:
                results.append({"source": f.filename, "thumb": "data:image/*;base64," + base64.b64encode(data).decode(),
                                "analysis": analyze_url(t, follow)})
    return render_template("qr.html", results=results, errors=errors, follow=follow)


# ----------------------------------------------------------- QR samples ----
@app.route("/samples", methods=["GET", "POST"])
def samples_page():
    custom, error = None, None
    if request.method == "POST":
        p = request.form.get("payload", "").strip()
        if p:
            uri_match = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):(?://|\S)", p)
            scheme = uri_match.group(1).lower() if uri_match else ""
            if len(p) > 2048:
                error = "Isi QR terlalu panjang (maksimal 2048 karakter)."
            if not error and app.config["PUBLIC_DEMO"] and scheme and scheme not in {"http", "https"}:
                error = "QR kustom hanya mendukung teks biasa dan URL HTTP/HTTPS."
            if not error:
                custom = {"payload": p, "img": _b64png(make_qr_png(p)), "analysis": analyze_url(p)}
    samples = [{"key": k, "title": t, "payload": p, "img": _b64png(make_qr_png(p)),
                "analysis": analyze_url(p)} for k, t, p in SAMPLE_PAYLOADS]
    return render_template("samples.html", samples=samples, custom=custom, error=error)


@app.route("/learn")
def learn_page():
    return render_template("learn.html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
