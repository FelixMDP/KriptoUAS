"""
Demo web: Phishing Domain Generator & Quishing Scanner
Jalankan:  python app.py   lalu buka http://127.0.0.1:5000
"""

from __future__ import annotations

import base64
import csv
import io
import json
import os
from collections import Counter

from flask import Flask, Response, render_template, request

from core.domain_checker import check_registered, enrich, risk_score
from core.domain_generator import TECHNIQUES, generate_variants
from core.qr_tools import SAMPLE_PAYLOADS, decode_qr, make_qr_png
from core.url_analyzer import analyze_url

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 15 * 1024 * 1024  # batas upload 15 MB
app.config["PUBLIC_DEMO"] = os.environ.get("PUBLIC_DEMO", "").lower() in {"1", "true", "yes"}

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
def _run_domain(form):
    domain = form.get("domain", "").strip()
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
    ctx = {"all_techniques": ALL_TECHNIQUES, "selected": ALL_TECHNIQUES,
           "check_dns": False, "limit": 100}
    if request.method == "POST":
        if app.config["PUBLIC_DEMO"]:
            ctx["error"] = "Generator domain dinonaktifkan pada demo publik; jalankan secara lokal untuk menggunakannya."
            return render_template("domain.html", **ctx)
        try:
            domain, techniques, check_dns, limit, variants, rows = _run_domain(request.form)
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


@app.route("/domain/export.<fmt>", methods=["POST"])
def domain_export(fmt):
    if app.config["PUBLIC_DEMO"]:
        return "Ekspor generator domain dinonaktifkan pada demo publik.", 403
    domain, *_, rows = _run_domain(request.form)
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
    custom = None
    if request.method == "POST" and request.form.get("payload") and not app.config["PUBLIC_DEMO"]:
        p = request.form["payload"]
        custom = {"payload": p, "img": _b64png(make_qr_png(p)), "analysis": analyze_url(p)}
    samples = [{"key": k, "title": t, "payload": p, "img": _b64png(make_qr_png(p)),
                "analysis": analyze_url(p)} for k, t, p in SAMPLE_PAYLOADS]
    return render_template("samples.html", samples=samples, custom=custom)


@app.route("/learn")
def learn_page():
    return render_template("learn.html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
