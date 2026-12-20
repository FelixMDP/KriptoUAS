"""
Versi command-line (CLI).

Contoh:
  python cli.py domain paypal.com                  # generate varian
  python cli.py domain paypal.com --dns --limit 50 # + cek DNS 50 varian teratas
  python cli.py domain paypal.com --out hasil.csv  # simpan ke CSV/JSON/HTML
  python cli.py qr foto1.png foto2.jpg --follow    # scan gambar QR
  python cli.py url "https://bit.ly/xxxx"          # analisis URL langsung
  python cli.py samples                            # buat QR latihan ke folder samples/
  python cli.py watch paypal.com --interval 3600   # pantau domain baru setiap jam
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import os
import sys
import time

from core.domain_checker import check_registered, enrich, risk_score
from core.domain_generator import generate_variants
from core.qr_tools import SAMPLE_PAYLOADS, decode_qr, make_qr_png
from core.url_analyzer import analyze_url

COLORS = {"TINGGI": "\033[91m", "BAHAYA": "\033[91m", "SEDANG": "\033[93m",
          "WASPADA": "\033[93m", "RENDAH": "\033[92m", "AMAN": "\033[92m", "INFO": ""}
RESET = "\033[0m"


def _rows(domain, dns, limit):
    variants = generate_variants(domain)
    if dns:
        return check_registered(variants, limit=limit)
    rows = []
    for v in variants:
        r = v.to_dict()
        r.update(registered=None, ips=[])
        r["risk"], r["risk_level"] = risk_score(v, False)
        rows.append(r)
    return rows


def save_report(rows, path, title):
    ext = os.path.splitext(path)[1].lower()
    if ext == ".json":
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"title": title, "results": rows}, f, ensure_ascii=False, indent=2)
    elif ext == ".csv":
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            for r in rows:
                w.writerow({k: (" ".join(v) if isinstance(v, list) else v) for k, v in r.items()})
    elif ext == ".html":
        head = "".join(f"<th>{html.escape(k)}</th>" for k in rows[0])
        body = "".join("<tr>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in r.values()) + "</tr>" for r in rows)
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"<meta charset='utf-8'><h2>{html.escape(title)}</h2>"
                    f"<table border=1 cellpadding=4 style='border-collapse:collapse;font-family:sans-serif'>"
                    f"<tr>{head}</tr>{body}</table>")
    else:
        raise SystemExit("Format laporan harus .json, .csv, atau .html")
    print(f"Laporan disimpan: {path}")


def cmd_domain(a):
    rows = _rows(a.domain, a.dns, a.limit)
    shown = [r for r in rows if r["registered"]] if a.dns and a.only_registered else rows
    print(f"{len(rows)} varian untuk {a.domain}" + (f" | {sum(1 for r in rows if r['registered'])} aktif di DNS" if a.dns else ""))
    for r in shown[: a.top]:
        status = ("AKTIF " + ",".join(r["ips"][:1])) if r["registered"] else ("-" if a.dns else "")
        c = COLORS[r["risk_level"]]
        print(f"{c}{r['risk']:3} {r['risk_level']:6}{RESET} {r['similarity']:5.1f}% {r['technique']:14} {r['domain']:28} {r['punycode'] if r['is_idn'] else '':28} {status}")
    if a.out:
        save_report(rows, a.out, f"Typosquat report: {a.domain}")


def _print_analysis(res, source=""):
    c = COLORS[res["level"]]
    print(f"\n[{source}] {res['input']}")
    print(f"  {c}{res['level']} (skor {res['score']}/100){RESET}")
    for f in res["findings"]:
        print(f"   +{f['points']:<3} {f['title']}: {f['detail']}")
    for h in res.get("redirects", []):
        print(f"   -> [{h['status']}] {h['url']}")


def cmd_qr(a):
    rows = []
    for path in a.images:
        with open(path, "rb") as f:
            texts = decode_qr(f.read())
        if not texts:
            print(f"\n[{path}] tidak ada QR code terdeteksi")
        for t in texts:
            res = analyze_url(t, a.follow)
            _print_analysis(res, path)
            rows.append({"file": path, "content": t, "score": res["score"], "level": res["level"],
                         "findings": [f["title"] for f in res["findings"]]})
    if a.out and rows:
        save_report(rows, a.out, "Quishing scan report")


def cmd_url(a):
    _print_analysis(analyze_url(a.url, a.follow), "url")


def cmd_enrich(a):
    print(json.dumps(enrich(a.domain), indent=2, ensure_ascii=False))


def cmd_samples(a):
    os.makedirs(a.dir, exist_ok=True)
    for key, title, payload in SAMPLE_PAYLOADS:
        p = os.path.join(a.dir, f"qr_{key}.png")
        with open(p, "wb") as f:
            f.write(make_qr_png(payload))
        print(f"{p:32} {title}")


def cmd_watch(a):
    """Mode pantau: cek DNS berkala, laporkan varian yang BARU aktif."""
    known: set[str] = set()
    first = True
    while True:
        rows = check_registered(generate_variants(a.domain), limit=a.limit)
        active = {r["domain"] for r in rows if r["registered"]}
        new = active - known
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        if first:
            print(f"[{stamp}] baseline: {len(active)} varian aktif")
        elif new:
            print(f"[{stamp}] \033[91m{len(new)} DOMAIN BARU AKTIF:\033[0m {', '.join(sorted(new))}")
        else:
            print(f"[{stamp}] tidak ada perubahan ({len(active)} aktif)")
        known |= active
        first = False
        # Catatan: cache DNS di memori dibersihkan supaya pengecekan berikutnya segar
        from core import domain_checker
        domain_checker._DNS_CACHE.clear()
        time.sleep(a.interval)


def main():
    if os.name == "nt":          # Windows: aktifkan warna ANSI & UTF-8 di terminal
        os.system("")
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass
    p = argparse.ArgumentParser(description="Phishing Domain Generator & Quishing Scanner (demo)")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("domain", help="generate varian typosquat")
    d.add_argument("domain")
    d.add_argument("--dns", action="store_true", help="cek apakah varian aktif di DNS")
    d.add_argument("--limit", type=int, default=100, help="jumlah varian yang dicek DNS")
    d.add_argument("--top", type=int, default=40, help="jumlah baris yang ditampilkan")
    d.add_argument("--only-registered", action="store_true")
    d.add_argument("--out", help="simpan laporan (.json/.csv/.html)")
    d.set_defaults(func=cmd_domain)

    q = sub.add_parser("qr", help="scan gambar QR code")
    q.add_argument("images", nargs="+")
    q.add_argument("--follow", action="store_true", help="ikuti redirect")
    q.add_argument("--out")
    q.set_defaults(func=cmd_qr)

    u = sub.add_parser("url", help="analisis satu URL")
    u.add_argument("url")
    u.add_argument("--follow", action="store_true")
    u.set_defaults(func=cmd_url)

    e = sub.add_parser("enrich", help="detail DNS/TLS/RDAP sebuah domain")
    e.add_argument("domain")
    e.set_defaults(func=cmd_enrich)

    s = sub.add_parser("samples", help="buat QR latihan")
    s.add_argument("--dir", default="samples")
    s.set_defaults(func=cmd_samples)

    w = sub.add_parser("watch", help="pantau domain baru secara berkala")
    w.add_argument("domain")
    w.add_argument("--interval", type=int, default=3600, help="detik")
    w.add_argument("--limit", type=int, default=100)
    w.set_defaults(func=cmd_watch)

    a = p.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
