# PhishGuard Demo: Phishing Domain Generator & Quishing Scanner

Demo aplikasi untuk UAS Kriptografi, diadaptasi dari proyek
[Phishing Domain Generator & Quishing Scanner](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/SYNOPSES/beginner/Phishing.Domain.Generator.And.Quishing.Scanner.md).
Tujuannya **defensif/edukasi**: membantu menemukan domain tiruan sebuah merek dan memeriksa QR code sebelum dibuka.

## Fitur
| Fitur | Keterangan |
|---|---|
| Domain variant generator | 11 teknik: omission, repetition, transposition, keyboard, homoglyph ASCII, homoglyph IDN (Cyrillic/Yunani → punycode), bit-flip, vowel-swap, hyphenation, TLD swap, subdomain abuse |
| Skor kemiripan visual | Levenshtein + "skeleton" karakter mirip (konsep Unicode TR39) |
| Cek registrasi | Resolusi DNS paralel (ThreadPoolExecutor, dibatasi worker) + cache |
| Enrichment | Sertifikat TLS/X.509 (issuer, umur, versi TLS, cipher), tanggal registrasi via RDAP (pengganti WHOIS) |
| Skor risiko | kemiripan + bobot teknik + status aktif → RENDAH / SEDANG / TINGGI |
| Quishing scanner | Decode QR dari gambar (bisa banyak sekaligus), 12+ indikator: javascript:/data: URI, tanpa HTTPS, simbol @, host IP, punycode/IDN, URL shortener, TLD mencurigakan, merek di subdomain, typosquat/homograph merek terkenal, kata kunci phishing, encoding berlebihan, redirect chain |
| QR latihan | 9 contoh QR berbahaya (domain fiktif) + buat QR sendiri |
| Laporan | Web: JSON/CSV. CLI: JSON/CSV/HTML |
| Watch mode | CLI memantau domain tiruan yang baru aktif secara berkala |

## Cara menjalankan
Butuh Python 3.10+.

```bash
cd phishing-quishing-demo
python -m venv venv
# Windows:  venv\Scripts\activate      Mac/Linux:  source venv/bin/activate
pip install -r requirements.txt
python app.py
```
Buka **http://127.0.0.1:5000** di browser.

### Deploy demo publik ke Render

File `render.yaml` menyiapkan layanan web Render dengan `PUBLIC_DEMO=true`. Dalam mode publik, generator domain hanya menerima domain latihan `.test`; DNS tidak dijalankan pada hasil generator. Pemeriksaan DNS terpisah hanya memeriksa domain persis dalam allowlist `PUBLIC_DNS_ALLOWLIST` dan memerlukan token `PUBLIC_DNS_CHECK_TOKEN`. Atur keduanya di **Render → service → Environment**: isi allowlist dengan domain yang Anda kontrol, dipisahkan koma, dan token rahasia acak minimal 32 karakter. Pemeriksaan DNS tidak pernah dilakukan pada varian generator. Enrichment domain tetap dinonaktifkan. QR latihan mendukung pembuatan QR kustom dari teks atau URL HTTP/HTTPS (maksimal 2048 karakter). Scanner tidak mengikuti redirect atau membuat permintaan jaringan ke URL yang dipindai.

1. Push proyek ke repository Git yang dapat diakses akun Render.
2. Di Render, pilih **New + → Blueprint**, hubungkan repository, lalu deploy service dari `render.yaml`.
3. Setelah build berhasil, gunakan URL `*.onrender.com` yang ditampilkan Render. Untuk mencoba generator, gunakan domain seperti `bank-latihan.test`; unduh hasil QR kustom dari halaman QR Latihan.

Render memerlukan akun dan repository Git yang terhubung; file konfigurasi ini tidak dapat membuat atau menerbitkan service tanpa keduanya. Untuk menjalankan fitur lengkap secara lokal, gunakan instruksi di atas.

### CLI
```bash
python cli.py domain paypal.com --dns --limit 100 --out laporan.html
python cli.py qr samples/qr_homograph.png samples/qr_at-symbol.png
python cli.py url "https://bit.ly/xxxx" --follow
python cli.py enrich github.com
python cli.py samples
python cli.py watch tokopedia.com --interval 3600
```

## Skenario presentasi (± 7 menit)
1. **Materi** – jelaskan singkat typosquatting, homograph & punycode, bit-flip (XOR 1 bit), TLS.
2. **Domain Generator** – ketik `paypal.com`, tunjukkan baris IDN (`pаypal.com` → `xn--pypal-4ve.com`) yang terlihat identik.
3. Centang **Cek DNS**, ulangi dengan `google.com` atau `bca.co.id` → tunjukkan varian yang sudah **AKTIF**, klik *detail* untuk melihat sertifikat TLS & tanggal registrasi.
4. **QR Latihan** – download 2–3 QR contoh.
5. **Quishing Scanner** – upload QR tadi (atau foto dari HP) → tunjukkan verdict BAHAYA dan alasannya.
6. Tutup dengan cara bertahan (DMARC, defensive registration, cek domain sebelum login, passkey).

## Struktur
```
app.py                 web (Flask)
cli.py                 command-line
core/domain_generator.py   pembuat varian + skor kemiripan
core/domain_checker.py     DNS, TLS, RDAP, skor risiko
core/url_analyzer.py       analisis URL/isi QR
core/qr_tools.py           decode (OpenCV) & generate QR
templates/, static/    tampilan web
samples/               QR latihan
```

## Batasan (jujur untuk laporan)
- Cek PhishTank/OpenPhish dan Certificate Transparency (crt.sh) belum diintegrasikan (butuh API/koneksi eksternal); bisa jadi pengembangan lanjut.
- Daftar homoglyph dan merek terkenal masih ringkas (bukan database confusables Unicode lengkap).
- Domain yang tidak resolve di DNS belum tentu tidak terdaftar (bisa terdaftar tanpa record A).
- RDAP tidak tersedia untuk sebagian ccTLD (mis. beberapa domain .id).
