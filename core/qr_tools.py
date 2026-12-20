"""
Decode dan generate QR code.

- Decode memakai OpenCV (cv2.QRCodeDetector), tanpa perlu library sistem
  tambahan sehingga mudah dipasang di Windows/Mac/Linux.
- Generate memakai library `qrcode`.
"""

from __future__ import annotations

import io

import cv2
import numpy as np
import qrcode
from PIL import Image

# Contoh payload QR untuk latihan awareness. Semua memakai domain contoh /
# fiktif (example.com, .test) sehingga aman dipakai saat presentasi.
SAMPLE_PAYLOADS = [
    ("aman", "Link resmi", "https://www.google.com/maps"),
    ("shortener", "URL shortener menyembunyikan tujuan", "https://bit.ly/3xAmPlE"),
    ("homograph", "Homograph Cyrillic (paypаl.com)", "https://paypаl.com/signin"),
    ("subdomain", "Merek di subdomain", "https://microsoft.com.login-secure.xyz/office365/verify"),
    ("at-symbol", "Trik simbol @", "https://www.bca.co.id@evil-example.test/login"),
    ("ip-host", "Host berupa alamat IP", "http://192.0.2.10/bank/update-akun"),
    ("typosquat", "Typosquat (tokopedla)", "https://tokopedla.com/hadiah-gratis"),
    ("data-uri", "Data URI berisi halaman", "data:text/html,<h1>Login Bank</h1><form>...</form>"),
    ("parkir", "QR parkir/pembayaran palsu", "http://pay-parkir.click/bayar?invoice=123&otp=1"),
]


def decode_qr(image_bytes: bytes) -> list[str]:
    """Kembalikan semua teks QR yang ditemukan di gambar (bisa lebih dari satu)."""
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        # coba lewat Pillow (mis. format yang tidak didukung OpenCV)
        pil = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        img = cv2.cvtColor(np.array(pil), cv2.COLOR_RGB2BGR)

    detector = cv2.QRCodeDetector()
    found: list[str] = []
    ok, texts, _, _ = detector.detectAndDecodeMulti(img)
    if ok:
        found.extend(t for t in texts if t)
    if not found:
        text, _, _ = detector.detectAndDecode(img)
        if text:
            found.append(text)
    if not found:
        # Percobaan ulang: grayscale + perbesar (membantu foto kecil/buram)
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        big = cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
        text, _, _ = detector.detectAndDecode(big)
        if text:
            found.append(text)
    return list(dict.fromkeys(found))  # hapus duplikat, urutan tetap


def make_qr_png(data: str, box_size: int = 8) -> bytes:
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M,
                       box_size=box_size, border=3)
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
