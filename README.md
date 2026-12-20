# PhishGuard Demo: Phishing Domain Generator & Quishing Scanner

Demo aplikasi untuk UAS Kriptografi, diadaptasi dari proyek
[Phishing Domain Generator & Quishing Scanner](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/SYNOPSES/beginner/Phishing.Domain.Generator.And.Quishing.Scanner.md).
Tujuannya **defensif/edukasi**: membantu menemukan domain tiruan sebuah merek dan memeriksa QR code sebelum dibuka.

## Fitur

| Fitur                    | Keterangan                                                                                                                                                                                                                                                                           |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Domain variant generator | 11 teknik: omission, repetition, transposition, keyboard, homoglyph ASCII, homoglyph IDN (Cyrillic/Yunani → punycode), bit-flip, vowel-swap, hyphenation, TLD swap, subdomain abuse                                                                                                  |
| Skor kemiripan visual    | Levenshtein + "skeleton" karakter mirip (konsep Unicode TR39)                                                                                                                                                                                                                        |
| Cek registrasi           | Resolusi DNS paralel (ThreadPoolExecutor, dibatasi worker) + cache                                                                                                                                                                                                                   |
| Enrichment               | Sertifikat TLS/X.509 (issuer, umur, versi TLS, cipher), tanggal registrasi via RDAP (pengganti WHOIS)                                                                                                                                                                                |
| Skor risiko              | kemiripan + bobot teknik + status aktif → RENDAH / SEDANG / TINGGI                                                                                                                                                                                                                   |
| Quishing scanner         | Decode QR dari gambar (bisa banyak sekaligus), 12+ indikator: javascript:/data: URI, tanpa HTTPS, simbol @, host IP, punycode/IDN, URL shortener, TLD mencurigakan, merek di subdomain, typosquat/homograph merek terkenal, kata kunci phishing, encoding berlebihan, redirect chain |
| QR latihan               | 9 contoh QR berbahaya (domain fiktif) + buat QR sendiri                                                                                                                                                                                                                              |
| Laporan                  | Web: JSON/CSV. CLI: JSON/CSV/HTML                                                                                                                                                                                                                                                    |
| Watch mode               | CLI memantau domain tiruan yang baru aktif secara berkala                                                                                                                                                                                                                            |

## Penjelasan demo Domain Generator

Halaman **Phishing Domain Generator** digunakan untuk mempelajari pola perubahan nama domain yang dapat membuat suatu alamat terlihat mirip dengan domain lain. Dalam penggunaan defensif, hasilnya membantu pengguna memahami kemiripan visual dan memeriksa domain yang patut ditinjau lebih lanjut. Hasil generator bukan bukti bahwa sebuah domain berbahaya.

### Bagian pada halaman

- **Kolom domain** menerima nama domain, misalnya `contoh.com`. Sistem memisahkan nama utama dan TLD (akhiran domain); awalan protokol seperti `https://` dan jalur URL dibuang jika disertakan.
- **Generate** menjalankan pembuatan variasi berdasarkan teknik yang dipilih.
- **Pengaturan** berisi kotak centang teknik. Pada awal halaman, semua teknik tersedia dan dipilih.
- **Cek DNS** secara opsional memeriksa apakah variasi teratas dapat di-resolve menjadi alamat IP. Angka di sebelahnya menentukan jumlah maksimum variasi teratas yang diperiksa; nilai awalnya 100.
- Setelah hasil tersedia, tabel dapat difilter, diekspor sebagai JSON/CSV, dan—untuk domain yang berhasil di-resolve—dibuka melalui tautan **detail** untuk enrichment.

Jika semua kotak teknik dilepas, aplikasi menggunakan semua teknik sebagai pilihan bawaan. Tanpa **Cek DNS**, variasi tetap dibuat dan ditampilkan, tetapi status DNS-nya tidak diperiksa.

### Teknik yang tersedia

| Teknik          | Cara kerja secara ringkas                                                                                                                                           |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `omission`      | Menghilangkan satu karakter dari nama utama.                                                                                                                        |
| `repetition`    | Menggandakan satu karakter.                                                                                                                                         |
| `transposition` | Menukar posisi dua karakter yang bersebelahan.                                                                                                                      |
| `keyboard`      | Mengganti karakter dengan tombol QWERTY di dekatnya, atau menyisipkan karakter tetangga.                                                                            |
| `homoglyph`     | Mengganti karakter dengan karakter ASCII lain yang dapat terlihat serupa, termasuk beberapa pola pengganti lebih dari satu karakter.                                |
| `homoglyph-idn` | Menggunakan karakter Unicode dari alfabet lain yang menyerupai huruf Latin. Karena karakter Unicode berbeda, domain akan memiliki bentuk ASCII/Punycode tersendiri. |
| `bitflip`       | Mensimulasikan perubahan satu bit pada karakter, lalu menyimpan hasil yang masih sesuai dengan karakter label domain yang didukung generator.                       |
| `vowel-swap`    | Mengganti satu huruf vokal dengan vokal lain.                                                                                                                       |
| `hyphenation`   | Menyisipkan tanda hubung di antara karakter yang bersebelahan.                                                                                                      |
| `tld-swap`      | Mengganti TLD menggunakan daftar akhiran umum yang disediakan program.                                                                                              |
| `subdomain`     | Membuat pola yang menempatkan nama domain sebagai subdomain dari domain lain. Ini menunjukkan mengapa domain utama harus dibaca dengan teliti.                      |

Generator menghindari hasil duplikat, memastikan label hasil tidak kosong atau diawali/diakhiri tanda hubung, lalu mengurutkan variasi berdasarkan skor kemiripan tertinggi. Untuk nama Unicode, kolom Punycode menunjukkan representasi ASCII yang digunakan saat pemeriksaan DNS.

### Alur pemrosesan

Berikut urutan yang terjadi ketika tombol **Generate** ditekan:

1. **Masukan dirapikan.** Spasi di tepi dibuang, huruf dijadikan huruf kecil, awalan `http://` atau `https://` dan bagian setelah garis miring `/` dibuang. Domain kemudian dipisahkan menjadi nama utama dan TLD. Beberapa TLD dua tingkat yang dikenal, misalnya `co.id`, dikenali sebagai satu kesatuan.
2. **Titik perubahan ditentukan.** Pada domain bertingkat, label paling kanan sebelum TLD menjadi nama utama yang diubah; label sebelumnya dipertahankan. Contohnya, untuk pola `mail.contoh.co.id`, bagian `contoh` yang menjadi titik perubahan, sedangkan `mail` dan TLD dipertahankan oleh teknik perubahan nama.
3. **Kandidat dibuat.** Setiap teknik yang dicentang menghasilkan satu atau lebih kandidat. Kandidat yang sama hanya disimpan sekali. Program juga mengubah kandidat Unicode menjadi Punycode untuk penggunaan DNS; kandidat yang tidak dapat dikonversi dilewati.
4. **Kemiripan dihitung.** Setiap kandidat dibandingkan dengan domain masukan. Hasil lalu diurutkan dari skor kemiripan tertinggi. Jika skornya sama, nama domain digunakan sebagai urutan berikutnya.
5. **DNS diperiksa jika diminta.** Tanpa centang **Cek DNS**, langkah ini dilewati. Jika dicentang, hanya sejumlah kandidat teratas sesuai angka batas yang diperiksa. Program meminta resolver sistem mencari alamat IP, menjalankan pemeriksaan secara paralel dengan maksimum 20 worker, dan menyimpan hasil di cache dalam memori.
6. **Risiko dihitung dan tabel ditampilkan.** Jika DNS diperiksa, status yang ditampilkan berasal dari apakah ada alamat IP yang ditemukan. Hasil yang resolve diprioritaskan dalam urutan tabel, kemudian diurutkan menurut skor risiko. Jika DNS tidak diperiksa, semua kandidat tetap ditampilkan, tetapi bonus DNS tidak ditambahkan karena statusnya belum diverifikasi.

### Cara menghitung skor kemiripan

Skor **Mirip** bukan tebakan manual. Program menghitung dua jenis perbandingan, lalu menggabungkannya:

1. **Perbandingan karakter mentah** memakai jarak Levenshtein, yaitu jumlah minimum operasi untuk mengubah satu teks menjadi teks lain. Satu operasi adalah menyisipkan, menghapus, atau mengganti satu karakter.
2. **Perbandingan visual (_skeleton_)** lebih dulu menormalkan beberapa karakter/pola yang dianggap mirip, lalu membandingkan hasilnya dengan cara yang sama. Contoh normalisasi di program: `1` dianggap seperti `l`, `0` seperti `o`, dan pasangan `rn` seperti `m`.

Untuk masing-masing perbandingan, rasio dihitung dengan rumus:

```text
rasio = 1 - (jarak Levenshtein / panjang teks yang lebih panjang)
```

Rasio 1 berarti sama persis; rasio 0 berarti jarak editnya sama dengan panjang teks yang lebih panjang. Rumus ini menggunakan panjang maksimum agar teks yang lebih panjang tidak otomatis mendapat keuntungan.

Skor akhir menggabungkan kedua rasio:

```text
Mirip = bulatkan(100 x (0,4 x rasio_mentah + 0,6 x rasio_skeleton), 1 angka desimal)
```

**Contoh ilustrasi:** bandingkan `example.com` dengan `examp1e.com`. Keduanya berbeda pada satu karakter. Panjang teks adalah 11 karakter dan jarak Levenshtein-nya 1, sehingga rasio mentahnya `1 - (1/11) = 0,909`, atau sekitar 90,9%. Pada _skeleton_, `1` dinormalisasi menjadi `l`, sehingga teksnya menjadi sama dan rasionya 100%.

```text
Skor = 100 x (0,4 x 0,909 + 0,6 x 1,0)
     = 96,36
Mirip yang ditampilkan = 96,4%
```

Contoh tersebut hanya menunjukkan aritmetika normalisasi, bukan menyatakan bahwa domain tertentu berbahaya. Bobot _skeleton_ lebih besar karena demo ingin memberi perhatian pada karakter yang tampak mirip meskipun kode karakternya berbeda.

### Arti kolom hasil dan skor

- **Domain varian** adalah teks domain hasil perubahan. Penanda **IDN** menunjukkan adanya karakter non-ASCII.
- **Punycode (di DNS)** adalah representasi ASCII untuk domain IDN.
- **Teknik** menyebut metode yang menghasilkan variasi tersebut.
- **Mirip** adalah skor kemiripan visual, bukan probabilitas bahwa domain merupakan phishing.
- **Status DNS** menunjukkan apakah nama berhasil di-resolve menjadi satu atau lebih alamat IP. Bila berhasil, tabel dapat menampilkan hingga dua alamat IP. Label **AKTIF** di sini berarti “berhasil di-resolve”, bukan hasil pemeriksaan kepemilikan domain.
- **Risiko** adalah skor heuristik demo. Rumus persisnya dijelaskan di bawah.
- **detail** menjalankan enrichment terpisah untuk domain yang resolve. Informasi yang dicoba diambil mencakup sertifikat TLS/X.509 dan data registrasi melalui RDAP. Informasi TLS/RDAP **tidak ikut menambah atau mengurangi skor risiko** pada tabel.

### Cara menghitung skor risiko

Skor risiko terdiri dari tiga komponen:

```text
skor risiko = bulatkan(
    50% x skor Mirip
    + bobot teknik
    + 25 jika domain resolve di DNS (atau +0 jika tidak)
)
```

Skor dibatasi maksimum 100. Artinya:

- **Kemiripan menyumbang maksimum 50 poin.** Contoh: skor Mirip 80 memberi `80 x 0,5 = 40` poin.
- **Teknik menyumbang bobot tetap** sesuai jenis variasinya. Bobot lebih tinggi diberikan untuk pola yang dinilai lebih menyerupai secara visual.
- **DNS menyumbang 25 poin** hanya jika pemeriksaan DNS diaktifkan dan setidaknya satu alamat IP ditemukan. DNS tidak mengonfirmasi niat, konten situs, atau reputasi pemiliknya.

| Teknik                                    | Bobot |
| ----------------------------------------- | ----: |
| `homoglyph-idn`                           |    25 |
| `homoglyph`                               |    20 |
| `subdomain`                               |    15 |
| `tld-swap`                                |    10 |
| `omission`, `repetition`, `transposition` |    10 |
| `keyboard`, `vowel-swap`, `hyphenation`   |     8 |
| `bitflip`                                 |     5 |

Kategori ditentukan setelah skor akhir dibulatkan:

|   Skor | Kategori |
| -----: | -------- |
|   0–54 | RENDAH   |
|  55–74 | SEDANG   |
| 75–100 | TINGGI   |

**Contoh hitung lengkap (angka ilustrasi):** anggap sebuah kandidat memperoleh skor Mirip 96,4 dan tekniknya `homoglyph`, yang bobotnya 20.

Tanpa hasil DNS aktif:

```text
96,4 x 0,5 + 20 + 0 = 48,2 + 20 = 68,2
Skor risiko = 68 (SEDANG)
```

Jika kandidat yang sama berhasil di-resolve oleh DNS:

```text
96,4 x 0,5 + 20 + 25 = 48,2 + 20 + 25 = 93,2
Skor risiko = 93 (TINGGI)
```

Jadi, dalam rumus demo ini status DNS dapat mengubah skor sebesar 25 poin. Itu **tidak** berarti DNS membuktikan domain berbahaya; hanya berarti domain tersebut ditemukan aktif oleh pemeriksaan DNS, sehingga layak diperiksa lebih lanjut.

Skor tersebut membantu mengurutkan hasil untuk ditinjau, tetapi bukan penilaian reputasi lengkap. Domain yang resolve belum tentu berbahaya; sebaliknya, domain yang tidak resolve belum tentu tidak terdaftar. Sertifikat HTTPS yang valid juga tidak membuktikan bahwa situs tepercaya.

### Penggunaan yang bertanggung jawab

Gunakan generator untuk pembelajaran, pengujian defensif, atau pemeriksaan domain yang memang berwenang untuk dianalisis. Jangan mendaftarkan, meng-host, atau menggunakan domain tiruan untuk menipu pengguna. Verifikasi temuan melalui sumber tepercaya dan pemeriksaan manual sebelum mengambil tindakan.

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

File `render.yaml` menyiapkan layanan web Render dengan `PUBLIC_DEMO=true`. Dalam mode publik, generator dan enrichment domain serta pembuatan QR kustom dinonaktifkan; scanner tidak mengikuti redirect atau membuat permintaan ke URL yang dipindai.

1. Push proyek ke repository Git yang dapat diakses akun Render.
2. Di Render, pilih **New + → Blueprint**, hubungkan repository, lalu deploy service dari `render.yaml`.
3. Setelah build berhasil, gunakan URL `*.onrender.com` yang ditampilkan Render.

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
3. Centang **Cek DNS**, ulangi dengan `google.com` atau `bca.co.id` → tunjukkan varian yang sudah **AKTIF**, klik _detail_ untuk melihat sertifikat TLS & tanggal registrasi.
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
