"""
Generator varian domain typosquat / lookalike.

Diberi domain asli (mis. "google.com"), modul ini membuat semua varian palsu
yang mungkin dipakai penyerang phishing, beserta teknik yang dipakai dan
skor kemiripan visual terhadap domain asli.

Teknik yang didukung:
  - omission       : hapus 1 huruf          (google -> gogle)
  - repetition     : gandakan 1 huruf       (google -> gooogle)
  - transposition  : tukar 2 huruf sebelahan(google -> goolge)
  - keyboard       : ganti dgn tombol tetangga di keyboard QWERTY (google -> goofle)
  - homoglyph      : ganti dgn karakter yang mirip (Latin 'o' -> '0' atau Cyrillic 'о')
  - bitflip        : ubah 1 bit pada kode ASCII huruf (google -> foogle, 'g'^0x01 = 'f')
  - vowel-swap     : ganti huruf vokal      (google -> guogle)
  - hyphenation    : sisipkan tanda hubung  (google -> goo-gle)
  - tld-swap       : ganti TLD              (google.com -> google.co)
  - subdomain      : domain asli dijadikan subdomain (google.com.login-secure.net)
"""

from __future__ import annotations

from dataclasses import dataclass, asdict

# --- Tabel tetangga keyboard QWERTY -------------------------------------------
KEYBOARD_ADJACENT = {
    "q": "12wa", "w": "23qeas", "e": "34wrsd", "r": "45etdf", "t": "56ryfg",
    "y": "67tugh", "u": "78yihj", "i": "89uojk", "o": "90ipkl", "p": "0ol",
    "a": "qwsz", "s": "weadzx", "d": "erfcxs", "f": "rtgvcd", "g": "tyhbvf",
    "h": "yujnbg", "j": "uikmnh", "k": "iolmj", "l": "opk",
    "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn",
    "n": "bhjm", "m": "njk",
    "1": "2q", "2": "13wq", "3": "24ew", "4": "35re", "5": "46tr",
    "6": "57yt", "7": "68uy", "8": "79iu", "9": "80oi", "0": "9po",
}

# --- Tabel homoglyph (karakter yang terlihat mirip) --------------------------
# Bagian ASCII  : penggantian yang masih bisa didaftarkan sebagai domain biasa.
# Bagian Unicode: huruf Cyrillic/Yunani yang identik secara visual (serangan IDN
#                 homograph). Domain seperti ini disimpan di DNS dalam bentuk
#                 punycode "xn--...".
HOMOGLYPHS_ASCII = {
    "o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"],
    "e": ["3"], "a": ["4"], "s": ["5"], "b": ["6"], "g": ["9", "q"], "q": ["g"],
    "t": ["7"], "z": ["2"],
}
# Penggantian multi-huruf (contoh klasik: "rn" terlihat seperti "m")
HOMOGLYPHS_MULTI = {"m": ["rn", "nn"], "w": ["vv"], "d": ["cl"], "rn": ["m"], "vv": ["w"], "cl": ["d"]}
HOMOGLYPHS_UNICODE = {
    "a": ["а"],          # U+0430 Cyrillic small a
    "c": ["с"],          # U+0441 Cyrillic small es
    "e": ["е"],          # U+0435 Cyrillic small ie
    "i": ["і"],          # U+0456 Cyrillic small byelorussian-ukrainian i
    "j": ["ј"],          # U+0458 Cyrillic small je
    "o": ["о", "ο"],     # U+043E Cyrillic o, U+03BF Greek omicron
    "p": ["р"],          # U+0440 Cyrillic er
    "s": ["ѕ"],          # U+0455 Cyrillic dze
    "x": ["х"],          # U+0445 Cyrillic ha
    "y": ["у"],          # U+0443 Cyrillic u
    "h": ["һ"],          # U+04BB Cyrillic shha
    "k": ["κ"],          # U+03BA Greek kappa
    "n": ["ո"],          # U+0578 Armenian vo
    "v": ["ν"],          # U+03BD Greek nu
}

VOWELS = "aeiou"

COMMON_TLDS = [
    "com", "net", "org", "co", "io", "info", "biz", "xyz", "online", "site",
    "app", "me", "id", "co.id", "web.id", "cm", "om", "co.uk", "us", "cc",
]

SUBDOMAIN_BAIT = ["login-secure.net", "account-verify.com", "support-help.xyz"]

VALID_LABEL_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")


@dataclass
class Variant:
    domain: str          # domain varian (bisa mengandung Unicode)
    technique: str       # nama teknik
    punycode: str        # bentuk ASCII yang benar-benar ada di DNS
    similarity: float    # 0-100, seberapa mirip secara visual dgn aslinya
    is_idn: bool         # True jika mengandung karakter non-ASCII

    def to_dict(self) -> dict:
        return asdict(self)


# --- Utilitas -----------------------------------------------------------------
def split_domain(domain: str) -> tuple[str, str]:
    """Pisahkan 'mail.google.co.id' -> ('mail.google', 'co.id').

    Versi sederhana: kenali beberapa TLD dua-level yang umum di Indonesia/UK.
    """
    domain = domain.strip().lower().rstrip(".")
    for prefix in ("http://", "https://"):
        if domain.startswith(prefix):
            domain = domain[len(prefix):]
    domain = domain.split("/")[0]
    parts = domain.split(".")
    if len(parts) < 2:
        raise ValueError("Domain harus punya TLD, contoh: google.com")
    two_level = {"co.id", "ac.id", "go.id", "or.id", "web.id", "my.id", "sch.id",
                 "co.uk", "org.uk", "com.au", "co.jp", "com.sg", "com.my"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in two_level:
        return ".".join(parts[:-2]), ".".join(parts[-2:])
    return ".".join(parts[:-1]), parts[-1]


def to_punycode(domain: str) -> str:
    """Konversi domain Unicode ke punycode (IDNA). 'аpple.com' -> 'xn--pple-43d.com'."""
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError:
        return ""


def levenshtein(a: str, b: str) -> int:
    """Jarak edit Levenshtein (jumlah operasi tambah/hapus/ganti minimum)."""
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


# Peta "skeleton" visual: karakter yang mirip dinormalisasi ke bentuk yang sama,
# mirip konsep "confusables skeleton" di Unicode TR39.
_SKELETON = {}
for latin, fakes in HOMOGLYPHS_UNICODE.items():
    for f in fakes:
        _SKELETON[f] = latin
_SKELETON.update({"0": "o", "1": "l", "i": "l", "3": "e", "4": "a", "5": "s", "9": "g"})


def skeleton(text: str) -> str:
    text = text.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return "".join(_SKELETON.get(ch, ch) for ch in text)


def visual_similarity(original: str, candidate: str) -> float:
    """Skor 0-100. Gabungan kemiripan karakter dan kemiripan visual (skeleton)."""
    def ratio(x: str, y: str) -> float:
        longest = max(len(x), len(y)) or 1
        return 1 - levenshtein(x, y) / longest

    raw = ratio(original, candidate)
    vis = ratio(skeleton(original), skeleton(candidate))
    return round(100 * (0.4 * raw + 0.6 * vis), 1)


# --- Teknik-teknik pembuatan varian -------------------------------------------
def _omission(name):
    return {name[:i] + name[i + 1:] for i in range(len(name))}


def _repetition(name):
    return {name[:i] + name[i] + name[i:] for i in range(len(name)) if name[i] != "."}


def _transposition(name):
    out = set()
    for i in range(len(name) - 1):
        if name[i] != name[i + 1]:
            out.add(name[:i] + name[i + 1] + name[i] + name[i + 2:])
    return out


def _keyboard(name):
    out = set()
    for i, ch in enumerate(name):
        for adj in KEYBOARD_ADJACENT.get(ch, ""):
            out.add(name[:i] + adj + name[i + 1:])        # substitusi
            out.add(name[:i] + adj + name[i:])            # sisipan sebelum
            out.add(name[:i + 1] + adj + name[i + 1:])    # sisipan sesudah
    return out


def _homoglyph_ascii(name):
    out = set()
    for i, ch in enumerate(name):
        for g in HOMOGLYPHS_ASCII.get(ch, []):
            out.add(name[:i] + g + name[i + 1:])
    for src, dsts in HOMOGLYPHS_MULTI.items():
        start = name.find(src)
        while start != -1:
            for d in dsts:
                out.add(name[:start] + d + name[start + len(src):])
            start = name.find(src, start + 1)
    return out


def _homoglyph_unicode(name):
    """Ganti 1 huruf, lalu juga varian 'semua huruf yang bisa diganti' (paling menipu)."""
    out = set()
    for i, ch in enumerate(name):
        for g in HOMOGLYPHS_UNICODE.get(ch, []):
            out.add(name[:i] + g + name[i + 1:])
    full = "".join(HOMOGLYPHS_UNICODE.get(ch, [ch])[0] for ch in name)
    if full != name:
        out.add(full)
    return out


def _bitflip(name):
    """Balik setiap bit (0..7) dari tiap karakter. Hanya simpan hasil yang valid
    sebagai karakter domain. Ini mensimulasikan error memori/RAM yang membuat
    komputer meminta domain yang salah ('bitsquatting')."""
    out = set()
    for i, ch in enumerate(name):
        for bit in range(8):
            flipped = chr(ord(ch) ^ (1 << bit)).lower()
            if flipped in VALID_LABEL_CHARS and flipped != ch:
                out.add(name[:i] + flipped + name[i + 1:])
    return out


def _vowel_swap(name):
    out = set()
    for i, ch in enumerate(name):
        if ch in VOWELS:
            for v in VOWELS:
                if v != ch:
                    out.add(name[:i] + v + name[i + 1:])
    return out


def _hyphenation(name):
    return {name[:i] + "-" + name[i:] for i in range(1, len(name))
            if name[i - 1] not in "-." and name[i] not in "-."}


TECHNIQUES = {
    "omission": _omission,
    "repetition": _repetition,
    "transposition": _transposition,
    "keyboard": _keyboard,
    "homoglyph": _homoglyph_ascii,
    "homoglyph-idn": _homoglyph_unicode,
    "bitflip": _bitflip,
    "vowel-swap": _vowel_swap,
    "hyphenation": _hyphenation,
}


def _is_valid_label(label: str) -> bool:
    if not label or label.startswith("-") or label.endswith("-") or len(label) > 63:
        return False
    return True


def generate_variants(domain: str, techniques: list[str] | None = None,
                      tlds: list[str] | None = None) -> list[Variant]:
    """Fungsi utama: hasilkan daftar varian typosquat untuk satu domain."""
    name, tld = split_domain(domain)
    original = f"{name}.{tld}"
    # Hanya mutasi label utama (bagian sebelum TLD, label paling kanan)
    *sub_labels, main = name.split(".")
    prefix = ".".join(sub_labels) + "." if sub_labels else ""

    techniques = techniques or list(TECHNIQUES) + ["tld-swap", "subdomain"]
    seen: dict[str, Variant] = {}

    def add(candidate: str, technique: str):
        if candidate == original or candidate in seen:
            return
        puny = to_punycode(candidate)
        if not puny:
            return
        seen[candidate] = Variant(
            domain=candidate,
            technique=technique,
            punycode=puny,
            similarity=visual_similarity(original, candidate),
            is_idn=puny != candidate,
        )

    for tech in techniques:
        func = TECHNIQUES.get(tech)
        if func:
            for mutated in func(main):
                if _is_valid_label(mutated):
                    add(f"{prefix}{mutated}.{tld}", tech)

    if "tld-swap" in techniques:
        for t in (tlds or COMMON_TLDS):
            if t != tld:
                add(f"{name}.{t}", "tld-swap")

    if "subdomain" in techniques:
        for bait in SUBDOMAIN_BAIT:
            add(f"{original}.{bait}", "subdomain")
        add(f"{name}-{tld.replace('.', '-')}.com", "subdomain")   # google-com.com

    return sorted(seen.values(), key=lambda v: (-v.similarity, v.domain))


if __name__ == "__main__":
    import sys
    d = sys.argv[1] if len(sys.argv) > 1 else "google.com"
    vs = generate_variants(d)
    print(f"{len(vs)} varian untuk {d}")
    for v in vs[:25]:
        print(f"{v.similarity:5.1f}  {v.technique:14} {v.domain:25} {v.punycode}")
