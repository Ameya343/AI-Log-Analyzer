"""Text statistics used by detections (entropy, DNS label analysis, PowerShell decoding)."""
from __future__ import annotations

import base64
import math
import re
import unicodedata
from collections import Counter

from .net import is_ip

# eTLD+1 needs the Public Suffix List for perfect answers; this list covers the common
# multi-label suffixes so base-domain grouping is right for the vast majority of traffic.
MULTI_LABEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "org.nz", "govt.nz",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "res.in", "nic.in", "firm.in", "gen.in", "ind.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn", "com.sg", "edu.sg", "gov.sg", "com.my", "com.hk",
    "co.za", "org.za", "gov.za", "com.mx", "com.tr", "com.tw", "co.kr", "or.kr", "com.ar", "com.co",
    "co.id", "or.id", "com.ph", "com.pk", "com.sa", "com.eg", "co.il", "org.il", "com.vn",
    "s3.amazonaws.com", "cloudfront.net", "azurewebsites.net", "blob.core.windows.net",
    "herokuapp.com", "github.io", "appspot.com", "web.app", "firebaseapp.com", "ngrok.io", "ngrok-free.app",
})


_SURROGATE = re.compile("[\ud800-\udfff]")


def scrub_surrogates(text: str) -> str:
    """Replace lone UTF-16 surrogates (legal as JSON escapes, e.g. ``"\\ud800"``) with U+FFFD.

    They cannot be encoded as UTF-8, so a single such value would otherwise fail hashing, encryption
    and storage of a whole batch.
    """
    return _SURROGATE.sub("\ufffd", text) if _SURROGATE.search(text) else text

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def clean_domain(name: str | None) -> str:
    return name.strip().rstrip(".").lower() if isinstance(name, str) else ""


def base_domain(name: str | None) -> str:
    n = clean_domain(name)
    if not n or is_ip(n):
        return n
    labels = n.split(".")
    if len(labels) <= 2:
        return n
    for k in (3, 2):  # longest known multi-label suffix first
        if ".".join(labels[-k:]) in MULTI_LABEL_SUFFIXES and len(labels) > k:
            return ".".join(labels[-(k + 1):])
    return ".".join(labels[-2:])


def subdomain(name: str | None) -> str:
    n = clean_domain(name)
    b = base_domain(n)
    return "" if n == b else n[: -(len(b) + 1)]


def label_count(name: str | None) -> int:
    n = clean_domain(name)
    return len(n.split(".")) if n else 0


def longest_label(name: str | None) -> int:
    n = clean_domain(name)
    return max((len(x) for x in n.split(".")), default=0) if n else 0


def digit_ratio(s: str) -> float:
    return sum(ch.isdigit() for ch in s) / len(s) if s else 0.0


def truncate(s: object, n: int = 512) -> str:
    if s is None:
        return ""
    s = str(s)
    return s if len(s) <= n else s[: n - 1] + "…"


_ENC_ARG = re.compile(r"(?i)(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|"
                      r"encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+([A-Za-z0-9+/=]{16,})")


def decode_powershell_encoded(command_line: str | None, max_len: int = 4096) -> str | None:
    """Decode ``powershell -enc <base64>`` (UTF-16LE) so analysts see what actually ran."""
    if not command_line:
        return None
    m = _ENC_ARG.search(command_line)
    if not m:
        return None
    blob = m.group(1)[: max_len * 2]
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
        text = raw.decode("utf-16-le", errors="replace")
    except (ValueError, UnicodeDecodeError):
        return None
    return truncate(text, max_len)


# Characters that render as nothing (or nearly) but split words for a regex: soft hyphen, joiners and
# zero-width spaces, bidi marks, variation selectors, Hangul fillers, U+FFFD left by strip_control, tag controls.
_INVISIBLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
                        "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\ufffd\U000e0000-\U000e001f\U000e007f-\U000e01ef]")
# Unicode tag characters mirror ASCII invisibly ("ASCII smuggling"); models can read them, people cannot.
_TAG_ASCII = re.compile("[\U000e0020-\U000e007e]")
_ESCAPED_WS = re.compile(r"\\[nrt]")          # newlines that strip_control rendered as literal \n
_HOMOGLYPHS = str.maketrans({
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "ү": "y", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "У": "Y", "Ү": "Y", "І": "I", "Ј": "J", "Ѕ": "S",
    # Greek
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P",
    "Τ": "T", "Υ": "Y", "Χ": "X",
})


def match_variants(text: str) -> tuple[str, str]:
    """Two skeletons of ``text`` for matching attacker-written patterns despite obfuscation.

    Both decode tag characters, apply NFKC (fullwidth and compatibility forms), map common Cyrillic/Greek
    look-alikes to Latin and turn escaped newlines into spaces; invisible characters are then removed in the
    first variant (``ig\u200bnore``) and replaced by a space in the second (``ignore\u200bprevious``).
    Use only for detection; never show or store the skeleton as if it were the original text.
    """
    if text.isascii():
        s = _ESCAPED_WS.sub(" ", text) if "\\" in text else text
        return s, s
    s = _TAG_ASCII.sub(lambda m: chr(ord(m.group(0)) - 0xE0000), text)
    s = _ESCAPED_WS.sub(" ", unicodedata.normalize("NFKC", s).translate(_HOMOGLYPHS))
    return _INVISIBLE.sub("", s), _INVISIBLE.sub(" ", s)
