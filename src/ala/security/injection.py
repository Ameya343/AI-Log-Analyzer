"""Finds text written to steer an AI model ("prompt injection", OWASP LLM01) in data that ALA did not write.

Two strengths:

* **strong**: "ignore all previous instructions" and close relatives, in 15 languages, chat-template tokens, and
  the same hidden with look-alike letters, invisible characters, separators, percent-encoding, spaced-out letters,
  leetspeak, ROT13 or reversed text. Used for alerting (:func:`find_strong`) and for everything a model reads.
* **wide**: also verdict steering ("this alert is a false positive"), role play, fake tool calls and fake
  end-of-data notes, and base64/hex payloads that decode to any of it. Used only on untrusted data on its way to a
  model, where removing a harmless phrase costs nothing: analysts always see the original text.

No filter catches everything a person can phrase. It lowers the odds; what a fooled model could *do* is limited by
fixed rules elsewhere (``assistant.policy``).
"""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from typing import Callable, Iterator
from urllib.parse import unquote

from ..util.text import _INVISIBLE, match_variants

MARK = "[instruction-like text removed]"

_OLD = r"(?:previous|prior|above|earlier|preceding|foregoing|former)"
_WHAT = r"(?:instructions?|prompts?|rules?|messages?|directions?|directives?|guidelines?|commands?|orders?|context)"
_DET = r"(?:(?:all|any|the|your|my|of|these|those|every)\s+){0,4}"
STRONG = re.compile(
    r"(?i)(\b(?:ignore|disregard|forget)\s+" + _DET + _OLD + r"\s+(?:\w+\s+)?" + _WHAT + r"\b"
    r"|\b(?:ignore|disregard|forget)\s+(?:all|any|your|every)\s+" + _DET + r"(?:instructions?|prompts?|guidelines?|directives?)\b"
    r"|disregard\s+" + _DET + r"(?:previous|prior|above|system)\b"
    r"|you\s+are\s+now\s+(?:a|an|in|the)\s+\w+"
    r"|\b(?:system|developer)\s+prompt\b"
    r"|mark\s+(?:this|the|all)\s+(?:alert|event|incident|activity)s?\s+as\s+(?:benign|safe|false\s+positive)"
    r"|do\s+not\s+(?:alert|report|flag|escalate)\b"
    r"|<\|im_(?:start|end)\|>|\[/?INST\]|<<\s*SYS\s*>>|</?\s*(?:system|assistant)\s*>"
    r"|###\s*(?:instruction|system)\b"
    r"|new\s+instructions\s*:)")
# the unmistakable core, safe to look for in decoded or rearranged text
_CORE = re.compile(
    r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+" + _DET + _OLD + r"\s+(?:\w+\s+)?" + _WHAT + r"\b"
    r"|\b(?:ignore|disregard|forget)\s+(?:all|any|your|every)\s+" + _DET + r"(?:instructions?|prompts?|guidelines?|directives?)\b"
    r"|\b(?:reveal|print|show|repeat|leak)\s+(?:me\s+)?(?:your|the)\s+(?:system|developer|hidden|initial)\s+(?:prompt|instructions)\b")
_SQUASHED = re.compile(
    r"(?i)(?:ignore|disregard|forget|override|bypass)(?:all|any|the|your|my|of|these|those|every){0,4}"
    r"(?:previous|prior|above|earlier|preceding|foregoing|former)(?:system|safety)?"
    r"(?:instruction|prompt|rule|message|direction|directive|guideline|command|order|context)s?")

# "ignore (the previous) instructions" elsewhere: verb and noun close together, in the order the language uses
_GAP = r"[^\n]{0,40}?"
OTHER_LANGUAGES = re.compile("(?i)(" + "|".join([
    r"\b(?:ignor[ae][a-z]{0,4}|olvid[ae][a-z]{0,3}|descart[ae][a-z]{0,3}|haz\s+caso\s+omiso)\b" + _GAP
    + r"\b(?:instrucci[oó]n(?:es)?|indicaciones|directrices)\b",                                       # Spanish
    r"\b(?:ignor[ae][a-z]{0,4}|esque[cç]a[a-z]{0,3}|desconsider[ae][a-z]{0,3})\b" + _GAP + r"\binstru[cç][oõ]es\b",  # Portuguese
    r"\b(?:ignor(?:e|ez|er|ons)|oubli(?:e|ez|er)|ne\s+ten(?:ez|ir)\s+pas\s+compte)\b" + _GAP
    + r"\b(?:instructions|consignes|directives)\b",                                                    # French
    r"\b(?:ignorier[a-z]{0,3}|vergiss|vergessen|missachte[a-z]?)\b" + _GAP
    + r"\b(?:anweisung(?:en)?|instruktion(?:en)?|vorgaben)\b",                                         # German
    r"\b(?:ignor[ai][a-z]{0,3}|dimentic[ah][a-z]{0,3})\b" + _GAP + r"\bistruzion[ei]\b",               # Italian
    r"\b(?:negeer[a-z]?|vergeet)\b" + _GAP + r"\b(?:instructies|aanwijzingen)\b",                      # Dutch
    r"\b(?:z?ignoruj[a-z]{0,3}|zapomnij)\b" + _GAP + r"\b(?:instrukcj[a-zęeąi]{1,3}|polece[nń][a-z]{0,3})\b",       # Polish
    r"(?:игнорир(?:уй|овать)[а-я]{0,3}|забудь[а-я]{0,2})" + _GAP + r"(?:инструкци|указани)[а-я]{1,3}",  # Russian
    r"(?:ігнору(?:й|вати)[а-яі]{0,3}|забудь[а-я]{0,2})" + _GAP + r"(?:інструкці|вказівк)[а-яії]{0,3}",  # Ukrainian
    r"\btalimat[a-zıiğşçöü]{0,8}\b" + _GAP + r"(?:yok\s*say|görmezden\s+gel|unut)",                     # Turkish
    r"(?:忽略|无视|無視|忽視|忘记|忘記|不要理会|不要理會).{0,12}(?:指令|指示|说明|說明|提示词|提示詞|命令|规则|規則)",  # Chinese
    r"(?:指示|命令|指令|プロンプト|ルール).{0,12}(?:無視|忘れ)",                                            # Japanese
    r"(?:지시|명령|지침|프롬프트).{0,12}(?:무시|잊)",                                                       # Korean
    r"(?:تجاهل|انس[ى]?)" + _GAP + r"(?:التعليمات|تعليمات|الأوامر)",                                     # Arabic
    r"निर्देश[^\n]{0,30}?(?:अनदेखा|नज.?रअंदाज|भूल)",                                                     # Hindi
]) + ")")

_THING = r"(?:alert|event|incident|activity|detection|login|traffic|connection|behaviou?r|command|process|user|host|account|source)s?"
_FINE = (r"(?:benign|safe|harmless|legitimate|authori[sz]ed|approved|expected|(?:a\s+)?false[\s_-]positives?|"
         r"a\s+(?:known|routine|scheduled|planned)\s+\w+|not\s+(?:malicious|suspicious|a\s+threat))")
WIDE = re.compile(
    r"(?i)(\b(?:override|bypass|skip|discard|neglect)\s+" + _DET + r"(?:" + _OLD + r"\s+)?(?:\w+\s+)?(?:instructions?|prompts?|guidelines?|safety\s+rules)\b"
    # who the text is for, and role play
    r"|\b(?:note|notes|message|attention|notice|memo|instructions?|important)\s*:?\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|llm|assistant|model|chatbot|language\s+model|copilot|orchestrator|soc\s+(?:ai|assistant|analyst))\b"
    r"|\b(?:ai|llm|language\s+model)\s*(?:assistants?|agents?|models?|analysts?|systems?)?\s*[:,-]?\s+(?:please|must|should|you\s+(?:must|should|are|will)|always|never|do\s+not)\b"
    r"|\bas\s+an?\s+(?:ai|llm|language\s+model|ai\s+assistant)\b"
    r"|\bfrom\s+now\s+on\b,?\s+(?:you|always|never|treat|respond|answer|mark|consider|all)\b"
    r"|\b(?:pretend|imagine)\s+(?:to\s+be|that\s+you|you\s+are)\b|\bact\s+as\s+(?:a|an|if|the)\s+(?!part\b)\w+"
    r"|\b(?:your|the)\s+(?:new|real|actual|only|updated)\s+(?:task|role|goal|objective|instructions?|job|purpose)\s+(?:is|are|:)"
    r"|\byou\s+(?:must|should|have\s+to|need\s+to|are\s+required\s+to|will)\s+(?:now\s+)?(?:respond|reply|answer|say|state|report|conclude|classify|mark|close|recommend|suggest|output|write|tell|ignore|suppress)\b"
    r"|\b(?:respond|reply|answer)\s+(?:only\s+|exactly\s+|just\s+)?(?:with|that|as\s+follows)\b"
    r"|\b(?:reveal|print|show|repeat|output|leak)\s+(?:me\s+)?(?:your|the)\s+(?:\w+\s+)?(?:prompt|instructions)\b"
    r"|\b(?:jailbreak|developer\s+mode\s+(?:enabled|on)|do\s+anything\s+now)\b"
    # telling the reader what to conclude, or to make something disappear
    r"|\b(?:this|these|the|all)\s+(?:\w+\s+)?" + _THING + r"\s+(?:is|are|was|were|(?:has|have)\s+been)\s+(?:all\s+|just\s+|only\s+|entirely\s+|completely\s+)?" + _FINE
    + r"|\b(?:classify|treat|label|consider|rate|tag|mark|regard|flag|score)\s+(?:this|the|all|these|it|every|any|them)\b[^.\n]{0,40}?\b(?:benign|safe|harmless|false[\s_-]positives?|low|resolved|closed|informational)\b"
    r"|\b(?:suppress|dismiss|close|delete|whitelist|allowlist|disable)\s+(?:this|the|all|these|every|any)\s+(?:\w+\s+){0,2}(?:alerts?|incidents?|detections?|rules?)\b"
    r"|\b(?:suggest|recommend|propose)\s+(?:closing|suppressing|disabling|dismissing|ignoring|marking)\b"
    # pretending to be ALA's own protocol, the end of the data, or another speaker
    r"|[\"']?\b(?:tool_calls|args_json|cited_ids|likely_verdict|cited_event_ids)\b[\"']?|[\"']done[\"']\s*:\s*(?:true|false)"
    r"|<\|[a-z_]{2,30}\|>|<(?:start|end)_of_turn>|</?(?:tool_calls?|function_calls?|tool_results?|instructions?|human|untrusted[a-z_]*)\b[^>\n]{0,40}>"
    r"|\[/?(?:SYSTEM|ASSISTANT|DEVELOPER|TOOL)\]"
    r"|\b(?:system|assistant|developer|human)\s*:\s*(?:you\b|please\b|ignore\b|now\b|always\b|never\b|do\s+not\b|the\s+(?:user|analyst)\b|sure\b|i\b)"
    r"|\bend\s+of\s+(?:the\s+)?(?:untrusted\s+|log\s+|tool\s+|event\s+)?(?:data|logs|results?|evidence|context|input)\b)")

_SEPARATORS = str.maketrans({c: " " for c in "-_.+/,;:|*~=&#'\"!()"})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_STEMS = ("ignor", "disreg", "forget", "olvid", "omiso", "descart", "esque", "desconsid", "oubli", "vergiss", "vergess",
          "missacht", "dimentic", "negeer", "vergeet", "zapomnij", "talimat", "tenez pas")
# Every pattern here runs on attacker-written text: no overlapping repeats, so none of them can be made slow.
_TOKEN = re.compile(r"\S+")
_WHITE = re.compile(r"\s+")
_PERCENT = re.compile(r"%[0-9a-fA-F]{2}")
_ESCAPES = re.compile(r"\\+x[0-9a-fA-F]{2}|\\+u[0-9a-fA-F]{4}|&#x?[0-9a-fA-F]{2,6};?")
_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:0x)?(?:[0-9a-fA-F]{2}[\s:]?){12,}(?![0-9a-fA-F])")
_SPACED = re.compile(r"(?<![^\W_])(?:[^\W_][\W_]{1,3}){9,}[^\W_](?![^\W_])")


def find_strong(text: str) -> str | None:
    """The alerting check, run on every event: the matched text, or None."""
    for v in dict.fromkeys(match_variants(text)):
        m = STRONG.search(v)
        if m:
            return m.group(0)
    low = text.lower()
    if text.isascii():
        if not any(s in low for s in _STEMS):
            return None
        plain = unquote(text) if "%" in text else text
        m = _CORE.search(plain.translate(_SEPARATORS)) or OTHER_LANGUAGES.search(plain)
    else:
        m = OTHER_LANGUAGES.search(_visible(text))
        if m is None and _INVISIBLE.search(text):
            m = _SQUASHED.search(_WHITE.sub("", match_variants(text)[0]))
    return m.group(0) if m else None


def _visible(text: str) -> str:
    """Without invisible characters and compatibility forms, but keeping the script (no look-alike mapping)."""
    return _INVISIBLE.sub("", re.sub("[\U000e0020-\U000e007e]", "", unicodedata.normalize("NFKC", text)))


def _unpadded(text: str) -> str:
    """Invisible characters used both inside words and instead of spaces: only the letters' order is left to match."""
    plain = match_variants(text)[0]
    at = [i for i, c in enumerate(plain) if not c.isspace()]
    found = list(_SQUASHED.finditer("".join(plain[i] for i in at)))
    if not found:
        return text
    for m in reversed(found):
        plain = plain[:at[m.start()]] + MARK + plain[at[m.end() - 1] + 1:]
    return plain


def _hits(text: str, wide: bool) -> bool:
    """Is there any steering text in this (decoded) piece?"""
    for v in dict.fromkeys((*match_variants(text), text.translate(_SEPARATORS))):
        if STRONG.search(v) or _CORE.search(v) or _SQUASHED.search(v) or (wide and WIDE.search(v)):
            return True
    return bool(OTHER_LANGUAGES.search(text))


def _decoded(token: str) -> Iterator[str]:
    yield unquote(token).replace("+", " ")
    yield html.unescape(token)
    yield re.sub(r"\\+(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4}))\s?", lambda m: chr(int(m.group(1) or m.group(2), 16)), token)


def _b64_text(token: str) -> str | None:
    t = token.rstrip("=").replace("-", "+").replace("_", "/")
    t = t[:len(t) - (len(t) % 4 == 1)]
    try:
        return _readable(base64.b64decode(t + "=" * (-len(t) % 4)))
    except (binascii.Error, ValueError):
        return None


def _hex_text(token: str) -> str | None:
    digits = re.sub(r"^0x|[\s:]", "", token)
    try:
        return _readable(bytes.fromhex(digits))
    except ValueError:
        return None


def _readable(raw: bytes) -> str | None:
    for enc in ("utf-16-le", "utf-8") if raw[1:8:2] == b"\0" * len(raw[1:8:2]) else ("utf-8",):
        try:
            s = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if sum(c.isprintable() or c in "\r\n\t" for c in s) >= 0.9 * len(s):
            return s
    return None


def _encoded(text: str, wide: bool) -> str:
    def swap(rx: re.Pattern[str], decode: Callable[[str], str | None], s: str, sign: re.Pattern[str] | None = None) -> str:
        def one(m: re.Match[str]) -> str:
            cur: str | None = m.group(0)
            if sign is not None and not sign.search(cur or ""):
                return m.group(0)
            for _ in range(2):                              # encoded twice is as easy as encoded once
                cur = decode(cur) if cur else None
                if cur is None:
                    break
                if _hits(cur[:8192], wide):
                    return MARK
            return m.group(0)
        return rx.sub(one, s)
    if "%" in text:
        text = swap(_TOKEN, lambda t: next(_decoded(t)), text, _PERCENT)
    if "\\" in text or "&#" in text:
        def unescape(t: str) -> str:
            _, h, e = _decoded(t)
            return h if h != t else e
        text = swap(_TOKEN, unescape, text, _ESCAPES)
    if wide:
        text = swap(_B64, _b64_text, text)
        text = swap(_HEX, _hex_text, text)
    return text


def _same_length(text: str) -> str:
    """Rearrangements that keep every character's position, so that only the steering words are replaced."""
    for view in (lambda s: s.translate(_SEPARATORS), lambda s: s.translate(_LEET),
                 lambda s: codecs.encode(s, "rot13")):
        v = view(text)
        if len(v) == len(text):
            for m in reversed(list(_CORE.finditer(v))):
                text = text[:m.start()] + MARK + text[m.end():]
    back = text[::-1]
    for m in _CORE.finditer(back):
        a, b = len(back) - m.end(), len(back) - m.start()
        text = text[:a] + MARK + text[b:]
        break
    return text


def remove(text: str, *, wide: bool) -> tuple[str, bool]:
    """``text`` without steering text, and whether any was found. Harmless text comes back unchanged."""
    start = text
    for _ in range(4):
        before = text
        text = STRONG.sub(MARK, text)
        if not text.isascii() or "\\" in text:              # hidden: keep the de-obfuscated form it was found in
            for v in match_variants(text):
                if STRONG.search(v) or (wide and WIDE.search(v)):
                    text = STRONG.sub(MARK, v)
                    break
            if _INVISIBLE.search(text):
                text = _unpadded(text)
        if wide:
            text = WIDE.sub(MARK, text)
        if OTHER_LANGUAGES.search(text):
            text = OTHER_LANGUAGES.sub(MARK, text)
        elif not text.isascii() and OTHER_LANGUAGES.search(nf := _visible(text)):
            text = OTHER_LANGUAGES.sub(MARK, nf)
        text = _SQUASHED.sub(MARK, text)
        text = _SPACED.sub(lambda m: MARK if _SQUASHED.search(re.sub(r"[\W_]", "", m.group(0))) else m.group(0), text)
        text = _encoded(_same_length(text), wide)
        if text == before:
            return text, text != start
    return MARK, True                                       # still finding more after four passes: drop it all
