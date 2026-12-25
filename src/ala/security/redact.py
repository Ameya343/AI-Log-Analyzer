"""Takes passwords, keys and tokens out of text before it leaves ALA or reaches people who may not see them.

A secret is recognised by where it stands: after a name (``password=``), after an option (``--client-secret``), where
a known program expects it (``psexec -p``, ``net use``), inside a web address (``user:password@``), or by a well-known
shape (cloud keys, JSON web tokens). "Password spray from one address" holds the same word but no secret, so what
follows a name after a space is kept when it is an ordinary word (``_WORDS``) and hidden when it is anything else.

Log lines are written by attackers and can be long. Every pattern looks at a limited stretch of text or uses up what
it has read, so the time grows with the length of the line and not with its square.

The Go agent and the Rust shipper can mask a log before they send it. They have these rules in their own language:
clients/go/ala-agent/redact/redact.go and clients/rust/ala-fastpath/src/redact.rs. Change all three together; the tests
of the clients compare what they make of the same lines.
"""
from __future__ import annotations

import re

MASK = "***"
# a value: in quotes (also escaped ones, as in JSON inside JSON), or up to the next space or the next "&name="
_V = r"""(?P<v>(?P<q>\\{0,4}["'])(?:(?!(?P=q))[^\n]){0,2000}(?P=q)|(?:(?!&[\w.-]{1,40}=)\S)+)"""
_NAME = (r"(?:pass(?:word|wd|phrase|code)|pwd|secret|token|key[_-]?material"
         r"|(?:api|access|account|private|secret|encryption|signing|shared|master)[_-]?key)")
_SCHEME = r"(?:(?:bearer|basic|digest|token)\s+)?"

# Ordinary words after "password", "token" or "secret". The names of all shipped rules and ATT&CK techniques must stay
# readable; tests/test_redact.py names the word that is missing here.
_WORDS = frozenset("""
    a about accepted access account accounts activity after age also always an and anomaly application are as at attack
    attacks attempt attempts abuse audit auditing authentication authorization authority based be been before being below
    binding blank bruteforce brute bucket but by can cannot capture captured capturing change changed changes changing
    check checked checks claims class cleartext cmdlet complexity compromise compromised correct could count cracked
    cracker crackers cracking created creating creation credential credentials database deleted denied did disabled
    disclosure discovered discovery does don't dpapi due dump dumped dumper dumpers dumping during elevation empty enabled
    encrypted encryption endpoint entered entry error event events exchange expiration expired expires expiry exploitation
    exposed exposure extraction failed failure field fields file files filter filters for force forgery form found from
    generated generation grabber guess guessed guesses guessing had handling harvesting has hash hashed hashes hashing have
    history hygiene if impersonation in incorrect information inline input inside instead into invalid is issuance issue
    issued issuer it jacking known last leak leakage leaked leaks length lifetime like likely list lists lockout login logins logon
    management manager managers manipulation may memory mismatch missing misuse modification must near never new no not
    notification now obfuscation object of off old on one only or over page permission permitted phishing plaintext policies
    policy possible potential potentially prompt prompts properties property protected protection provided provider rather read reading
    recovery redemption reference refresh refreshed refused rejected relay replay replayed request requested requests
    required requirement requirements requires reset resets retrieval retrieved reuse reused revealed revocation revoked
    rotated rotation rule rules same scanner scanning scheme search security sent server service session set settings
    setting should sign sign-in signature signing sniffing so spray sprayed spraying sprays state stealer stealers stealing
    still stolen storage store stored stores strength strong stuffing successful successfully such support synchronization
    system than that the theft then there these this through to too typed under unknown until update updated updates usage
    use used user users uses using validation valid value values vault vaults verification verified verify via viewed
    vulnerability was weak were when where which while who will with within without would wrong
    """.split())
# "password: denied" in an error message; after "=" or in JSON even such a word may be the password itself
_STATES = frozenset("""cannot changed denied error expired failed failure incorrect invalid missing must no not ok permission
    required success too unchanged unknown updated wrong""".split())
_NOTHING = re.compile(r"(?i)|yes|no|true|false|null|none|nil|n/a|undefined|-+|\*+|%%\d+|\[?<?redacted>?\]?")
_WORD = re.compile(r"\(?([A-Za-z]+(?:[/'-][A-Za-z]+)*)[.,;:)?\"']{0,3}")
_OPTION = re.compile(r"(?:--?|/)[A-Za-z][A-Za-z-]{0,20}(?:[:=].*)?")


def _ordinary(v: str, words: frozenset[str]) -> bool:
    m = _WORD.fullmatch(v)
    return bool(m) and (m[1].lower() in words or all(p.lower() in words for p in re.split("[/-]", m[1])))


def _hide(m: re.Match[str]) -> str:
    """The match without its value. Quotes stay, so that a command or a JSON line can still be read."""
    a, b, q = m.start("v") - m.start(), m.end("v") - m.start(), m["q"] or ""
    return m[0][:a] + q + MASK + q + m[0][b:]


def _after_sign(m: re.Match[str]) -> str:
    v, name = m["v"].strip("\\\"'`.,;)]}"), m["n"].lower()
    if _NOTHING.fullmatch(v) or (m["s"].endswith((" ", "\t")) and not m["q"] and _ordinary(m["v"], _STATES)):
        return m[0]
    before = m.string[max(0, m.start() - 5):m.start()]
    if name == "pwd" and re.match(r"[/~]|[A-Za-z]:[\\/]", v) and not re.search(r"\w$", before):
        return m[0]                                        # sudo logs the working directory as PWD=
    # the file of that name, and messages of the program: "passwd: password changed", "pam_unix(passwd:chauthtok)"
    program = name == "passwd" and (before.endswith("/etc/") or re.match(r"(?i)chauthtok|(?:password|all|authentication)$", v))
    return m[0] if program else _hide(m)


def _after_space(m: re.Match[str]) -> str:
    v = m["v"]
    keep = not m["q"] and (_ordinary(v, _WORDS) or _OPTION.fullmatch(v) or not re.search(r"[^\W_]", v)
                           or re.match(r"(?i)\(?CVE-\d", v))
    return m[0] if keep else _hide(m)


def _secure_string(m: re.Match[str]) -> str:
    return m[1] + re.sub(r"""(?<=\s)("[^"\n]*"|'[^'\n]*'|[^\s"'-][^\s)]*)""",
                         lambda v: v[1][0] + MASK + v[1][0] if v[1][0] in "\"'" else MASK, m[2])


def _net_use(m: re.Match[str]) -> str:
    """``net use [drive] \\\\server\\share [password] [/user:name [password]]``: what is not the rest is the password."""
    if "\\\\" not in m[2]:
        return m[0]
    ended = False

    def one(t: re.Match[str]) -> str:
        nonlocal ended
        ended = ended or bool(re.fullmatch(r"&&?|\|\|?|;|\d?>.*|<.*", t[0]))
        known = ended or t[0].startswith(("/", '"/', "\\\\", '"\\\\', "'\\\\")) or re.fullmatch(r"[A-Za-z]:|\*|\\?\"", t[0])
        return t[0] if known else MASK
    return m[1] + re.sub(r""""[^"\n]*"|'[^'\n]*'|\S+""", one, m[2])


def _cookies(m: re.Match[str]) -> str:
    return m[1] + re.sub(r"(?i)([\w.-]{0,40}(?:sess|sid|auth|token|jwt|remember|csrf|xsrf)[\w.-]{0,40}=)[^;\s\"']+",
                         rf"\g<1>{MASK}", m[2])


def _command(words: str, programs: str, where: str):  # noqa: ANN202
    """Hides the value that stands at ``where`` in up to 2,000 characters after one of the programs."""
    option = re.compile(where + _V)
    return (words, rf"(?i)(?<![\w.-])(?:{programs})(?:\.exe|\.py)?(?=[\s\"'])[^\n]{{0,2000}}",
            lambda m: option.sub(_hide, m[0]))


_NAMES = "pass pwd secret token key"
_CURL = re.compile(r"""(?<!\S)(?:-[uU]\s*|--(?:proxy-)?user(?:\s+|=))(?P<q>["'])?(?!https?:)[^\s:"']{0,200}:"""
                   r"""(?P<v>(?(q)(?:(?!(?P=q))[^\n]){1,2000}|\S+))""")


def _curl(m: re.Match[str]) -> str:
    return _CURL.sub(lambda o: o[0][:o.start("v") - o.start()] + MASK, m[0])


# (one of these words must be in the text, the pattern, what replaces it), applied from top to bottom
_RULES = [(tuple(words.split()), re.compile(pattern), repl) for words, pattern, repl in [
    ("private", r"(?s)-----BEGIN ([A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?)-----.*?(-----END \1-----|$)", rf"-----BEGIN \1----- {MASK} -----END \1-----"),

    # --- commands: before the names below, which would take the bracket or the first option for the password
    ("securestring", r"""(?i)(ConvertTo-SecureString(?!\s+Cmdlet))((?:\s+(?:"[^"\n]*"|'[^'\n]*'|[^\s"')|]+)){1,8})""", _secure_string),
    ("credential", r"(?i)(?:Network|PS)Credential[\"']?\s?\(\s?(?:\"[^\"\n]{0,200}\"|'[^'\n]{0,200}'|[^\s,()\"']{1,200})\s?,\s?"
     r"(?P<v>(?P<q>[\"'])(?:(?!(?P=q))[^\n]){0,2000}(?P=q)|[^\s,()\"']+)", _hide),
    ("defaultpassword", rf"(?i)DefaultPassword[^\n]{{0,60}}?(?:/d\s+|REG_SZ\s+(?!/)|Details:\s+){_V}", _hide),
    ("net", r"(?i)(?<![\w.-])(net1?(?:\.exe)?\s+use(?=\s))([^\n]{0,1000})", _net_use),
    ("net", rf"(?i)(?<![\w.-])net1?(?:\.exe)?\s+user\s+\S+\s+(?![/*&|<>]|\d>){_V}", _hide),
    ("sudo", r"(?i)(?<![\w.-])echo\s+(?:-n\s+)?(?P<v>(?P<q>[\"'])[^\"'\n]{0,500}(?P=q)|\S{1,500})(?=\s{0,9}\|\s{0,9}"
     r"(?:/\S{0,40}/)?sudo\s[^\n|]{0,99}-S)", _hide),
    ("hashes rc4 ntlm aes krbtgt ticket credpassword",
     rf"(?i)(?<!\S)(?:-hashes\s+|/(?:rc4|ntlm|aes128|aes256|krbtgt|ticket|credpassword):){_V}", _hide),
    ("@", r"(?<![\w:/.-])([\w.-]{1,64}/[\w.$-]{1,64}):[^\s@/]{1,128}@(?!sha256:)", rf"\1:{MASK}@"),      # psexec.py corp/bob:pw@srv
    ("curl", r"(?i)(?<![\w.-])curl(?:\.exe)?(?=[\s\"'])[^\n]{0,2000}", _curl),
    _command("exec cme nxc winrm hydra medusa ncrack rdesktop sshpass mongo login",
             r"psexec(?:64)?|paexec|smbexec|wmiexec|crackmapexec|cme|netexec|nxc|evil-winrm|hydra|medusa|ncrack|rdesktop|sshpass"
             r"|mongo(?:sh|dump|restore|export|import)?|(?:az|docker|podman)\s+login", r"(?<!\S)-p\s*"),
    _command("mysql mariadb", r"mysql(?:dump|admin|import|show)?|mariadb(?:-dump|-admin)?", r"(?<!\S)-p"),   # "-p" alone: it will ask
    _command("sql bcp zip", r"sqlcmd|osql|isql|bcp|zip|unzip", r"(?<!\S)-P\s*"),
    _command("7z rar", r"7z[ar]?|(?:un|win)?rar", r"(?<!\S)-(?:hp|p)"),
    _command("redis-cli", r"redis-cli", r"(?<!\S)-a\s+"),
    _command("plink pscp psftp putty kitty", r"plink|pscp|psftp|putty|kitty", r"(?<!\S)-pw\s+"),
    _command("schtasks", r"schtasks", r"(?<!\S)/(?i:rp|p)\s+"),
    _command("freerdp", r"(?:[xw]|sdl-)freerdp3?", r"(?<!\S)/p:"),
    _command("openssl", r"openssl", r"(?<!\S)-[kK]\s+"),
    _command("ldap", r"ldap(?:search|add|modify|delete|passwd|whoami|compare)", r"(?<!\S)-w\s+"),
    _command("smb rpcclient net", r"smbclient|rpcclient|smbmap|smbget|net", r"(?<!\S)(?:-U\s*|--user(?:\s+|=))[\"']?[^\s%\"']{1,200}%"),

    # --- names: name=value, name: value, "name": "value". A word before the token itself ("Bearer") stays
    (_NAMES, rf"(?i)(?P<n>{_NAME})(?:\\{{0,4}}[\"'])?(?P<s>\s*[=:]\s*){_SCHEME}{_V}", _after_sign),
    ("pass", rf"(?i)(?<![A-Za-z0-9])(?P<n>pass)(?:\\{{0,4}}[\"'])?(?P<s>\s?[=:]\s?)(?!\d{{1,4}}\b){_V}", _after_sign),
    # --name value; a PowerShell option may be followed by another command in brackets, which has its own rule above
    (_NAMES, rf"(?i)(?<![\w-])--?[\w-]{{0,40}}?{_NAME}\s+(?!\([a-z]+-[a-z]+){_SCHEME}{_V}", _hide),
    (_NAMES, rf"(?i)(?<![\w./\\-])(?:\w{{1,40}}_)?{_NAME}(?:\s+(?:for|of)\s+[^\s]{{1,80}})?\s+(?:is|was)\s+{_V}", _after_space),
    (_NAMES, rf"(?i)(?<![\w./\\-])(?:\w{{1,40}}_)?{_NAME}\s+{_SCHEME}{_V}", _after_space),
    ("</", rf"(?i)<(?:\w{{1,20}}:)?(?:\w{{0,40}}{_NAME}|pass)>(?P<v>(?P<q>(?!))?[^<\n]{{1,2000}})(?=</)", _hide),

    # --- requests and addresses
    ("authorization", rf"(?i)authorization[\"']?\s{{0,9}}[=:]\s{{0,9}}[\"']?(?:basic|bearer|digest|negotiate|ntlm)\s+{_V}", _hide),
    ("bearer", r"(?i)\b(bearer\s+)(?=[\w.~+/=-]{0,2000}\d)[\w.~+/=-]{8,}", rf"\1{MASK}"),
    ("cookie", r"(?i)\b((?:set-)?cookie[\"']?\s{0,9}[=:]\s{0,9})([^\r\n]{1,8000})", _cookies),
    ("sig=", r"(?i)([?&]sig=)[^&\s\"']+", rf"\1{MASK}"),
    ("signature=", r"(?i)([?&](?:x-amz-)?signature=)[^&\s\"']+", rf"\1{MASK}"),
    # greedy up to the last '@' of the authority: a password may itself contain '@'
    ("://", r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{1,20}://)([^/\s:@]{0,256}):([^/\s]{1,512})@", rf"\1\2:{MASK}@"),

    # --- well-known shapes
    ("akia asia", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", r"\1****************"),
    ("ala_", r"\b(ala_)[\w-]{40,}", rf"\1{MASK}"),                                                      # ALA's own API tokens
    ("gh github_pat xox sk glpat npm hf", r"(?i)\b(gh[opsur]|github_pat|xox[abeoprs]|sk|glpat|npm|hf)[-_][A-Za-z0-9_-]{16,}", rf"\1-{MASK}"),
    ("aiza", r"\b(AIza)[\w-]{30,}", rf"\1{MASK}"),
    ("eyj", r"(?<![\w-])(eyJ)[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?", rf"\1{MASK}"),
    (":", r"(?i)(:\d{1,10}:)[0-9a-f]{32}:[0-9a-f]{32}\b", rf"\1{MASK}"),                                # a line of a SAM dump
    (":$", r"(?<=:)\$[0-9a-z]{1,8}\$[\w./$,=+-]{10,}", MASK),                                           # a line of /etc/shadow
]]


def redact_secrets(text: object) -> str:
    """The text with every recognised secret replaced by ``***``."""
    s = "" if text is None else str(text)
    low = s.lower()
    for words, pattern, repl in _RULES:
        if any(w in low for w in words):
            s = pattern.sub(repl, s)
    return s
