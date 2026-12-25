"""Generated security corpora: output encoders, secret redaction, the SSRF guard, IP parsing, CIDR and range
tables, size-limited JSON, e-mail header injection and password handling.

Every output encoder is checked against an independent statement of what "safe" means for its sink, using a
curated payload list plus random strings. Lookup structures are checked against brute force.
"""
from __future__ import annotations

import email
import email.policy
import html as std_html
import ipaddress
import json
import random
import re
import socket
import string

import pytest

from ala.notify.channels import EmailChannel
from ala.security import sanitize
from ala.security.netguard import UnsafeURL, validate_outbound_url
from ala.security.passwords import hash_password, needs_rehash, policy_problems, verify_password
from ala.util.jsonutil import safe_loads
from ala.util.net import CIDRSet, RangeTable, parse_ip

# ------------------------------------------------------------------ payloads
CURATED = [
    None, "", " ", "plain text", 0, -1, 3.14, True, ["a", "b"], {"k": "v"},
    "<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "'><svg/onload=alert(1)>", "&lt;&amp;&quot;",
    "javascript:alert(document.cookie)", "<a href='x'>y</a>", "</textarea><script>x</script>",
    "=cmd|' /C calc'!A0", "+SUM(1,2)", "-2+3", "@SUM(A1)", "|calc", "%0A=1", " =1+1", "\t=1+1", "\r=1+1",
    "\n=HYPERLINK(\"http://x\")", "\x00=1", "==", "'already quoted", "=", "-", "+",
    "Subject\r\nBcc: victim@example.com", "x\nX-Injected: 1", "a\r\n\r\n<html>", "line1\u2028line2",
    "line1\u2029line2", "\u0085next line", "x\x1b[31mred\x1b[0m", "\x7f\x80\x9f", "bell\x07",
    "abc\u202edcba", "\u2066isolate\u2069", "\u202a\u202b\u202c\u202d", "\ufeffBOM", "zero\u200bwidth",
    'quote " and ] and \\ backslash', "]\"\\", "\\\\\\", "a\\\"]b",
    "../../etc/passwd", "..\\..\\windows\\system32", "C:\\boot.ini", "/dev/null", "CON", "nul.txt", "com1",
    ".hidden", "...", "a" * 5000, "名前.txt", "😀" * 50, "\ud800lone", "mixed\r\n\t\x00\x1f end",
]
FORMULA = ("=", "+", "-", "@", "|", "%")
_BAD_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def _random_payload(rng: random.Random):
    pool = string.printable + "\x00\x01\x1b\x7f\x85\x9f\u2028\u2029\u202e\u2066\u200b<>\"'&=+-@|%;]\\😀名"
    return "".join(rng.choice(pool) for _ in range(rng.randint(0, 120)))


PAYLOADS = CURATED + [_random_payload(random.Random(f"payload:{i}")) for i in range(40)]
SINKS = ["html", "single_line", "csv_cell", "header_value", "syslog_param", "safe_filename"]


def _as_text(x) -> str:
    return "" if x is None else str(x)


@pytest.mark.parametrize("sink", SINKS)
@pytest.mark.parametrize("idx", range(len(PAYLOADS)))
def test_output_encoder_is_safe_for_its_sink(sink, idx):
    raw = PAYLOADS[idx]
    out = getattr(sanitize, sink)(raw)
    assert isinstance(out, str)
    if sink == "html":
        assert not set(out) & set("<>\"'"), out
        assert std_html.unescape(out) == _as_text(raw)
    elif sink == "single_line":
        assert "\n" not in out and "\r" not in out and not _BAD_CTRL.search(out)
        assert len(out) <= 1024
    elif sink == "csv_cell":
        assert "\n" not in out and "\r" not in out and not _BAD_CTRL.search(out)
        if out and out[0] != "'":
            assert out.lstrip(" ")[:1] not in FORMULA, out
        if out and _as_text(raw).lstrip(" \t\r\n\x00\x0b\x0c")[:1] in FORMULA:
            assert out[0] == "'", "a cell a spreadsheet would read as a formula was not neutralised"
    elif sink == "header_value":
        assert "\n" not in out and "\r" not in out and not _BAD_CTRL.search(out)
        assert len(out) <= 200
    elif sink == "syslog_param":
        assert "\n" not in out and not _BAD_CTRL.search(out)
        # every '"', ']' and '\' is escaped, and unescaping gives back the single-line form
        assert re.fullmatch(r'(?:[^"\]\\]|\\["\]\\])*', out), out
        assert re.sub(r'\\(["\]\\])', r"\1", out) == sanitize.single_line(raw, 4096)
    elif sink == "safe_filename":
        assert re.fullmatch(r"[A-Za-z0-9._-]{1,80}", out), out
        assert not out.startswith(".") and out not in (".", "..")
        assert out.split(".")[0].upper() not in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(10)),
                                                 *(f"LPT{i}" for i in range(10))}, out


@pytest.mark.parametrize("idx", range(len(PAYLOADS)))
def test_header_name_is_a_token(idx):
    out = sanitize.header_name(PAYLOADS[idx])
    assert re.fullmatch(r"[A-Za-z0-9-]{1,60}", out), out


@pytest.mark.parametrize("seed", range(60))
def test_email_messages_cannot_gain_injected_headers(seed):
    rng = random.Random(f"mail:{seed}")
    subject = rng.choice(PAYLOADS) if seed % 2 else _random_payload(rng)
    hv = _random_payload(rng) + "\r\nBcc: attacker@example.com"
    hk = rng.choice(["X-ALA-Incident", "X-A: b", "X\r\nBcc", _random_payload(rng)[:30]])
    msg = EmailChannel("smtp.invalid", sender="ala@example.com").build(
        ["soc@example.com"], _as_text(subject), "body " + _random_payload(rng), headers={hk: hv})
    parsed = email.message_from_bytes(msg.as_bytes(), policy=email.policy.default)
    names = [k.lower() for k in parsed.keys()]
    allowed = {"from", "to", "subject", "date", "message-id", "mime-version", "content-type",
               "content-transfer-encoding", sanitize.header_name(hk).lower()}
    assert set(names) <= allowed and "bcc" not in names, names
    assert len(names) == len(set(names)), names
    assert [a.addr_spec for a in parsed["to"].addresses] == ["soc@example.com"]
    assert parsed[sanitize.header_name(hk)] is not None


# ------------------------------------------------------------------ secret redaction
_SECRET_CHARS = string.ascii_letters + string.digits + "!#$%^&*()+[]{}<>?,.~@;"


def _secret(rng: random.Random, n: int | None = None, chars: str = _SECRET_CHARS) -> str:
    s = "".join(rng.choice(chars) for _ in range(n or rng.randint(8, 32)))
    return "S" + s + "9"   # never empty, never starts with a quote


TEMPLATES = [
    "password={s}", "PASSWORD: {s}", "passwd {s}", "pwd={s}", 'token="{s}"', "secret: '{s}'", "api_key={s}",
    "API-KEY: {s}", "access_key={s}", "--password {s}", "-Password {s}", '{{"password": "{s}"}}',
    "{{'token': '{s}'}}", "X-Auth-Token: Bearer {s}", "access_token: Bearer {s}", "Authorization: Bearer {s}",
    "authorization: basic {s}", "mysql -u root -p{s} prod", "mysqldump --single-transaction -p{s} db",
    "sshpass -p {s} ssh admin@host", "sshpass -p{s} scp a b", "net use \\\\fs01\\c$ {s} /user:corp\\bob",
    "net user bob {s} /add", "net1 user svc {s}", "ConvertTo-SecureString \"{s}\" -AsPlainText -Force",
    "ConvertTo-SecureString -String '{s}' -AsPlainText", "https://bob:{s}@git.example.com/repo.git",
    "curl http://admin:{s}@10.0.0.5:8080/api", "?user=x&token={s}&next=1",
]


@pytest.mark.parametrize("seed", range(len(TEMPLATES) * 6))
def test_redaction_removes_credentials_from_text(seed):
    rng = random.Random(f"redact:{seed}")
    template = TEMPLATES[seed % len(TEMPLATES)]
    chars = _SECRET_CHARS
    if "'{s}'" in template:
        chars = chars.replace("'", "")
    if '"{s}"' in template:
        chars = chars.replace('"', "")
    if "{s}@" in template or "?user" in template:
        chars = chars.replace("/", "").replace("&", "")
    secret = _secret(rng, chars=chars)
    text = f"{_random_payload(rng)[:20].strip()} {template.format(s=secret)} tail"
    out = sanitize.redact_secrets(text)
    leaked = [secret[i:i + 6] for i in range(len(secret) - 5) if secret[i:i + 6] in out]
    assert not leaked, (template, out, leaked)


@pytest.mark.parametrize("seed", range(40))
def test_redaction_of_well_known_token_formats(seed):
    rng = random.Random(f"tok:{seed}")
    akia = "AKIA" + "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(16))
    gh = rng.choice(["ghp", "gho", "ghs", "xoxb", "xoxp", "sk"]) + "_" + "".join(
        rng.choice(string.ascii_letters + string.digits) for _ in range(rng.randint(20, 40)))
    body = "".join(rng.choice(string.ascii_letters + string.digits + "+/") for _ in range(rng.randint(40, 200)))
    kind = rng.choice(["RSA ", "EC ", "OPENSSH ", ""])
    pem = f"-----BEGIN {kind}PRIVATE KEY-----\n{body}\n-----END {kind}PRIVATE KEY-----"
    out = sanitize.redact_secrets(f"aws {akia} gh {gh} key {pem} done")
    assert akia not in out and gh not in out and body not in out
    assert "done" in out


def test_redaction_leaves_ordinary_text_alone():
    for text in ("user logged in from 10.0.0.5", "GET /index.html 200", "process started: notepad.exe",
                 "net user bob /add", "net user", "ConvertTo-SecureString", "https://example.com/a@b"):
        assert sanitize.redact_secrets(text) == text


# ------------------------------------------------------------------ SSRF guard
def _teredo(server: str, client: str) -> str:
    s, c = int(ipaddress.IPv4Address(server)), int(ipaddress.IPv4Address(client)) ^ 0xFFFFFFFF
    return str(ipaddress.IPv6Address((0x20010000 << 96) | (s << 64) | (0x8000 << 48) | (0xFFFF << 32) | c))


BLOCKED = [
    "https://127.0.0.1/", "https://127.1.2.3/x", "https://10.0.0.1/", "https://172.16.5.4/", "https://172.31.255.255/",
    "https://192.168.1.1/", "https://169.254.169.254/latest/meta-data/", "https://169.254.170.2/v2/credentials",
    "https://100.64.0.1/", "https://100.100.100.200/", "https://0.0.0.0/", "https://0.1.2.3/", "https://[::1]/",
    "https://[::]/", "https://[::ffff:127.0.0.1]/", "https://[::ffff:7f00:1]/", "https://[::ffff:169.254.169.254]/",
    "https://[64:ff9b::7f00:1]/", "https://[64:ff9b::a9fe:a9fe]/", "https://[64:ff9b::a00:1]/",
    "https://[64:ff9b::c0a8:101]/", "https://[64:ff9b:1::a00:1]/", "https://[2002:7f00:1::]/",
    "https://[2002:a9fe:a9fe::1]/", "https://[2002:c0a8:101::1]/", "https://[2002:a00:1::]/",
    "https://[::127.0.0.1]/", "https://[::a9fe:a9fe]/", "https://[::10.0.0.1]/", "https://[fe80::1]/",
    "https://[fe80::1%25eth0]/", "https://[fc00::1]/", "https://[fd12:3456::1]/", "https://[fd00:ec2::254]/",
    "https://[fec0::1]/", "https://224.0.0.1/", "https://239.255.255.250:1900/", "https://[ff02::1]/",
    "https://255.255.255.255/", "https://240.0.0.1/", "https://198.18.0.1/", "https://192.0.0.192/",
    "https://localhost/", "https://localhost:8443/hook",
    f"https://[{_teredo('65.54.227.120', '127.0.0.1')}]/", f"https://[{_teredo('65.54.227.120', '169.254.169.254')}]/",
    "http://8.8.8.8/", "ftp://8.8.8.8/", "file:///etc/passwd", "gopher://8.8.8.8:70/", "javascript:alert(1)",
    "https://user:pw@8.8.8.8/", "https://:pw@8.8.8.8/", "https://user@8.8.8.8/", "https:///nohost", "https://",
    "", "8.8.8.8", "//8.8.8.8/",
]
ALLOWED = [
    "https://8.8.8.8/", "https://1.1.1.1/x?y=1", "HTTPS://9.9.9.9/", "https://[2606:4700:4700::1111]/",
    "https://[2001:4860:4860::8888]:8443/hook", "https://[64:ff9b::808:808]/", "https://[2002:808:808::1]/",
    "https://203.0.113.10/", "https://[2001:db8::10]/",
]
METADATA = ["https://169.254.169.254/", "https://[::ffff:169.254.169.254]/", "https://[64:ff9b::a9fe:a9fe]/",
            "https://[2002:a9fe:a9fe::]/", "https://[::a9fe:a9fe]/", "https://169.254.170.2/",
            "https://100.100.100.200/", "https://[fd00:ec2::254]/", "https://192.0.0.192/",
            f"https://[{_teredo('65.54.227.120', '169.254.169.254')}]/"]
PRIVATE_OK = ["https://10.0.0.1/", "https://127.0.0.1:8443/", "https://[::1]/", "https://192.168.1.1/",
              "https://[fc00::1]/", "https://[64:ff9b::a00:1]/"]


@pytest.mark.parametrize("url", BLOCKED)
def test_ssrf_guard_blocks(url):
    with pytest.raises(UnsafeURL):
        validate_outbound_url(url)


@pytest.mark.parametrize("url", ALLOWED)
def test_ssrf_guard_allows_public_https(url):
    assert validate_outbound_url(url) == url


@pytest.mark.parametrize("url", METADATA)
def test_cloud_metadata_is_blocked_even_when_private_targets_are_allowed(url):
    with pytest.raises(UnsafeURL):
        validate_outbound_url(url, allow_private=True)


@pytest.mark.parametrize("url", PRIVATE_OK)
def test_private_targets_allowed_when_configured(url):
    assert validate_outbound_url(url, allow_private=True) == url


_INTERNAL_V4 = ["10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                "0.0.0.0/8", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4"]


def _v4_forms(ip: ipaddress.IPv4Address, rng: random.Random) -> list[str]:
    n = int(ip)
    return [str(ip), f"[::ffff:{ip}]", f"[64:ff9b::{n >> 16:x}:{n & 0xFFFF:x}]", f"[2002:{n >> 16:x}:{n & 0xFFFF:x}::1]",
            f"[{_teredo('65.54.227.120', str(ip))}]"]


@pytest.mark.parametrize("seed", range(100))
def test_ssrf_guard_sees_internal_ipv4_in_every_ipv6_wrapping(seed):
    rng = random.Random(f"ssrf:{seed}")
    net = ipaddress.ip_network(rng.choice(_INTERNAL_V4))
    ip = net[rng.randrange(net.num_addresses)]
    for host in _v4_forms(ip, rng):
        url = f"https://{host}:{rng.randint(1, 65535)}/{_secret(rng, 5, string.ascii_lowercase)}"
        with pytest.raises(UnsafeURL):
            validate_outbound_url(url)


@pytest.mark.parametrize("seed", range(100))
def test_ssrf_guard_allows_public_ipv4_in_every_ipv6_wrapping(seed):
    rng = random.Random(f"pub:{seed}")
    while True:
        ip = ipaddress.IPv4Address(rng.randrange(2 ** 32))
        if ip.is_global and not ip.is_multicast and not ip.is_reserved and ip not in ipaddress.ip_network(
                "192.0.0.0/24") and ip not in ipaddress.ip_network("100.100.100.200/32"):
            break
    for host in _v4_forms(ip, rng):
        url = f"https://{host}/hook"
        assert validate_outbound_url(url) == url


# ------------------------------------------------------------------ IP parsing
def _rand_v4(rng):
    return ipaddress.IPv4Address(rng.randrange(2 ** 32))


def _rand_v6(rng):
    ip = ipaddress.IPv6Address(rng.randrange(2 ** 128) if rng.random() < 0.7 else
                               (rng.randrange(2 ** 16) << 112) | rng.randrange(2 ** 16))
    return ip


@pytest.mark.parametrize("seed", range(300))
def test_parse_ip_matches_the_reference_parser(seed):
    rng = random.Random(f"ip:{seed}")
    if rng.random() < 0.45:
        ip = _rand_v4(rng)
        expected = ip if str(ip) not in ("0.0.0.0",) else None
        text = rng.choice([str(ip), f"{ip}:{rng.randint(0, 65535)}", f" {ip} ", f"[{ip}]", f"::ffff:{ip}",
                           f"[::ffff:{ip}]:443"])
    else:
        ip = _rand_v6(rng)
        expected = ip.ipv4_mapped if ip.ipv4_mapped is not None else ip
        if str(ip) == "::":
            expected = None
        form = rng.choice([str(ip), ip.exploded, ip.exploded.upper(), f"[{ip}]", f"[{ip}]:8080",
                           f"{ip}%eth{rng.randint(0, 9)}", f"\t{ip}\n"])
        text = form
    assert parse_ip(text) == expected, text


@pytest.mark.parametrize("seed", range(100))
def test_parse_ip_never_raises_on_garbage(seed):
    rng = random.Random(f"ipg:{seed}")
    value = rng.choice([_random_payload(rng), rng.randint(-10 ** 12, 10 ** 12), rng.random(), None, [1, 2], {"a": 1},
                        b"10.0.0.1", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4", "::g", ":::", "1:2:3:4:5:6:7:8:9",
                        "[::1", "::1]", "%", "[]", "1.2.3.4:", "fe80::1%", "-", "null"])
    out = parse_ip(value)
    assert out is None or isinstance(out, (ipaddress.IPv4Address, ipaddress.IPv6Address))


# ------------------------------------------------------------------ CIDR and range tables
@pytest.mark.parametrize("seed", range(150))
def test_cidrset_returns_the_most_specific_match(seed):
    rng = random.Random(f"cidr:{seed}")
    nets = []
    for i in range(rng.randint(1, 40)):
        if rng.random() < 0.6:
            net = ipaddress.ip_network(f"{_rand_v4(rng)}/{rng.randint(0, 32)}", strict=False)
        else:
            net = ipaddress.ip_network(f"{_rand_v6(rng)}/{rng.randint(0, 128)}", strict=False)
        nets.append((net, f"v{i}"))
    # nested networks so that most-specific selection actually matters
    for i in range(10):
        parent, _ = rng.choice(nets)
        if parent.prefixlen < parent.max_prefixlen:
            sub = ipaddress.ip_network(f"{parent[rng.randrange(min(parent.num_addresses, 2 ** 60))]}/"
                                       f"{rng.randint(parent.prefixlen + 1, parent.max_prefixlen)}", strict=False)
            nets.append((sub, f"s{i}"))
    table = CIDRSet(nets)
    probes = [rng.choice(nets)[0][0] for _ in range(20)] + [_rand_v4(rng) for _ in range(20)] + \
             [_rand_v6(rng) for _ in range(10)]
    for ip in probes:
        best = None
        for net, value in nets:        # later additions of the same network overwrite earlier ones
            if ip.version == net.version and ip in net and (best is None or net.prefixlen >= best[0].prefixlen):
                best = (net, value)
        expected = best[1] if best else None
        assert table.lookup(ip) == expected, (ip, expected)
        assert (ip in table) == (expected is not None)


@pytest.mark.parametrize("seed", range(60))
def test_range_table_matches_brute_force(seed):
    rng = random.Random(f"range:{seed}")
    table, rows = RangeTable(), []
    cursor = rng.randrange(2 ** 20)
    for i in range(rng.randint(1, 50)):
        start = cursor + rng.randint(0, 2 ** 16)
        end = start + rng.randint(0, 2 ** 16)
        rows.append((start, end, f"r{i}"))
        cursor = end + 1
    rng.shuffle(rows)
    for s, e, v in rows:
        table.add(ipaddress.IPv4Address(s), ipaddress.IPv4Address(e), v)
    for _ in range(60):
        s, e, _v = rng.choice(rows)
        n = rng.choice([s, e, rng.randint(s, e), s - 1, e + 1, rng.randrange(2 ** 32)])
        n = max(0, min(n, 2 ** 32 - 1))
        expected = next((v for a, b, v in rows if a <= n <= b), None)
        assert table.lookup(ipaddress.IPv4Address(n)) == expected


# ------------------------------------------------------------------ JSON loading
def _json(rng, depth=0):
    r = rng.random()
    if depth > 4 or r < 0.35:
        return rng.choice([None, True, False, rng.randint(-2 ** 53, 2 ** 53), rng.uniform(-1e9, 1e9),
                           _random_payload(rng)[:40]])
    if r < 0.7:
        return [_json(rng, depth + 1) for _ in range(rng.randint(0, 6))]
    return {_random_payload(rng)[:10]: _json(rng, depth + 1) for _ in range(rng.randint(0, 6))}


@pytest.mark.parametrize("seed", range(100))
def test_safe_loads_roundtrips_and_fails_closed(seed):
    rng = random.Random(f"json:{seed}")
    value = _json(rng)
    text = json.dumps(value, ensure_ascii=rng.random() < 0.5)
    assert safe_loads(text) == value
    if text.isascii():
        assert safe_loads(text.encode("ascii")) == value
    else:
        safe_loads(text.encode("utf-8", "surrogatepass"))   # undecodable bytes are replaced, never a crash
    with pytest.raises(ValueError):
        safe_loads(text + " " * 64, max_bytes=len(text) + 10)
    for bad in ("[" * rng.randint(5000, 200000), "{" + '"a":' * 10, _random_payload(rng) + "}", "\xff\xfe",
                b"\xff\xfe\x00", "NaNx", "1" * 5000):
        try:
            safe_loads(bad)
        except ValueError:
            pass


# ------------------------------------------------------------------ passwords
@pytest.mark.parametrize("seed", range(60))
def test_password_hashing_roundtrip_and_corruption(seed):
    rng = random.Random(f"pw:{seed}")
    pw = (_random_payload(rng) or "x") + ("\ud800" if seed % 10 == 0 else "")
    stored = hash_password(pw, n=2 ** 10)
    assert verify_password(pw, stored)
    assert not verify_password(pw + "x", stored)
    assert not verify_password(pw, None) and not verify_password(pw, "") and not verify_password(pw, "md5$abc")
    assert needs_rehash(stored)            # below the configured work factor
    for _ in range(5):                     # a corrupted stored hash is "no match", never an exception
        s = list(stored)
        i = rng.randrange(len(s))
        s[i] = rng.choice("$=A/+!0\x00é")
        assert verify_password(pw, "".join(s)) in (True, False)
    for bad in ("scrypt$", "scrypt$x$8$1$AAAA$AAAA", "scrypt$1024$8$1$!!!$A", "scrypt$1024$8$1$AAAA$A",
                "scrypt$1023$8$1$AAAA$AAAA", "scrypt$1024$8$1$AAAA$AAAA$extra", "scrypt$-1$8$1$AA$AA"):
        assert verify_password(pw, bad) is False


@pytest.mark.parametrize("seed", range(60))
def test_password_policy(seed):
    rng = random.Random(f"policy:{seed}")
    user = "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(3, 10)))
    pw = "".join(rng.choice(string.ascii_letters + string.digits + "!@#") for _ in range(rng.randint(1, 30)))
    problems = policy_problems(pw, username=user)
    assert (len(pw) < 12) == any("at least" in p for p in problems)
    assert (len(set(pw)) < 5) == any("distinct" in p for p in problems)
    assert policy_problems(pw[:6] + user.upper() + pw[6:], username=user), "username inside the password"
    assert any("commonly used" in p for p in policy_problems("Password123", username=""))


# ------------------------------------------------------------------ DNS rebinding (connection-time pinning)
REBIND_TO = ["169.254.169.254", "127.0.0.1", "10.0.0.5", "192.168.1.10", "172.17.0.1", "100.100.100.200", "::1",
             "fd00:ec2::254", "fe80::1", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "::ffff:169.254.169.254",
             "0.0.0.0", "224.0.0.1"]
SENDERS = ["webhook-channel", "slack", "teams", "webhook-writer"]


class _Resolver:
    """Fake getaddrinfo: answers with ``first`` once, then with ``later`` (an attacker's rebinding DNS)."""

    def __init__(self, first: str, later: str) -> None:
        self.answers, self.calls = [first, later], 0

    def __call__(self, host, port, *a, **kw):
        ip = self.answers[min(self.calls, 1)]
        self.calls += 1
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(fam, socket.SOCK_STREAM, 6, "", (ip, port or 0))]


def _sender(kind: str, url: str):
    from ala.notify.channels import SlackChannel, TeamsChannel, WebhookChannel
    from ala.output.writers import WebhookWriter
    if kind == "webhook-channel":
        return lambda: WebhookChannel(url).send_json({"x": 1})
    if kind == "slack":
        return lambda: SlackChannel(url).send("t", "x")
    if kind == "teams":
        return lambda: TeamsChannel(url).send("t", "x")
    w = WebhookWriter("w", url)
    return lambda: w.write([{"id": "a"}])


@pytest.mark.parametrize("kind", SENDERS)
@pytest.mark.parametrize("target", REBIND_TO)
def test_dns_rebinding_after_validation_is_blocked_at_connect_time(target, kind, monkeypatch):
    from ala.notify.channels import ChannelError
    from ala.security import netguard
    resolver = _Resolver("93.184.216.34", target)
    monkeypatch.setattr(netguard.socket, "getaddrinfo", resolver)
    connects = []
    monkeypatch.setattr(socket, "create_connection", lambda addr, *a, **kw: connects.append(addr) or
                        (_ for _ in ()).throw(OSError("network disabled in tests")))
    send = _sender(kind, "https://hooks.rebind.example/x")      # validated against the public answer
    with pytest.raises((ChannelError, Exception)) as exc:
        send()
    assert not connects, f"connected to {connects} after DNS rebinding to {target}"
    assert "blocked" in str(exc.value) or "no addresses" in str(exc.value), str(exc.value)


@pytest.mark.parametrize("kind", SENDERS)
def test_connections_go_to_the_checked_address(kind, monkeypatch):
    from ala.security import netguard
    monkeypatch.setattr(netguard.socket, "getaddrinfo", _Resolver("93.184.216.34", "93.184.216.34"))
    connects = []
    monkeypatch.setattr(socket, "create_connection", lambda addr, *a, **kw: connects.append(addr) or
                        (_ for _ in ()).throw(OSError("network disabled in tests")))
    with pytest.raises(Exception):
        _sender(kind, "https://hooks.public.example/x")()
    assert connects and all(host == "93.184.216.34" and port == 443 for host, port in connects), connects
