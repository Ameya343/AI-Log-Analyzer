"""The filter that takes secrets out of text (``ala.security.redact``): it must find them in the command lines people and
attackers really type, leave ordinary evidence alone, and stay fast on lines made to slow it down."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest

import ala
from ala.detect.sigma import pack
from ala.detect.sigma.rule import load_rules
from ala.mitre.attack import AttackDB
from ala.security import redact
from ala.security.redact import redact_secrets

SECRET = "Zebra7!Kite"
# @@ stands for the password. The last three lines have their own, because such a secret has no "!"
WITH_SECRET = r'''
New-ADUser bob -AccountPassword (ConvertTo-SecureString "@@" -AsPlainText -Force)
Set-ADAccountPassword bob -NewPassword (ConvertTo-SecureString -AsPlainText "@@" -Force)
ConvertTo-SecureString -AsPlainText -Force "@@"
ConvertTo-SecureString -AsPlainText -Force -String "@@"
$p = ConvertTo-SecureString '@@' -AsPlainText -Force
New-Object System.Net.NetworkCredential("bob", "@@")
New-Object System.Management.Automation.PSCredential("bob", (ConvertTo-SecureString "@@" -AsPlainText -Force))
net user bob @@
net user bob @@ /add /domain
net use z: \\srv\share @@ /user:bob
net use z: \\srv\share /user:bob @@
net use \\srv\share /user:corp\bob @@
net use \\srv\share "@@" /user:bob
net.exe use \\srv\share @@ /user:bob && dir z:\
psexec \\srv -u bob -p @@ cmd.exe
PsExec64.exe \\srv -u bob -p "@@" cmd
wmic /node:srv /user:bob /password:@@ process list
schtasks /create /s srv /u bob /p @@ /tn x /tr y
schtasks /create /ru bob /rp @@ /tn x
cmdkey /add:srv /user:bob /pass:@@
asktgt /user:bob /rc4:@@
psexec.py corp/bob:@@@10.0.0.5
wmiexec.py -hashes @@ corp/bob@10.0.0.5
curl -u bob:@@ https://example.com
curl -u 'bob:@@' https://example.com
curl --user "bob:@@ and more" https://example.com
wget --password=@@ --user=bob https://example.com
wget --http-password @@ https://example.com
sqlcmd -S srv -U sa -P @@
sqlcmd -S srv -U sa -P@@
psql "host=db user=bob password=@@ dbname=x"
psql postgresql://bob:@@@db/x
mongodb://bob:@@@db:27017/x
redis://:@@@cache:6379/0
ftp://bob:@@@files.example.com/x
PGPASSWORD=@@ psql -h db
MYSQL_PWD=@@ mysql -u root
mysql -u root --password=@@ db
mysql -uroot -p@@ db
redis-cli -a @@ ping
smbclient //srv/share -U bob%@@
hydra -l bob -p @@ ssh://srv
xfreerdp /u:bob /p:@@ /v:srv
plink.exe -ssh bob@srv -pw @@
openssl enc -aes-256-cbc -k @@ -in a
openssl enc -aes-256-cbc -pass pass:@@ -in a
7z a -p@@ out.7z docs
rar a -hp@@ out.rar docs
ldapsearch -x -D cn=bob -w @@ -b dc=corp
aws configure set aws_secret_access_key @@
az login --service-principal -u app -p @@ --tenant t
docker login -u bob -p @@
kubectl config set-credentials bob --token=@@
kubectl create secret generic db --from-literal=password=@@
echo @@ | sudo -S ls
echo '@@' | /usr/bin/sudo -k -S ls
sshpass -p @@ ssh bob@srv
sshpass -p'@@' ssh bob@srv
export DB_PASSWORD=@@
reg add HKLM\Software\Winlogon /v DefaultPassword /t REG_SZ /d @@
netsh wlan set profileparameter name=x keyMaterial=@@
{"username":"bob","password":"@@"}
{"user":"bob","pass":"@@"}
{"log":"{\"password\":\"@@\",\"user\":\"bob\"}"}
<Password>@@</Password>
username=bob&pass=@@&x=1
login=bob&passwd=@@
machine srv login bob password @@
Password for bob is @@
password is @@
Set-Cookie: sessionid=@@; HttpOnly
Cookie: theme=dark; PHPSESSID=@@; lang=en
X-Api-Key: @@
Authorization: Bearer @@
proxy-authorization: Basic @@
client_secret=@@
--client-secret @@
-SecretKey @@
private_key=@@
--passphrase @@
"Server=x;User Id=bob;Pwd=@@;"
https://acc.blob.core.windows.net/c/f.zip?sv=2024&sig=@@&se=2026
https://b.s3.amazonaws.com/f.zip?X-Amz-Date=1&X-Amz-Signature=@@&x=1
request with bearer q7Zebra-Kite.01 refused
root:$6$saltsalt$Zebra7Kite0123456789:19000:0:99999:7:::
{"key":"-----BEGIN PRIVATE KEY-----\nZebra7Kite\n-----END PRIVATE KEY-----","a":"b"}
'''.strip().splitlines()
WITHOUT = r'''
Failed password for root from 203.0.113.9 port 22 ssh2
Failed password for invalid user admin from 203.0.113.9 port 40022 ssh2
Accepted password for bob from 10.0.0.5 port 50122 ssh2
passwd: password changed for bob
passwd[1234]: pam_unix(passwd:chauthtok): password changed for bob
password check failed for user (bob)
Access denied for user 'root'@'203.0.113.9' (using password: YES)
FATAL:  password authentication failed for user "bob"
bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/cat /etc/shadow
bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/su
cat /etc/passwd /etc/shadow
cat: /etc/passwd: Permission denied
/etc/passwd:root:x:0:0:root:/root:/bin/bash
POST /oauth/token HTTP/1.1" 401
GET /api/password/reset?user=bob HTTP/1.1
Token Elevation Type: %%1936
Elevated Token: Yes
Password Last Set: 12/25/2026 10:00:00 AM
'Password Not Required' - Enabled
'Don't Expire Password' - Disabled
An attempt was made to reset an account's password.
Set-ADAccountPassword bob -Reset
ssh -p 2222 bob@srv
docker run -p 80:80 nginx
nmap -sV -p- 10.0.0.5
net use z: \\srv\share /user:bob
net use * /delete /y
net use z: \\srv\share && dir z:\
net user bob /add
net user bob > c:\temp\out.txt
net user bob && whoami
net localgroup administrators bob /add
netsh wlan show profile name=home key=clear
curl -X POST https://example.com/upload -d @file.zip
curl -k https://10.0.0.5:8443/api
schtasks /create /tn x /tr c:\a.exe /sc onlogon /ru SYSTEM
psexec \\srv -u bob cmd.exe
mysql -u root -p shop
zip -r out.zip docs
openssl s_client -connect example.com:443
https://example.com/a@b
http://203.0.113.9:8080/index.html
Hashes: MD5=0CC175B9C0F1B6A831C399E269772661,IMPHASH=00000000000000000000000000000000
Password guessing, then a sign-in that worked.
The attacker tried password spraying and token theft; strengthen password policies.
password: incorrect
tests: 12 pass: 11 fail: 1
"token_count": 5, "password_age_days": 90
{"mfa": true, "password": null, "token": ""}
{"passwordLastChanged": "2026-12-01", "tokenIssuerType": "AzureAD"}
grant_type=password&username=bob
library/nginx:1.27@sha256:0123456789abcdef
Cookie: theme=dark; lang=en
S-1-5-21-1004336348-1177238915-682003330-512
the secret was rotated
'''.strip().splitlines()
# made-up tokens, in two pieces so that the secret scanner of a code host does not take them for real ones
SHAPES = ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.c2lnbmF0dXJlLXZhbHVl", "glpat-" "aB3dE6gH9jK2mN5pQ8sT", "npm_" "aB3dE6gH9jK2mN5pQ8sTuVwX",
          "github_pat_" "aB3dE6gH9jK2mN5pQ8sT", "xoxb-" "123456789012-aB3dE6gH9jK2", "sk-" "aB3dE6gH9jK2mN5pQ8sT", "AKIA" "AB3DE6GH9JK2MN5P",
          "ASIA" "AB3DE6GH9JK2MN5P", "AIza" "SyA-aB3dE6gH9jK2mN5pQ8sTuVwXyZ01234", "ala_" + "aB3dE6gH9jK-mN5pQ8s_" * 2 + "xY7",
          "31d6cfe0d16ae931b73c59d7e0c089c0"]


def with_shape(token: str) -> str:
    return f"Administrator:500:aad3b435b51404eeaad3b435b51404ee:{token}:::" if len(token) == 32 else f"sent {token} to the server"


def lines_for_clients() -> list[str]:
    """What the Go agent and the Rust shipper must mask exactly as ALA does (test_clients_e2e.py, test_fastpath_diff.py)."""
    values = [SECRET, "a", "", "Zebra 7", '"q w"', "'q'", "no", "yes", "token abc", "a&b=c", "x@y", "p/w", "Bearer q1", "Schl\u00fcssel"]
    return [x.replace("@@", v) for x in WITH_SECRET for v in values] + WITHOUT + [with_shape(t) for t in SHAPES] + [
        f"password{sign} {word} x" for sign in ("", ":", "=") for word in sorted(redact._WORDS | redact._STATES)]


@pytest.mark.parametrize("line", WITH_SECRET)
def test_a_secret_is_found_where_programs_expect_it(line):
    out = redact_secrets(line.replace("@@", SECRET))
    assert "Zebra" not in out and "Kite" not in out and "***" in out
    assert redact_secrets(out) == out, "a second pass must not change anything"


@pytest.mark.parametrize("line", WITHOUT)
def test_ordinary_evidence_stays_as_it_is(line):
    assert redact_secrets(line) == line


def test_every_shipped_name_stays_readable():
    """ "Password spray from one address" became "Password *** from one address", also in what a language model got."""
    rules, correlations, _ = load_rules([Path(ala.__file__).parent / "rules"])
    names = [t["name"] for t in AttackDB.load().techniques.values()] + [r.title for r in [*rules, *correlations]]
    names += [str(r["title"]) for r in pack.read_pack(pack.pack_files()[0])["rules"]]
    assert len(names) > 4300
    assert {n: redact_secrets(n) for n in names if redact_secrets(n) != n} == {}, "add the ordinary word to redact._WORDS"


def test_the_rest_of_the_line_can_still_be_read():
    assert redact_secrets(r"psexec \\srv -u bob -p Zebra7!Kite cmd.exe") == r"psexec \\srv -u bob -p *** cmd.exe"
    assert redact_secrets('net use z: \\\\srv\\share "Zebra 7" /user:corp\\bob') == "net use z: \\\\srv\\share *** /user:corp\\bob"
    assert redact_secrets('New-ADUser bob -AccountPassword (ConvertTo-SecureString "Zebra7" -AsPlainText -Force)') == (
        'New-ADUser bob -AccountPassword (ConvertTo-SecureString "***" -AsPlainText -Force)')
    assert redact_secrets("GET /login?token=Zebra7&redirect=http://203.0.113.9/x HTTP/1.1") == (
        "GET /login?token=***&redirect=http://203.0.113.9/x HTTP/1.1")
    assert redact_secrets("Cookie: theme=dark; PHPSESSID=0af1; lang=en") == "Cookie: theme=dark; PHPSESSID=***; lang=en"
    doc = {"user": "bob", "password": "Zebra 7", "inner": json.dumps({"token": "Zebra7", "ok": True})}
    out = json.loads(redact_secrets(json.dumps(doc)))       # still JSON, on both levels
    assert out["user"] == "bob" and out["password"] == "***" and json.loads(out["inner"]) == {"token": "***", "ok": True}


@pytest.mark.parametrize("token", SHAPES)
def test_well_known_shapes_are_found_without_a_name(token):
    text = with_shape(token)
    out = redact_secrets(text)
    assert token[8:] not in out and out.startswith(text[:5]) and out.endswith(text[-3:]) and "***" in out


@pytest.mark.parametrize("kind", ["PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"])
def test_a_private_key_is_hidden_as_a_whole(kind):
    key = f"-----BEGIN {kind}-----\nMIIEowIBAAKC\nZebra7Kite\n-----END {kind}-----"
    for text in (f"key {key} done", json.dumps({"a": key, "b": "done"})):
        out = redact_secrets(text)
        assert "Zebra" not in out and "MII" not in out and kind in out and "done" in out
    assert "Zebra" not in redact_secrets(key.split("-----END")[0]), "a key that is cut off"


def test_the_clients_know_the_same_ordinary_words():
    clients = Path(__file__).parent.parent / "clients"
    go = (clients / "go/ala-agent/redact/redact.go").read_text(encoding="utf-8")
    rust = (clients / "rust/ala-fastpath/src/redact.rs").read_text(encoding="utf-8")
    for words, in_go, in_rust in ((redact._WORDS, "plainWords", "PLAIN_WORDS"), (redact._STATES, "stateWords", "STATE_WORDS")):
        assert set(re.search(rf"var {in_go} = set\(`([^`]+)`", go)[1].split()) == words
        assert set(re.search(rf'const {in_rust}: &str = "([^"]+)"', rust)[1].split()) == words


HOSTILE = ["mysql ", "mysql a b c d e f ", "password ", 'password "', "password = ", " ", "-----BEGIN PRIVATE KEY-----", "http://a:", "http://a:b",
           "net use ", "net use \\\\a b ", "net user a ", "token bearer ", "a", "-", "--a", "\\\\", '"', "ConvertTo-SecureString ", "psexec -u a ",
           "curl -u ", "curl -u a:", "cookie: a=b; ", "cookie: ", "pass:", "eyJ", "eyJaaaaaaaaaaaa.", "echo a ", "NetworkCredential(a,",
           "DefaultPassword ", "a/b:", "<password>", "a:b@", "openssl -k ", "7z a ", "secret_", "_password", "-token", "&token=", ":$1$"]


@pytest.mark.parametrize("part", HOSTILE)
def test_a_long_line_cannot_keep_the_server_busy(part):
    """One line of 60,000 characters used to take six seconds, and the time grew with the square of the length."""
    line = (part * (200_000 // len(part) + 1))[:200_000]
    start = time.process_time()
    redact_secrets(line)
    assert time.process_time() - start < 3                 # usually less than 0.2 s
