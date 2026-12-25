package redact

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const keyLine = "MIIEowIBAAKCAQEAzebraKite0123456789abcdefghijklmnopqrstuvwxyzABCD"

// Only a sample: tests/test_clients_e2e.py compares many more lines with ALA's own filter.
func TestText(t *testing.T) {
	for _, c := range [][2]string{
		{`psexec \\srv -u bob -p Zebra7 cmd.exe`, `psexec \\srv -u bob -p *** cmd.exe`},
		{`net use z: \\srv\share "Zebra 7" /user:corp\bob`, `net use z: \\srv\share *** /user:corp\bob`},
		{`curl -u 'bob:Zebra7' https://example.com`, `curl -u 'bob:***' https://example.com`},
		{`{"user":"bob","password":"Zebra 7","log":"{\"token\":\"Zebra7\"}"}`, `{"user":"bob","password":"***","log":"{\"token\":\"***\"}"}`},
		{`GET /login?token=Zebra7&next=/x HTTP/1.1`, `GET /login?token=***&next=/x HTTP/1.1`},
		{`postgresql://bob:Ze@bra7@db/x`, `postgresql://bob:***@db/x`},
		{`Schlüssel_Secret=Zebra7 PGPASSWORD=Zebra7 psql`, `Schlüssel_Secret=*** PGPASSWORD=*** psql`},
		{"sent ala_" + strings.Repeat("x7", 22) + " to bob", "sent ala_*** to bob"},
		{"Failed password for root from 203.0.113.9 port 22 ssh2", ""}, // the rest stays as it is
		{"passwd: password changed for bob", ""},
		{"cat: /etc/passwd: Permission denied", ""},
		{"Password spray from one address, then token theft", ""},
		{"ala_detections_suppressed_total 5", ""},
	} {
		want := c[1]
		if want == "" {
			want = c[0]
		}
		if got := Text(c[0]); got != want {
			t.Errorf("%s\n got %s\nwant %s", c[0], got, want)
		}
	}
}

func TestPrivateKeyLoggedLineByLine(t *testing.T) {
	const head = "Dec 25 10:00:00 h cron[1]: "
	other := "Dec 25 10:00:00 h sshd[2]: Accepted publickey for bob from 10.0.0.5 port 22 ssh2"
	var r Stream
	var got []string
	for _, l := range []string{"digest " + keyLine, head + "-----BEGIN RSA PRIVATE KEY-----", head + keyLine, other, head + keyLine[:30] + "==",
		head + "-----END RSA PRIVATE KEY-----", "digest " + keyLine} {
		got = append(got, r.Line(l))
	}
	want := []string{"digest " + keyLine, head + "-----BEGIN RSA PRIVATE KEY----- *** -----END RSA PRIVATE KEY-----", head + "***", other,
		head + "***", head + "-----END RSA PRIVATE KEY-----", "digest " + keyLine}
	if !slices.Equal(got, want) {
		t.Fatalf("\n got %q\nwant %q", got, want)
	}
}

// Lines are written by attackers: one must not keep the agent busy.
func TestTimeGrowsWithTheLengthOnly(t *testing.T) {
	for _, part := range []string{"password ", `password "`, "eyJ", "<password>", "a/b:c@", "a@", "net use \\\\a b ", "-token", "_password", "psexec -u a ",
		"ConvertTo-SecureString ", "http://a:b", "password=&", "cookie: a=b; ", "DefaultPassword ", "-----BEGIN PRIVATE KEY-----"} {
		start := time.Now()
		Text(strings.Repeat(part, 65536/len(part)))
		if d := time.Since(start); d > 2*time.Second { // usually less than 0.1 s
			t.Errorf("%q: %v", part, d)
		}
	}
}
