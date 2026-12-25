// Package redact masks secrets before anything is written or sent. These are the rules of ALA's own filter,
// src/ala/security/redact.py, which explains them; tests/test_clients_e2e.py compares the results of both.
//
// Go's regular expressions are slow to search and cannot look around. So a rule first finds the places where a match
// can begin, by its words; the pattern has to match from there, and code checks what stands before it.
// clients/rust/ala-fastpath/src/redact.rs is built the same way.
package redact

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	hidden = "***"
	names  = `(?:pass(?:word|wd|phrase|code)|pwd|secret|token|key[_-]?material` +
		`|(?:api|access|account|private|secret|encryption|signing|shared|master)[_-]?key)`
	scheme = `(?:(?:bearer|basic|digest|token)\s+)?`
	letter = `\pL\pN_` // inside [ ]: a letter, a digit or "_" of any language (Go's \w knows only English ones)
)

// ordinary words after "password", "token" or "secret": the same list as in redact.py
var plainWords = set(`
	a about abuse accepted access account accounts activity after age also always an and anomaly application are as
	at attack attacks attempt attempts audit auditing authentication authority authorization based be been before
	being below binding blank brute bruteforce bucket but by can cannot capture captured capturing change changed
	changes changing check checked checks claims class cleartext cmdlet complexity compromise compromised correct
	could count cracked cracker crackers cracking created creating creation credential credentials database deleted
	denied did disabled disclosure discovered discovery does don't dpapi due dump dumped dumper dumpers dumping
	during elevation empty enabled encrypted encryption endpoint entered entry error event events exchange
	expiration expired expires expiry exploitation exposed exposure extraction failed failure field fields file
	files filter filters for force forgery form found from generated generation grabber guess guessed guesses
	guessing had handling harvesting has hash hashed hashes hashing have history hygiene if impersonation in
	incorrect information inline input inside instead into invalid is issuance issue issued issuer it jacking known
	last leak leakage leaked leaks length lifetime like likely list lists lockout login logins logon management
	manager managers manipulation may memory mismatch missing misuse modification must near never new no not
	notification now obfuscation object of off old on one only or over page permission permitted phishing plaintext
	policies policy possible potential potentially prompt prompts properties property protected protection provided
	provider rather read reading recovery redemption reference refresh refreshed refused rejected relay replay
	replayed request requested requests required requirement requirements requires reset resets retrieval retrieved
	reuse reused revealed revocation revoked rotated rotation rule rules same scanner scanning scheme search
	security sent server service session set setting settings should sign sign-in signature signing sniffing so
	spray sprayed spraying sprays state stealer stealers stealing still stolen storage store stored stores strength
	strong stuffing successful successfully such support synchronization system than that the theft then there
	these this through to too typed under unknown until update updated updates usage use used user users uses using
	valid validation value values vault vaults verification verified verify via viewed vulnerability was weak were
	when where which while who will with within without would wrong`)

// "password: denied" in an error message; after "=" or in JSON even such a word may be the password itself
var stateWords = set(`
	cannot changed denied error expired failed failure incorrect invalid missing must no not ok permission required
	success too unchanged unknown updated wrong`)

var (
	nothing    = regexp.MustCompile(`(?i)^(?:|yes|no|true|false|null|none|nil|n/a|undefined|-+|\*+|%%\d+|\[?<?redacted>?\]?)$`)
	plainWord  = regexp.MustCompile(`^\(?([A-Za-z]+(?:[/'-][A-Za-z]+)*)[.,;:)?"']{0,3}$`)
	option     = regexp.MustCompile(`^(?:--?|/)[A-Za-z][A-Za-z-]{0,20}(?:[:=].*)?$`)
	cve        = regexp.MustCompile(`(?i)^\(?CVE-\d`)
	folder     = regexp.MustCompile(`^(?:[/~]|[A-Za-z]:[\\/])`)
	passwdSays = regexp.MustCompile(`(?i)^(?:chauthtok|(?:password|all|authentication)$)`)
	count      = regexp.MustCompile(`^\d{1,4}\b`)
	command    = regexp.MustCompile(`(?i)^\([a-z]+-[a-z]+`)
	nextName   = regexp.MustCompile(`^&[` + letter + `.-]{1,40}=`)
	keyEdge    = regexp.MustCompile(`-----(BEGIN|END) ([A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?)-----`)
	keyData    = regexp.MustCompile(`(^|\s)[A-Za-z0-9+/]{20,}={0,2}(\s*)$`)
	cmdlet     = regexp.MustCompile(`(?i)^\s+Cmdlet`)
	argument   = regexp.MustCompile(`(\s)("[^"\n]*"|'[^'\n]*'|[^\s"'-][^\s)]*)`)
	word       = regexp.MustCompile(`"[^"\n]*"|'[^'\n]*'|\S+`)
	chained    = regexp.MustCompile(`^(?:&&?|\|\|?|;|\d?>.*|<.*)$`)
	shareArg   = regexp.MustCompile(`^(?:/|"/|["']?\\\\|(?:[A-Za-z]:|\*|\\?")$)`)
	cookieName = regexp.MustCompile(`(?i)((?:sess|sid|auth|token|jwt|remember|csrf|xsrf)[` + letter + `.-]*=)[^;\s"']+`)
	curlUser   = hiding(nil, `(?:-[uU]\s*|--(?:proxy-)?user(?:\s+|=))(?:"([^\s:"']*):([^"\n]+)|'([^\s:"']*):([^'\n]+)|([^\s:"']*):(\S+))`,
		notSpace, func(m *match) verdict {
			if user := m.group(m.last - 1); user == "http" || user == "https" { // the address of a proxy
				return noMatch
			}
			return hide
		})
)

// match is one place that a pattern found. Its value is the last group that took part.
type match struct {
	text       string
	begin      int
	groups     []int
	last       int // number of the group that is the value
	start, end int // the value with its quotes
	from, to   int // and without them
}

func (m *match) group(n int) string { return m.text[m.groups[2*n]:m.groups[2*n+1]] }
func (m *match) quoted() bool       { return m.start < m.from }

type verdict int

const (
	hide verdict = iota
	keep
	noMatch
)

// A rule changes a text (first argument); the second one is the same text in lower case.
type rule func(s, low string) string

// Applied from top to bottom.
var rules = []rule{
	privateKey,

	// commands: before the names below, which would take the bracket or the first option for the password
	within(at("convertto-securestring"), `ConvertTo-SecureString((?:\s+(?:"[^"\n]*"|'[^'\n]*'|[^\s"')|]+)){1,8})`, nil, 0, secureString),
	hiding(at("networkcredential pscredential"), `(?:Network|PS)Credential["']?\s?\(\s?(?:"[^"\n]*"|'[^'\n]*'|[^\s,()"']+)\s?,\s?`+
		`(?:"([^"\n]*)"|'([^'\n]*)'|([^\s,()"']+))`, nil, nil),
	value(at("defaultpassword"), `DefaultPassword[^\n]{0,60}?(?:(?:/d|Details:)\s+(\S)|REG_SZ\s+([^\s/]))`, nil, nil),
	within(at("net"), `net1?(?:\.exe)?\s+use(\s)`, namePart, 1000, netUse),
	value(at("net"), `net1?(?:\.exe)?\s+user\s+\S+\s+([^\s/*&|<>])`, namePart, func(m *match) verdict {
		if rest := m.text[m.start:]; len(rest) > 1 && rest[0] >= '0' && rest[0] <= '9' && rest[1] == '>' {
			return noMatch
		}
		return hide
	}),
	hiding(at("echo"), `echo\s+(?:-n\s+)?(?:"([^"'\n]*)"|'([^"'\n]*)'|(\S+))\s*\|\s*(?:/\S*/)?sudo\s[^\n|]*-S`, namePart, nil),
	value(at("-hashes /rc4: /ntlm: /aes128: /aes256: /krbtgt: /ticket: /credpassword:"), `(?:-hashes\s+|/\w+:)(\S)`, notSpace, nil),
	hiding(logons, `[`+letter+`.$-]+:([^\s@/]+)@`, addressPart, func(m *match) verdict {
		if strings.HasPrefix(m.text[m.end:], "@sha256:") { // a container image
			return noMatch
		}
		return hide
	}),
	within(at("curl"), `curl(?:\.exe)?([\s"'])`, namePart, 2000, func(s string) string { return curlUser(s, "") }),
	program(`psexec(?:64)?|paexec|smbexec|wmiexec|crackmapexec|cme|netexec|nxc|evil-winrm|hydra|medusa|ncrack|rdesktop|sshpass`+
		`|mongo(?:sh|dump|restore|export|import)?|(?:az|docker|podman)\s+login`, `-p\s*`,
		"psexec paexec smbexec wmiexec crackmapexec cme netexec nxc evil-winrm hydra medusa ncrack rdesktop sshpass mongo az docker podman"),
	program(`mysql(?:dump|admin|import|show)?|mariadb(?:-dump|-admin)?`, `-p`, "mysql mariadb"), // "-p" alone: it will ask
	program(`sqlcmd|osql|isql|bcp|zip|unzip`, `-P\s*`, "sqlcmd osql isql bcp zip unzip"),
	program(`7z[ar]?|(?:un|win)?rar`, `-(?:hp|p)`, "7z rar unrar winrar"),
	program(`redis-cli`, `-a\s+`, "redis-cli"),
	program(`plink|pscp|psftp|putty|kitty`, `-pw\s+`, "plink pscp psftp putty kitty"),
	program(`schtasks`, `/(?i:rp|p)\s+`, "schtasks"),
	program(`(?:[xw]|sdl-)freerdp3?`, `/p:`, "xfreerdp wfreerdp sdl-freerdp"),
	program(`openssl`, `-[kK]\s+`, "openssl"),
	program(`ldap(?:search|add|modify|delete|passwd|whoami|compare)`, `-w\s+`, "ldap"),
	program(`smbclient|rpcclient|smbmap|smbget|net`, `(?:-U\s*|--user(?:\s+|=))["']?[^\s%"']+%`, "smbclient rpcclient smbmap smbget net"),

	// names: name=value, name: value, "name": "value". A word before the token itself ("Bearer") stays
	value(named(0, nil, nil), `(`+names+`)(?:\\{0,4}["'])?(\s*[=:]\s*)`+scheme+`(\S)`, nil, afterSign),
	value(at("pass"), `(pass)(?:\\{0,4}["'])?(\s?[=:]\s?)(\S)`, letterOrDigit, func(m *match) verdict {
		if count.MatchString(m.text[m.start:]) { // "11 pass: 11 fail: 1"
			return noMatch
		}
		return afterSign(m)
	}),
	// --name value; a PowerShell option may be followed by another command in brackets, which has its own rule above
	value(named(42, wordOrDash, optionName), names+`\s+`+scheme+`(\S)`, nil, func(m *match) verdict {
		if command.MatchString(m.text[m.start:]) {
			return noMatch
		}
		return hide
	}),
	value(named(41, wordPart, partOfName), names+`(?:\s+(?:for|of)\s+\S{1,80})?\s+(?:is|was)\s+(\S)`, pathPart, afterSpace),
	value(named(41, wordPart, partOfName), names+`\s+`+scheme+`(\S)`, pathPart, afterSpace),
	hiding(elements, `(?:`+names+`|pass)>([^<\n]+)</`, nil, nil),

	// requests and addresses
	value(at("authorization"), `authorization["']?\s{0,9}[=:]\s{0,9}["']?(?:basic|bearer|digest|negotiate|ntlm)\s+(\S)`, nil, nil),
	hiding(at("bearer"), `bearer\s+([`+letter+`.~+/=-]{8,})`, wordPart, func(m *match) verdict {
		if !strings.ContainsAny(m.text[m.from:m.to], "0123456789") {
			return noMatch
		}
		return hide
	}),
	within(at("cookie"), `cookie["']?\s{0,9}[=:]\s{0,9}(\S)`, wordPart, 8000, func(s string) string {
		return cookieName.ReplaceAllString(s, "${1}"+hidden)
	}),
	replace("sig= signature=", `(?i)([?&](?:sig|(?:x-amz-)?signature)=)[^&\s"']+`, "${1}"+hidden),
	// greedy up to the last '@' of the authority: a password may itself contain '@'
	hiding(addresses, `://[^/\s:@]*:([^/\s]+)@`, nil, nil),

	// well-known shapes
	replace("akia asia", `\b(AKIA|ASIA)[0-9A-Z]{16}\b`, "${1}****************"),
	replace("ala_", `\b(ala_)[\w-]{40,}`, "${1}"+hidden),
	replace("gh github_pat xox sk- sk_ glpat npm hf", `(?i)\b(gh[opsur]|github_pat|xox[abeoprs]|sk|glpat|npm|hf)[-_][A-Za-z0-9_-]{16,}`, "${1}-"+hidden),
	replace("aiza", `\b(AIza)[\w-]{30,}`, "${1}"+hidden),
	hiding(at("eyj"), `(?-i:eyJ)([\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?)`, wordOrDash, nil),
	replace(":", `(?i)(:\d{1,10}:)[0-9a-f]{32}:[0-9a-f]{32}\b`, "${1}"+hidden), // a line of a SAM dump
	replace(":$", `:\$[0-9a-z]{1,8}\$[\w./$,=+-]{10,}`, ":"+hidden),            // a line of /etc/shadow
}

// Text returns the text with every recognised secret replaced by "***".
func Text(s string) string {
	low := lower(s)
	for _, r := range rules {
		if out := r(s, low); out != s {
			s, low = out, lower(out)
		}
	}
	return s
}

// Stream masks the lines of one file or connection. A private key is often logged line by line: after its first line,
// whatever looks like key data is masked until its last line.
type Stream struct{ keyLines int }

// Line returns the next line with every recognised secret replaced by "***".
func (r *Stream) Line(s string) string {
	inside := r.keyLines > 0
	if inside {
		r.keyLines--
	}
	if strings.Contains(s, "PRIVATE KEY") {
		for _, edge := range keyEdge.FindAllStringSubmatch(s, -1) {
			if r.keyLines = 0; edge[1] == "BEGIN" {
				r.keyLines = 300
			}
		}
	}
	s = Text(s)
	if inside {
		s = keyData.ReplaceAllString(s, "${1}"+hidden+"${2}")
	}
	return s
}

// ---------------------------------------------------------------- where a match can begin

// spot is a place where a match can begin. Its pattern starts at "at": the finder has read what stands before that.
type spot struct{ begin, at int }

// A finder gets a text and the same text in lower case. It returns the spots in order.
type finder func(s, low string) []spot

// at: where one of the words stands.
func at(words string) finder {
	list := strings.Fields(words)
	return func(_, low string) (found []spot) {
		for _, w := range list {
			for i := 0; ; i += len(w) {
				n := strings.Index(low[i:], w)
				if n < 0 {
					break
				}
				i += n
				found = append(found, spot{i, i})
			}
		}
		if len(list) > 1 {
			inOrder(found)
		}
		return found
	}
}

// named: where the name of a secret stands. A match begins up to n characters of the given kind before it, if fits
// accepts them.
func named(n int, kind func(rune) bool, fits func(before string) bool) finder {
	return func(s, low string) (found []spot) {
		for i := range low {
			if isName(low[i:]) {
				if begin := back(s, i, n, kind); begin >= 0 && (fits == nil || fits(s[begin:i])) {
					found = append(found, spot{begin, i})
				}
			}
		}
		return found
	}
}

// partOfName: password, db_password
func partOfName(before string) bool {
	return before == "" || len(before) > 1 && strings.HasSuffix(before, "_")
}

// optionName: --password, --db-password
func optionName(before string) bool { return strings.HasPrefix(before, "-") }

func isName(low string) bool { // the same names as in the patterns
	switch low[0] {
	case 'p':
		return strings.HasPrefix(low, "pwd") || followed(low, "private") || strings.HasPrefix(low, "pass") &&
			(strings.HasPrefix(low[4:], "w") || strings.HasPrefix(low[4:], "phrase") || strings.HasPrefix(low[4:], "code"))
	case 's':
		return strings.HasPrefix(low, "secret") || followed(low, "signing") || followed(low, "shared")
	case 't':
		return strings.HasPrefix(low, "token")
	case 'k':
		return strings.HasPrefix(low, "keymaterial") || strings.HasPrefix(low, "key_material") || strings.HasPrefix(low, "key-material")
	case 'a':
		return followed(low, "api") || followed(low, "access") || followed(low, "account")
	case 'e':
		return followed(low, "encryption")
	case 'm':
		return followed(low, "master")
	}
	return false
}

func followed(low, w string) bool { // api_key, api-key, apikey
	rest, ok := strings.CutPrefix(low, w)
	if ok && rest != "" && (rest[0] == '_' || rest[0] == '-') {
		rest = rest[1:]
	}
	return ok && strings.HasPrefix(rest, "key")
}

// back goes back from i over characters of one kind and returns where they begin; -1 if there are more than n.
func back(s string, i, n int, kind func(rune) bool) int {
	for ; kind != nil && i > 0; n-- {
		r, size := utf8.DecodeLastRuneInString(s[:i])
		if !kind(r) {
			break
		}
		if n == 0 {
			return -1
		}
		i -= size
	}
	return i
}

// addresses: scheme://
func addresses(s, low string) (found []spot) {
	for _, p := range at("://")(s, low) {
		if begin := back(s, p.at, 21, schemePart); begin >= 0 && begin < p.at-1 && low[begin] >= 'a' && low[begin] <= 'z' {
			found = append(found, spot{begin, p.at})
		}
	}
	return found
}

// logons: domain/user:password@server, as psexec.py takes it. The pattern starts at the user.
func logons(s, low string) (found []spot) {
	for _, p := range at("@")(s, low) {
		user := back(s, p.at, 193, func(r rune) bool { return r != '/' && r != '@' && !unicode.IsSpace(r) })
		if user > 0 && s[user-1] == '/' {
			if begin := back(s, user-1, 64, namePart); begin >= 0 && begin < user-1 {
				found = append(found, spot{begin, user})
			}
		}
	}
	return found
}

// elements: <Password>, <x:DbPassword> and <pass>. The pattern starts at the name.
func elements(s, low string) (found []spot) {
	if !strings.Contains(low, "</") {
		return nil
	}
	add := func(name, letters int) {
		begin := back(s, name, letters, wordPart)
		if begin > 1 && s[begin-1] == ':' {
			if begin = back(s, begin-1, 20, wordPart); begin >= 0 && s[begin] == ':' {
				return
			}
		}
		if begin > 0 && s[begin-1] == '<' {
			found = append(found, spot{begin - 1, name})
		}
	}
	for _, p := range named(0, nil, nil)(s, low) {
		add(p.at, 40)
	}
	for _, p := range at("pass>")(s, low) {
		add(p.at, 0)
	}
	inOrder(found)
	return found
}

func inOrder(spots []spot) {
	slices.SortStableFunc(spots, func(a, b spot) int { return a.begin - b.begin })
}

// ---------------------------------------------------------------- what happens there

// value: the last group of the pattern is the first character of the value. not: what may not stand before the match.
func value(where finder, pattern string, not func(rune) bool, judge func(*match) verdict) rule {
	return replacing(where, pattern, not, func(m *match) (string, bool) {
		if !m.readValue() {
			return "", false
		}
		return m.judged(judge)
	})
}

// hiding: the last group of the pattern is the value.
func hiding(where finder, pattern string, not func(rune) bool, judge func(*match) verdict) rule {
	return replacing(where, pattern, not, func(m *match) (string, bool) { return m.judged(judge) })
}

func (m *match) judged(judge func(*match) verdict) (string, bool) {
	v := hide
	if judge != nil {
		v = judge(m)
	}
	if v == keep {
		return m.text[m.from:m.to], true
	}
	return hidden, v == hide
}

// within applies do to what starts with the last group: up to max characters of the same line, or the group itself (0).
// If do returns nothing, it was no match.
func within(where finder, pattern string, not func(rune) bool, max int, do func(string) string) rule {
	return replacing(where, pattern, not, func(m *match) (string, bool) {
		if max > 0 {
			m.end = min(len(m.text), m.start+max)
			if n := strings.IndexByte(m.text[m.start:m.end], '\n'); n >= 0 {
				m.end = m.start + n
			}
			m.to = m.end
		}
		out := do(m.text[m.start:m.end])
		return out, out != ""
	})
}

// program hides the value after an option of one of the programs. words: how their names begin.
func program(programs, opt, words string) rule {
	options := value(nil, opt+`(\S)`, notSpace, nil)
	return within(at(words), `(?:`+programs+`)(?:\.exe|\.py)?([\s"'])`, namePart, 2000, func(s string) string { return options(s, "") })
}

// replace is for the rest: a pattern that needs no code, and words of which one must be in the text.
func replace(words, pattern, with string) rule {
	re, list := regexp.MustCompile(pattern), strings.Fields(words)
	return func(s, low string) string {
		if slices.ContainsFunc(list, func(w string) bool { return strings.Contains(low, w) }) {
			return re.ReplaceAllString(s, with)
		}
		return s
	}
}

// replacing goes through the matches from left to right. do returns what stands in place of the value; false means that
// it was no match after all. Without a finder, the pattern is searched, and upper and lower case matter.
func replacing(where finder, pattern string, not func(rune) bool, do func(*match) (string, bool)) rule {
	if where != nil {
		pattern = `(?i)^(?:` + pattern + `)`
	}
	re := regexp.MustCompile(pattern)
	allowed := func(s string, i int) bool {
		r, _ := utf8.DecodeLastRuneInString(s[:i])
		return i == 0 || not == nil || !not(r)
	}
	return func(s, low string) string {
		var spots []spot
		if where != nil {
			spots = where(s, low)
		}
		var out strings.Builder
		done, next := 0, 0 // copied up to here; the next match begins here or later
		for where == nil && next < len(s) || len(spots) > 0 {
			p := spot{next, next}
			if where != nil {
				p, spots = spots[0], spots[1:]
				if p.begin < next || !allowed(s, p.begin) { // asked first: a pattern may read on to the end of the line
					continue
				}
			}
			g := re.FindStringSubmatchIndex(s[p.at:])
			if g == nil {
				if where == nil {
					break
				}
				continue
			}
			m := &match{text: s, begin: p.begin, groups: g}
			for k := range g {
				if g[k] >= 0 {
					g[k] += p.at
					if k%2 == 1 {
						m.last, m.start, m.end, m.from, m.to = k/2, g[k-1], g[k], g[k-1], g[k]
					}
				}
			}
			if where == nil {
				m.begin, next = g[0], g[0]+1
				if !allowed(s, m.begin) {
					continue
				}
			}
			if text, ok := do(m); ok {
				out.WriteString(s[done:m.from])
				out.WriteString(text)
				done, next = m.to, max(next, m.end)
			}
		}
		if done == 0 {
			return s
		}
		out.WriteString(s[done:])
		return out.String()
	}
}

// readValue reads the whole value: in quotes (also escaped ones, as in JSON inside JSON), or up to the next space or
// the next "&name=". It returns false if there is none.
func (m *match) readValue() bool {
	s, i := m.text, m.start
	for i < len(s) && i < m.start+4 && s[i] == '\\' {
		i++
	}
	if i < len(s) && (s[i] == '"' || s[i] == '\'') {
		quote, rest := s[m.start:i+1], s[i+1:min(len(s), i+2001+4)]
		if n := strings.Index(rest, quote); n >= 0 && !strings.Contains(rest[:n], "\n") {
			m.from, m.to, m.end = i+1, i+1+n, i+1+n+len(quote)
			return true
		}
	}
	m.end = m.start
	for m.end < len(s) {
		r, n := utf8.DecodeRuneInString(s[m.end:])
		if unicode.IsSpace(r) || r == '&' && nextName.MatchString(s[m.end:min(len(s), m.end+162)]) {
			break
		}
		m.end += n
	}
	m.from, m.to = m.start, m.end
	return m.end > m.start
}

// ---------------------------------------------------------------- what is no secret

func afterSign(m *match) verdict {
	whole, name, sign := m.text[m.start:m.end], strings.ToLower(m.group(1)), m.group(2)
	v := strings.Trim(whole, "\\\"'`.,;)]}")
	space := strings.HasSuffix(sign, " ") || strings.HasSuffix(sign, "\t")
	if nothing.MatchString(v) || space && !m.quoted() && ordinary(whole, stateWords) {
		return keep
	}
	before := m.text[:m.begin]
	last, _ := utf8.DecodeLastRuneInString(before)
	if name == "pwd" && folder.MatchString(v) && !(before != "" && wordPart(last)) {
		return keep // sudo logs the working directory as PWD=
	}
	// the file of that name, and messages of the program: "passwd: password changed", "pam_unix(passwd:chauthtok)"
	if name == "passwd" && (strings.HasSuffix(before, "/etc/") || passwdSays.MatchString(v)) {
		return keep
	}
	return hide
}

func afterSpace(m *match) verdict {
	v := m.text[m.start:m.end]
	if !m.quoted() && (ordinary(v, plainWords) || option.MatchString(v) || strings.IndexFunc(v, letterOrNumber) < 0 || cve.MatchString(v)) {
		return keep
	}
	return hide
}

func ordinary(v string, words map[string]bool) bool {
	if words[v] {
		return true
	}
	m := plainWord.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	w := strings.ToLower(m[1])
	if words[w] {
		return true
	}
	for _, part := range strings.FieldsFunc(w, func(r rune) bool { return r == '/' || r == '-' }) {
		if !words[part] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- secrets that need more than one step

func privateKey(s, _ string) string {
	if !strings.Contains(s, "PRIVATE KEY") {
		return s
	}
	var out strings.Builder
	done := 0
	for _, g := range keyEdge.FindAllStringSubmatchIndex(s, -1) {
		if g[0] < done || s[g[2]:g[3]] != "BEGIN" {
			continue
		}
		end := "-----END " + s[g[4]:g[5]] + "-----"
		out.WriteString(s[done:g[1]] + " " + hidden + " " + end)
		if n := strings.Index(s[g[1]:], end); n >= 0 {
			done = g[1] + n + len(end)
		} else {
			done = len(s)
		}
	}
	return out.String() + s[done:]
}

func secureString(args string) string {
	if cmdlet.MatchString(args) {
		return ""
	}
	return argument.ReplaceAllStringFunc(args, func(a string) string {
		if q := a[1:2]; q == `"` || q == "'" {
			return a[:1] + q + hidden + q
		}
		return a[:1] + hidden
	})
}

// netUse: net use [drive] \\server\share [password] [/user:name [password]]. What is not the rest is the password.
func netUse(args string) string {
	if !strings.Contains(args, `\\`) {
		return args
	}
	ended := false
	return word.ReplaceAllStringFunc(args, func(a string) string {
		ended = ended || chained.MatchString(a)
		if ended || shareArg.MatchString(a) {
			return a
		}
		return hidden
	})
}

// ---------------------------------------------------------------- characters and words

func letterOrNumber(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }
func wordPart(r rune) bool       { return r == '_' || letterOrNumber(r) }
func wordOrDash(r rune) bool     { return r == '-' || wordPart(r) }
func namePart(r rune) bool       { return r == '.' || wordOrDash(r) }
func addressPart(r rune) bool    { return r == ':' || r == '/' || namePart(r) }
func pathPart(r rune) bool       { return r == '/' || r == '\\' || namePart(r) }
func notSpace(r rune) bool       { return !unicode.IsSpace(r) }
func schemePart(r rune) bool     { return r == '+' || r == '.' || r == '-' || letterOrDigit(r) }
func letterOrDigit(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z'
}

// lower changes only English letters: every character stays at its place.
func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}
