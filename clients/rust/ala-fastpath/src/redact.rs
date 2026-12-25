//! Masks secrets (`--redact`) before a line is parsed or sent, so the parsed fields and event.original agree. These are
//! the rules of ALA's own filter, src/ala/security/redact.py, which explains them; tests/test_fastpath_diff.py compares
//! the results of both.
//!
//! The regex crate cannot look around. So a rule first finds the places where a match can begin, by its words; the
//! pattern has to match from there, and code checks what stands before it. clients/go/ala-agent/redact/redact.go is
//! built the same way.

use regex::{Regex, RegexSet};
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::LazyLock;

const HIDDEN: &str = "***";
const NAMES: &str = concat!(
    r"(?:pass(?:word|wd|phrase|code)|pwd|secret|token|key[_-]?material",
    r"|(?:api|access|account|private|secret|encryption|signing|shared|master)[_-]?key)"
);
const SCHEME: &str = r"(?:(?:bearer|basic|digest|token)\s+)?";
/// Inside `[ ]`: a letter, a digit or "_". Everything outside ASCII counts, because `\w` would build far bigger automata.
const LETTER: &str = r"0-9A-Za-z_\x{80}-\x{10FFFF}";

/// Ordinary words after "password", "token" or "secret": the same list as in redact.py.
const PLAIN_WORDS: &str = "
    a about abuse accepted access account accounts activity after age also always an and anomaly application are
    as at attack attacks attempt attempts audit auditing authentication authority authorization based be been
    before being below binding blank brute bruteforce bucket but by can cannot capture captured capturing change
    changed changes changing check checked checks claims class cleartext cmdlet complexity compromise
    compromised correct could count cracked cracker crackers cracking created creating creation credential
    credentials database deleted denied did disabled disclosure discovered discovery does don't dpapi due dump
    dumped dumper dumpers dumping during elevation empty enabled encrypted encryption endpoint entered entry
    error event events exchange expiration expired expires expiry exploitation exposed exposure extraction
    failed failure field fields file files filter filters for force forgery form found from generated generation
    grabber guess guessed guesses guessing had handling harvesting has hash hashed hashes hashing have history
    hygiene if impersonation in incorrect information inline input inside instead into invalid is issuance issue
    issued issuer it jacking known last leak leakage leaked leaks length lifetime like likely list lists lockout
    login logins logon management manager managers manipulation may memory mismatch missing misuse modification
    must near never new no not notification now obfuscation object of off old on one only or over page
    permission permitted phishing plaintext policies policy possible potential potentially prompt prompts
    properties property protected protection provided provider rather read reading recovery redemption reference
    refresh refreshed refused rejected relay replay replayed request requested requests required requirement
    requirements requires reset resets retrieval retrieved reuse reused revealed revocation revoked rotated
    rotation rule rules same scanner scanning scheme search security sent server service session set setting
    settings should sign sign-in signature signing sniffing so spray sprayed spraying sprays state stealer
    stealers stealing still stolen storage store stored stores strength strong stuffing successful successfully
    such support synchronization system than that the theft then there these this through to too typed under
    unknown until update updated updates usage use used user users uses using valid validation value values
    vault vaults verification verified verify via viewed vulnerability was weak were when where which while who
    will with within without would wrong";
/// "password: denied" in an error message; after "=" or in JSON even such a word may be the password itself.
const STATE_WORDS: &str = "
    cannot changed denied error expired failed failure incorrect invalid missing must no not ok permission
    required success too unchanged unknown updated wrong";

/// Tells whether a character is of one kind, for example whether it may be part of a name.
type Kind = fn(char) -> bool;
type Judge = fn(&Found) -> Act;
/// Gets a text and the same text in lower case; returns the spots in order.
type Finder = Box<dyn Fn(&str, &str) -> Vec<Spot> + Send + Sync>;
/// Gets a text and the same text in lower case; returns the new text if something was masked.
type Step = Box<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;

/// Works on a text only if one of its words is in it. The words are a pattern.
struct Rule {
    words: String,
    step: Step,
}

/// A place where a match can begin. Its pattern starts at `at`: the finder has read what stands before that.
#[derive(Clone, Copy)]
struct Spot {
    begin: usize,
    at: usize,
}

/// What a rule does with a match.
enum Act {
    Hide,
    Keep,
    /// The search goes on from the next character.
    NoMatch,
    /// This text stands in place of the value.
    Put(String),
}
use Act::{Hide, Keep, NoMatch, Put};

/// One place that a pattern found. Its value is the last group that took part.
struct Found<'t> {
    text: &'t str,
    groups: Vec<Option<(usize, usize)>>,
    begin: usize, // of the match
    last: usize,  // number of the group that is the value
    start: usize, // the value with its quotes
    end: usize,
    from: usize, // and without them
    to: usize,
}

fn rx(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid pattern")
}

macro_rules! patterns {
    ($($name:ident = $pattern:expr;)*) => { $(static $name: LazyLock<Regex> = LazyLock::new(|| rx($pattern));)* };
}
patterns! {
    NOTHING = r"(?i)^(?:|yes|no|true|false|null|none|nil|n/a|undefined|-+|\*+|%%[0-9]+|\[?<?redacted>?\]?)$";
    PLAIN_WORD = r#"^\(?([A-Za-z]+(?:[/'-][A-Za-z]+)*)[.,;:)?"']{0,3}$"#;
    OPTION = r"^(?:--?|/)[A-Za-z][A-Za-z-]{0,20}(?:[:=].*)?$";
    CVE = r"(?i)^\(?CVE-[0-9]";
    FOLDER = r"^(?:[/~]|[A-Za-z]:[\\/])";
    PASSWD_SAYS = r"(?i)^(?:chauthtok|(?:password|all|authentication)$)";
    COUNT = r"^[0-9]{1,4}\b";
    COMMAND = r"(?i)^\([a-z]+-[a-z]+";
    NEXT_NAME = &format!("^&[{LETTER}.-]{{1,40}}=");
    KEY_EDGE = r"-----(BEGIN|END) ([A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?)-----";
    KEY_DATA = r"(^|\s)[A-Za-z0-9+/]{20,}={0,2}(\s*)$";
    CMDLET = r"(?i)^\s+Cmdlet";
    ARGUMENT = r#"(\s)("[^"\n]*"|'[^'\n]*'|[^\s"'-][^\s)]*)"#;
    WORD = r#""[^"\n]*"|'[^'\n]*'|\S+"#;
    CHAINED = r"^(?:&&?|\|\|?|;|[0-9]?>.*|<.*)$";
    SHARE_ARG = r#"^(?:/|"/|["']?\\\\|(?:[A-Za-z]:|\*|\\?")$)"#;
    COOKIE_NAME = &format!(r#"(?i)((?:sess|sid|auth|token|jwt|remember|csrf|xsrf)[{LETTER}.-]*=)[^;\s"']+"#);
}

const NAME_WORDS: &str = "pass|pwd|secret|token|key";

/// Applied from top to bottom.
static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        Rule { words: "private key".into(), step: Box::new(|s, _| private_key(s)) },
        // commands: before the names below, which would take the bracket or the first option for the password
        at(
            "convertto-securestring",
            within(r#"ConvertTo-SecureString((?:\s+(?:"[^"\n]*"|'[^'\n]*'|[^\s"')|]+)){1,8})"#, 0, secure_string),
        ),
        at(
            "networkcredential|pscredential",
            hiding(
                concat!(
                    r#"(?:Network|PS)Credential["']?\s?\(\s?(?:"[^"\n]*"|'[^'\n]*'|[^\s,()"']+)\s?,\s?"#,
                    r#"(?:"([^"\n]*)"|'([^'\n]*)'|([^\s,()"']+))"#
                ),
                hide,
            ),
        ),
        at("defaultpassword", value(r"DefaultPassword[^\n]{0,60}?(?:(?:/d|Details:)\s+(\S)|REG_SZ\s+([^\s/]))", hide)),
        at("net", within(r"net1?(?:\.exe)?\s+use(\s)", 1000, net_use).not_after(name_part)),
        at("net", value(r"net1?(?:\.exe)?\s+user\s+\S+\s+([^\s/*&|<>])", net_user).not_after(name_part)),
        at(
            "echo",
            hiding(r#"echo\s+(?:-n\s+)?(?:"([^"'\n]*)"|'([^"'\n]*)'|(\S+))\s*\|\s*(?:/\S*/)?sudo\s[^\n|]*-S"#, hide).not_after(name_part),
        ),
        at(
            "-hashes|/rc4:|/ntlm:|/aes128:|/aes256:|/krbtgt:|/ticket:|/credpassword:",
            value(r"(?:-hashes\s+|/[0-9a-z]+:)(\S)", hide).not_after(not_space),
        ),
        rule("@", logons, hiding(&format!(r"[{LETTER}.$-]+:([^\s@/]+)@"), logon).not_after(address_part)),
        at("curl", within(r#"curl(?:\.exe)?([\s"'])"#, 2000, curl).not_after(name_part)),
        program(
            "psexec|paexec|smbexec|wmiexec|crackmapexec|cme|netexec|nxc|evil-winrm|hydra|medusa|ncrack|rdesktop|sshpass|mongo|az|docker|podman",
            concat!(
                "psexec(?:64)?|paexec|smbexec|wmiexec|crackmapexec|cme|netexec|nxc|evil-winrm|hydra|medusa|ncrack|rdesktop|sshpass",
                r"|mongo(?:sh|dump|restore|export|import)?|(?:az|docker|podman)\s+login"
            ),
            r"-p\s*",
        ),
        program("mysql|mariadb", "mysql(?:dump|admin|import|show)?|mariadb(?:-dump|-admin)?", "-p"), // "-p" alone: it will ask
        program("sqlcmd|osql|isql|bcp|zip|unzip", "sqlcmd|osql|isql|bcp|zip|unzip", r"-P\s*"),
        program("7z|rar|unrar|winrar", "7z[ar]?|(?:un|win)?rar", "-(?:hp|p)"),
        program("redis-cli", "redis-cli", r"-a\s+"),
        program("plink|pscp|psftp|putty|kitty", "plink|pscp|psftp|putty|kitty", r"-pw\s+"),
        program("schtasks", "schtasks", r"/(?i:rp|p)\s+"),
        program("xfreerdp|wfreerdp|sdl-freerdp", "(?:[xw]|sdl-)freerdp3?", "/p:"),
        program("openssl", "openssl", r"-[kK]\s+"),
        program("ldap", "ldap(?:search|add|modify|delete|passwd|whoami|compare)", r"-w\s+"),
        program(
            "smbclient|rpcclient|smbmap|smbget|net",
            "smbclient|rpcclient|smbmap|smbget|net",
            r#"(?:-U\s*|--user(?:\s+|=))["']?[^\s%"']+%"#,
        ),
        // names: name=value, name: value, "name": "value". A word before the token itself ("Bearer") stays
        rule(
            NAME_WORDS,
            |_, low| names_in(low).map(|i| Spot { begin: i, at: i }).collect(),
            value(&format!(r#"({NAMES})(?:\\{{0,4}}["'])?(\s*[=:]\s*){SCHEME}(\S)"#), after_sign),
        ),
        at("pass", value(r#"(pass)(?:\\{0,4}["'])?(\s?[=:]\s?)(\S)"#, after_pass).not_after(letter_or_digit)),
        // --name value; a PowerShell option may be followed by another command in brackets, which has its own rule above
        rule(NAME_WORDS, options, value(&format!(r"{NAMES}\s+{SCHEME}(\S)"), after_option)),
        rule(NAME_WORDS, parts, value(&format!(r"{NAMES}(?:\s+(?:for|of)\s+\S{{1,80}})?\s+(?:is|was)\s+(\S)"), after_space).not_after(path_part)),
        rule(NAME_WORDS, parts, value(&format!(r"{NAMES}\s+{SCHEME}(\S)"), after_space).not_after(path_part)),
        rule("</", elements, hiding(&format!(r"(?:{NAMES}|pass)>([^<\n]+)</"), hide)),
        // requests and addresses
        at("authorization", value(r#"authorization["']?\s{0,9}[=:]\s{0,9}["']?(?:basic|bearer|digest|negotiate|ntlm)\s+(\S)"#, hide)),
        at("bearer", hiding(&format!(r"bearer\s+([{LETTER}.~+/=-]{{8,}})"), bearer).not_after(word_part)),
        at("cookie", within(r#"cookie["']?\s{0,9}[=:]\s{0,9}(\S)"#, 8000, cookies).not_after(word_part)),
        replace("sig=|signature=", r#"(?i)([?&](?:sig|(?:x-amz-)?signature)=)[^&\s"']+"#, "${1}***"),
        // greedy up to the last '@' of the authority: a password may itself contain '@'
        rule("://", addresses, hiding(r"://[^/\s:@]*:([^/\s]+)@", hide)),
        // well-known shapes
        replace("akia|asia", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "${1}****************"),
        replace("ala_", r"\b(ala_)[0-9A-Za-z_-]{40,}", "${1}***"),
        replace(
            "gh[opsur][-_]|github_pat|xox|sk[-_]|glpat|npm[-_]|hf[-_]",
            r"(?i)\b(gh[opsur]|github_pat|xox[abeoprs]|sk|glpat|npm|hf)[-_][A-Za-z0-9_-]{16,}",
            "${1}-***",
        ),
        replace("aiza", r"\b(AIza)[0-9A-Za-z_-]{30,}", "${1}***"),
        at("eyj", hiding(r"(?-i:eyJ)([0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}(?:\.[0-9A-Za-z_-]*)?)", hide).not_after(word_or_dash)),
        replace(":[0-9]{1,10}:[0-9a-f]{32}:", r"(?i)(:[0-9]{1,10}:)[0-9a-f]{32}:[0-9a-f]{32}\b", "${1}***"), // a line of a SAM dump
        replace(r":\$", r":\$[0-9a-z]{1,8}\$[0-9A-Za-z_./$,=+-]{10,}", ":***"),                            // a line of /etc/shadow
    ]
});

/// One search tells which rules have work to do.
static WORDS_OF_RULES: LazyLock<RegexSet> =
    LazyLock::new(|| RegexSet::new(RULES.iter().map(|r| format!("(?i-u:{})", r.words))).expect("valid patterns"));

/// The text with every recognised secret replaced by "***".
pub fn redact(line: &str) -> Cow<'_, str> {
    let mut found = WORDS_OF_RULES.matches(line);
    if !found.matched_any() {
        return Cow::Borrowed(line);
    }
    let mut out = Cow::Borrowed(line);
    let mut low = line.to_ascii_lowercase(); // every character stays at its place
    for (i, rule) in RULES.iter().enumerate() {
        if !found.matched(i) {
            continue;
        }
        if let Some(new) = (rule.step)(&out, &low) {
            low = new.to_ascii_lowercase();
            found = WORDS_OF_RULES.matches(&new);
            out = Cow::Owned(new);
        }
    }
    out
}

/// Masks the lines of one input. A private key is often logged line by line: after its first line, whatever looks like
/// key data is masked until its last line.
#[derive(Default)]
pub struct Redactor {
    key_lines: u32,
}

impl Redactor {
    pub fn line<'l>(&mut self, line: &'l str) -> Cow<'l, str> {
        let inside = self.key_lines > 0;
        self.key_lines = self.key_lines.saturating_sub(1);
        if line.contains("PRIVATE KEY") {
            if let Some(edge) = KEY_EDGE.captures_iter(line).last() {
                self.key_lines = if &edge[1] == "BEGIN" { 300 } else { 0 };
            }
        }
        let out = redact(line);
        if inside && KEY_DATA.is_match(&out) {
            return Cow::Owned(KEY_DATA.replace_all(&out, "${1}***${2}").into_owned());
        }
        out
    }
}

// ---------------------------------------------------------------- where a match can begin

/// A rule whose matches begin with one of the words.
fn at(words: &'static str, m: Matcher) -> Rule {
    let list: Vec<&str> = words.split('|').collect();
    rule(
        words,
        move |_, low| {
            let mut found: Vec<Spot> = list.iter().flat_map(|w| low.match_indices(w).map(|(i, _)| Spot { begin: i, at: i })).collect();
            in_order(&mut found);
            found
        },
        m,
    )
}

fn rule(words: &str, find: impl Fn(&str, &str) -> Vec<Spot> + Send + Sync + 'static, m: Matcher) -> Rule {
    Rule { words: words.into(), step: m.step(Some(Box::new(find))) }
}

fn in_order(spots: &mut [Spot]) {
    spots.sort_by_key(|p| p.begin); // stable
}

/// Where the names of secrets stand.
fn names_in(low: &str) -> impl Iterator<Item = usize> + '_ {
    let b = low.as_bytes();
    (0..b.len()).filter(move |&i| matches!(b[i], b'p' | b's' | b't' | b'k' | b'a' | b'e' | b'm') && is_name(&b[i..]))
}

/// The same names as in the patterns.
fn is_name(low: &[u8]) -> bool {
    let key_after = |w: &str| {
        low.strip_prefix(w.as_bytes()).is_some_and(|rest| rest.strip_prefix(b"_").or(rest.strip_prefix(b"-")).unwrap_or(rest).starts_with(b"key"))
    };
    let any = |list: &[&str]| list.iter().any(|w| low.starts_with(w.as_bytes()));
    match low[0] {
        b'p' => any(&["passw", "passphrase", "passcode", "pwd"]) || key_after("private"),
        b's' => any(&["secret"]) || key_after("signing") || key_after("shared"),
        b't' => any(&["token"]),
        b'k' => any(&["keymaterial", "key_material", "key-material"]),
        b'a' => key_after("api") || key_after("access") || key_after("account"),
        b'e' => key_after("encryption"),
        _ => key_after("master"),
    }
}

/// Goes back from i over characters of one kind and returns where they begin, if there are at most n.
fn back(s: &str, i: usize, n: usize, kind: Kind) -> Option<usize> {
    let mut start = i;
    for (count, (k, c)) in s[..i].char_indices().rev().enumerate() {
        if !kind(c) {
            break;
        }
        if count == n {
            return None;
        }
        start = k;
    }
    Some(start)
}

/// --name: the match begins at the dash.
fn options(s: &str, low: &str) -> Vec<Spot> {
    let spots = names_in(low).filter_map(|at| back(s, at, 42, word_or_dash).map(|begin| Spot { begin, at }));
    spots.filter(|p| s[p.begin..p.at].starts_with('-')).collect()
}

/// password, db_password
fn parts(s: &str, low: &str) -> Vec<Spot> {
    let spots = names_in(low).filter_map(|at| back(s, at, 41, word_part).map(|begin| Spot { begin, at }));
    spots.filter(|p| p.begin == p.at || p.at - p.begin > 1 && s[..p.at].ends_with('_')).collect()
}

/// scheme://
fn addresses(s: &str, low: &str) -> Vec<Spot> {
    let spots = low.match_indices("://").filter_map(|(at, _)| back(s, at, 21, scheme_part).map(|begin| Spot { begin, at }));
    spots.filter(|p| p.at - p.begin > 1 && low.as_bytes()[p.begin].is_ascii_lowercase()).collect()
}

/// domain/user:password@server, as psexec.py takes it. The pattern starts at the user.
fn logons(s: &str, low: &str) -> Vec<Spot> {
    let spots = low.match_indices('@').filter_map(|(i, _)| {
        let at = back(s, i, 193, |c| c != '/' && c != '@' && !c.is_whitespace())?;
        let slash = at.checked_sub(1).filter(|&k| s.as_bytes()[k] == b'/')?;
        back(s, slash, 64, name_part).filter(|&begin| begin < slash).map(|begin| Spot { begin, at })
    });
    spots.collect()
}

/// `<Password>`, `<x:DbPassword>` and `<pass>`. The pattern starts at the name.
fn elements(s: &str, low: &str) -> Vec<Spot> {
    let b = s.as_bytes();
    let spot = |at: usize, letters: usize| {
        let mut begin = back(s, at, letters, word_part)?;
        if begin > 1 && b[begin - 1] == b':' {
            let colon = begin - 1;
            begin = back(s, colon, 20, word_part).filter(|&k| k < colon)?;
        }
        (begin > 0 && b[begin - 1] == b'<').then(|| Spot { begin: begin - 1, at })
    };
    let mut found: Vec<Spot> = names_in(low).filter_map(|i| spot(i, 40)).collect();
    found.extend(low.match_indices("pass>").filter_map(|(i, _)| spot(i, 0)));
    in_order(&mut found);
    found
}

// ---------------------------------------------------------------- what happens there

/// Finds matches of a pattern and says what to do with each.
struct Matcher {
    pattern: String,
    not_after: Option<Kind>,
    act: Box<dyn Fn(&mut Found) -> Act + Send + Sync>,
}

fn matcher(pattern: &str, act: impl Fn(&mut Found) -> Act + Send + Sync + 'static) -> Matcher {
    Matcher { pattern: pattern.into(), not_after: None, act: Box::new(act) }
}

/// The last group of the pattern is the first character of the value.
fn value(pattern: &str, judge: Judge) -> Matcher {
    matcher(pattern, move |m| if m.read_value() { judge(m) } else { NoMatch })
}

/// The last group of the pattern is the value.
fn hiding(pattern: &str, judge: Judge) -> Matcher {
    matcher(pattern, move |m| judge(m))
}

/// Applies act to what starts with the last group: up to max characters of the same line, or the group itself (0).
fn within(pattern: &str, max: usize, act: impl Fn(&str) -> Act + Send + Sync + 'static) -> Matcher {
    matcher(pattern, move |m| {
        if max > 0 {
            m.end = cut(m.text, m.start + max);
            m.end = m.text[m.start..m.end].find('\n').map_or(m.end, |n| m.start + n);
            m.to = m.end;
        }
        act(&m.text[m.start..m.end])
    })
}

/// Hides the value after an option of one of the programs. words: how their names begin.
fn program(words: &'static str, programs: &str, option: &str) -> Rule {
    let option = value(&format!(r"{option}(\S)"), hide).not_after(not_space).step(None);
    at(words, within(&format!(r#"(?:{programs})(?:\.exe|\.py)?([\s"'])"#), 2000, move |s| option(s, "").map_or(Keep, Put)).not_after(name_part))
}

/// For the rest: a pattern that needs no code.
fn replace(words: &str, pattern: &str, with: &'static str) -> Rule {
    let re = rx(pattern);
    let step = move |s: &str, _: &str| match re.replace_all(s, with) {
        Cow::Owned(new) => Some(new),
        Cow::Borrowed(_) => None,
    };
    Rule { words: words.into(), step: Box::new(step) }
}

impl Matcher {
    /// What may not stand before a match.
    fn not_after(mut self, kind: Kind) -> Self {
        self.not_after = Some(kind);
        self
    }

    /// Goes through the matches from left to right. Without a finder, the pattern is searched, and upper and lower case
    /// matter.
    fn step(self, find: Option<Finder>) -> Step {
        let re = if find.is_some() { rx(&format!("(?i)^(?:{})", self.pattern)) } else { rx(&self.pattern) };
        let allowed = move |s: &str, i: usize| !self.not_after.is_some_and(|not| s[..i].chars().next_back().is_some_and(not));
        Box::new(move |s, low| {
            let mut out = String::new();
            let (mut done, mut next) = (0, 0); // copied up to here; the next match begins here or later
            let mut spots = find.as_ref().map(|f| f(s, low).into_iter());
            loop {
                let spot = match &mut spots {
                    None => Spot { begin: next, at: next },
                    // asked first whether it may stand there: a pattern may read on to the end of the line
                    Some(list) => match list.find(|p| p.begin >= next && allowed(s, p.begin)) {
                        Some(p) => p,
                        None => break,
                    },
                };
                let Some(caps) = re.captures(&s[spot.at..]) else {
                    if spots.is_none() {
                        break;
                    }
                    continue;
                };
                let groups: Vec<_> = caps.iter().map(|g| g.map(|g| (g.start() + spot.at, g.end() + spot.at))).collect();
                let last = groups.iter().rposition(Option::is_some).unwrap_or(0);
                let (start, end) = groups[last].unwrap_or((spot.at, spot.at));
                let mut begin = spot.begin;
                if spots.is_none() {
                    begin += caps.get_match().start();
                    next = begin + s[begin..].chars().next().map_or(1, char::len_utf8);
                    if !allowed(s, begin) {
                        continue;
                    }
                }
                let mut m = Found { text: s, groups, begin, last, start, end, from: start, to: end };
                let text = match (self.act)(&mut m) {
                    NoMatch => continue,
                    Keep => None,
                    Hide => Some(HIDDEN.to_string()),
                    Put(text) => Some(text),
                };
                next = next.max(m.end);
                if let Some(text) = text {
                    out.push_str(&s[done..m.from]);
                    out.push_str(&text);
                    done = m.to;
                }
            }
            if done == 0 {
                return None;
            }
            out.push_str(&s[done..]);
            Some(out)
        })
    }
}

impl Found<'_> {
    fn group(&self, n: usize) -> &str {
        self.groups[n].map_or("", |(a, b)| &self.text[a..b])
    }

    fn quoted(&self) -> bool {
        self.start < self.from
    }

    /// Reads the whole value: in quotes (also escaped ones, as in JSON inside JSON), or up to the next space or the next
    /// "&name=". Returns false if there is none.
    fn read_value(&mut self) -> bool {
        let (s, b) = (self.text, self.text.as_bytes());
        let mut i = self.start;
        while i < b.len() && i < self.start + 4 && b[i] == b'\\' {
            i += 1;
        }
        if i < b.len() && matches!(b[i], b'"' | b'\'') {
            let (quote, rest) = (&s[self.start..=i], &s[i + 1..cut(s, i + 1 + 2005)]);
            if let Some(n) = rest.find(quote).filter(|&n| !rest[..n].contains('\n')) {
                (self.from, self.to, self.end) = (i + 1, i + 1 + n, i + 1 + n + quote.len());
                return true;
            }
        }
        let rest = &s[self.start..];
        let stop = |(k, c): &(usize, char)| c.is_whitespace() || *c == '&' && NEXT_NAME.is_match(&rest[*k..cut(rest, k + 162)]);
        self.end = self.start + rest.char_indices().find(stop).map_or(rest.len(), |(k, _)| k);
        (self.from, self.to) = (self.start, self.end);
        self.end > self.start
    }
}

/// The place n, or the start of the character that it is in.
fn cut(s: &str, n: usize) -> usize {
    (0..=n.min(s.len())).rev().find(|&i| s.is_char_boundary(i)).unwrap_or(0)
}

// ---------------------------------------------------------------- what is a secret, and what is not

fn hide(_: &Found) -> Act {
    Hide
}

fn after_sign(m: &Found) -> Act {
    let (whole, name, sign) = (&m.text[m.start..m.end], m.group(1).to_ascii_lowercase(), m.group(2));
    let v = whole.trim_matches(|c| "\\\"'`.,;)]}".contains(c));
    if NOTHING.is_match(v) || sign.ends_with([' ', '\t']) && !m.quoted() && ordinary(whole, &STATES) {
        return Keep;
    }
    let before = &m.text[..m.begin];
    if name == "pwd" && FOLDER.is_match(v) && !before.chars().next_back().is_some_and(word_part) {
        return Keep; // sudo logs the working directory as PWD=
    }
    // the file of that name, and messages of the program: "passwd: password changed", "pam_unix(passwd:chauthtok)"
    if name == "passwd" && (before.ends_with("/etc/") || PASSWD_SAYS.is_match(v)) {
        return Keep;
    }
    Hide
}

fn after_pass(m: &Found) -> Act {
    if COUNT.is_match(&m.text[m.start..]) { NoMatch } else { after_sign(m) } // "11 pass: 11 fail: 1"
}

fn after_option(m: &Found) -> Act {
    if COMMAND.is_match(&m.text[m.start..]) { NoMatch } else { Hide }
}

fn after_space(m: &Found) -> Act {
    let v = &m.text[m.start..m.end];
    if !m.quoted() && (ordinary(v, &WORDS) || OPTION.is_match(v) || !v.contains(char::is_alphanumeric) || CVE.is_match(v)) {
        return Keep;
    }
    Hide
}

fn net_user(m: &Found) -> Act {
    let rest = &m.text.as_bytes()[m.start..];
    if rest[0].is_ascii_digit() && rest.get(1) == Some(&b'>') { NoMatch } else { Hide } // net user bob 2>&1
}

fn logon(m: &Found) -> Act {
    if m.text[m.end..].starts_with("@sha256:") { NoMatch } else { Hide } // a container image
}

fn bearer(m: &Found) -> Act {
    if m.text[m.from..m.to].contains(|c: char| c.is_ascii_digit()) { Hide } else { NoMatch }
}

static WORDS: LazyLock<HashSet<&str>> = LazyLock::new(|| PLAIN_WORDS.split_whitespace().collect());
static STATES: LazyLock<HashSet<&str>> = LazyLock::new(|| STATE_WORDS.split_whitespace().collect());

fn ordinary(v: &str, words: &HashSet<&str>) -> bool {
    if words.contains(v) {
        return true;
    }
    let Some(caps) = PLAIN_WORD.captures(v) else { return false };
    let w = caps[1].to_ascii_lowercase();
    words.contains(w.as_str()) || w.split(['/', '-']).all(|part| words.contains(part))
}

// ---------------------------------------------------------------- secrets that need more than one step

fn private_key(s: &str) -> Option<String> {
    let (mut out, mut rest) = (String::new(), s);
    while let Some(edge) = KEY_EDGE.captures_iter(rest).find(|edge| &edge[1] == "BEGIN") {
        let start = edge.get_match().end();
        let end = format!("-----END {}-----", &edge[2]);
        out.push_str(&format!("{} {HIDDEN} {end}", &rest[..start]));
        rest = rest[start..].find(&end).map_or("", |n| &rest[start + n + end.len()..]);
    }
    if out.is_empty() {
        return None;
    }
    out.push_str(rest);
    Some(out)
}

fn curl(args: &str) -> Act {
    static USER: LazyLock<Step> = LazyLock::new(|| {
        let user = r#"(?:"([^\s:"']*):([^"\n]+)|'([^\s:"']*):([^'\n]+)|([^\s:"']*):(\S+))"#;
        let judge: Judge = |m| if matches!(m.group(m.last - 1), "http" | "https") { NoMatch } else { Hide }; // the address of a proxy
        hiding(&format!(r"(?:-[uU]\s*|--(?:proxy-)?user(?:\s+|=)){user}"), judge).not_after(not_space).step(None)
    });
    USER(args, "").map_or(Keep, Put)
}

fn cookies(line: &str) -> Act {
    Put(COOKIE_NAME.replace_all(line, "${1}***").into_owned())
}

fn secure_string(args: &str) -> Act {
    if CMDLET.is_match(args) {
        return NoMatch;
    }
    let hidden = ARGUMENT.replace_all(args, |c: &regex::Captures| match c[2].chars().next() {
        Some(q @ ('"' | '\'')) => format!("{}{q}{HIDDEN}{q}", &c[1]),
        _ => format!("{}{HIDDEN}", &c[1]),
    });
    Put(hidden.into_owned())
}

/// `net use [drive] \\server\share [password] [/user:name [password]]`: what is not the rest is the password.
fn net_use(args: &str) -> Act {
    if !args.contains(r"\\") {
        return Keep;
    }
    let mut ended = false;
    let hidden = WORD.replace_all(args, |c: &regex::Captures| {
        ended = ended || CHAINED.is_match(&c[0]);
        if ended || SHARE_ARG.is_match(&c[0]) { c[0].to_string() } else { HIDDEN.to_string() }
    });
    Put(hidden.into_owned())
}

// ---------------------------------------------------------------- kinds of characters

fn word_part(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}
fn word_or_dash(c: char) -> bool {
    c == '-' || word_part(c)
}
fn name_part(c: char) -> bool {
    c == '.' || word_or_dash(c)
}
fn address_part(c: char) -> bool {
    matches!(c, ':' | '/') || name_part(c)
}
fn path_part(c: char) -> bool {
    matches!(c, '/' | '\\') || name_part(c)
}
fn scheme_part(c: char) -> bool {
    matches!(c, '+' | '.' | '-') || c.is_ascii_alphanumeric()
}
fn letter_or_digit(c: char) -> bool {
    c.is_ascii_alphanumeric()
}
fn not_space(c: char) -> bool {
    !c.is_whitespace()
}

#[cfg(test)]
mod tests {
    use super::*;

    // only a sample: tests/test_fastpath_diff.py compares many more lines with ALA's own filter
    #[test]
    fn masks_secrets_and_leaves_the_rest() {
        let token = format!("sent ala_{} to bob", "x7".repeat(22));
        for (line, want) in [
            ("login password=hunter2 ok", "login password=*** ok"),
            ("curl -H 'Authorization: Bearer abc.def1'", "curl -H 'Authorization: Bearer ***"),
            ("key AKIAABCDEFGHIJKLMNOP used", "key AKIA**************** used"),
            (r"psexec \\srv -u bob -p Zebra7 cmd.exe", r"psexec \\srv -u bob -p *** cmd.exe"),
            (r#"net use z: \\srv\share "Zebra 7" /user:corp\bob"#, r"net use z: \\srv\share *** /user:corp\bob"),
            ("curl -u 'bob:Zebra7' https://example.com", "curl -u 'bob:***' https://example.com"),
            (r#"{"password":"Zebra 7","log":"{\"token\":\"Zebra7\"}"}"#, r#"{"password":"***","log":"{\"token\":\"***\"}"}"#),
            ("postgresql://bob:Ze@bra7@db/x", "postgresql://bob:***@db/x"),
            ("Schl\u{fc}ssel_Secret=Zebra7 PGPASSWORD=Zebra7 psql", "Schl\u{fc}ssel_Secret=*** PGPASSWORD=*** psql"),
            (&token, "sent ala_*** to bob"),
        ] {
            assert_eq!(redact(line), want);
        }
        for line in [
            "sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/id",
            "Failed password for root from 203.0.113.9 port 22 ssh2",
            "passwd: password changed for bob",
            "cat: /etc/passwd: Permission denied",
            "Password spray from one address, then token theft",
        ] {
            assert!(matches!(redact(line), Cow::Borrowed(same) if same == line), "{line}");
        }
    }

    #[test]
    fn masks_a_private_key_that_is_logged_line_by_line() {
        let key = "MIIEowIBAAKCAQEAzebraKite0123456789abcdefghijklmnopqrstuvwxyzABCD";
        let (digest, data) = (format!("digest {key}"), format!("cron[1]: {key}"));
        let mut r = Redactor::default();
        for (line, want) in [
            (digest.as_str(), digest.as_str()),
            ("cron[1]: -----BEGIN RSA PRIVATE KEY-----", "cron[1]: -----BEGIN RSA PRIVATE KEY----- *** -----END RSA PRIVATE KEY-----"),
            (&data, "cron[1]: ***"),
            ("sshd[2]: Accepted publickey for bob from 10.0.0.5", "sshd[2]: Accepted publickey for bob from 10.0.0.5"),
            (&data, "cron[1]: ***"),
            ("cron[1]: -----END RSA PRIVATE KEY-----", "cron[1]: -----END RSA PRIVATE KEY-----"),
            (&digest, &digest),
        ] {
            assert_eq!(r.line(line), want);
        }
    }
}
