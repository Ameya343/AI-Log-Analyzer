# ala-fastpath

A fast parser and shipper for Linux `auth.log` and syslog lines. It turns lines into ECS events on
the sending host, so the ALA server skips its slowest step.

Lines it cannot reproduce exactly as ALA's own parser would are sent unparsed, and ALA parses them.
A differential test compares both parsers on the same input, so results do not depend on which one
ran.

## Build

Tested with Rust 1.99; older versions may work but have not been tried. On Linux also install the
OpenSSL headers (`libssl-dev` or `openssl-devel`).

```bash
cargo build --release        # target/release/ala-fastpath
cargo test --release
```

## Use

```bash
export ALA_TOKEN=ala_...      # or --token-file

# Follow a file, survive restarts and log rotation
ala-fastpath ship --url https://ala.example:8443 --file /var/log/auth.log \
    --follow --state /var/lib/ala/auth.state --redact

# Read the systemd journal
journalctl -f -o short | ala-fastpath ship --url https://ala.example:8443 --stdin --follow

# See what it makes of a file, without sending anything
ala-fastpath parse --redact < /var/log/auth.log
```

| Option | Meaning |
|---|---|
| `--from-start` | With `--follow` and no saved state, start at the beginning. The default is the end |
| `--batch N`, `--linger-ms N` | Lines per request (1000) and the longest wait before sending (1000 ms) |
| `--redact` | Mask passwords, tokens and keys before sending, by the same rules as ALA itself |
| `--ca-file PATH` | Trust a private CA |
| `--max-retries N` | Give up after N retries. By default it retries for ever with `--follow`, otherwise 8 times |
| `--dry-run` | Parse and count only |

Delivery is at least once: after a crash, the last batch may be sent again. ALA derives event IDs
from the content, so a repeated line does not create a second event.

## Speed

`ala-fastpath bench --lines 1000000` measures your machine. On the development laptop, one core
parsed 153,000 lines/s, against 18,400 lines/s for ALA's Python parser on the same lines. With
`--redact` a line takes about twice as long. This is parsing only: detection still runs on the server, and its limits in
[../../../README.md](../../../README.md#honest-limits) still apply.
