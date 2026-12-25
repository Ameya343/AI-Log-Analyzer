# ala-agent

A small endpoint agent. One static binary with no dependencies follows log files, receives syslog
from local programs and sends everything to ALA. If ALA is unreachable it keeps the data on disk and
delivers it later, in order. It also sends a heartbeat, so the console shows when an agent goes
silent.

## Build

Needs Go 1.23 or newer (tested with 1.27).

```bash
go build -trimpath -ldflags "-s -w" -o bin/ala-agent .
go test ./...
GOOS=linux GOARCH=arm64 go build -o bin/ala-agent-arm64 .    # cross-compile
```

## Configure

```json
{
  "url": "https://ala.example:8443",
  "token_file": "/etc/ala-agent/token",
  "ca_file": "/etc/ala-agent/ca.pem",
  "state_dir": "/var/lib/ala-agent",
  "redact": true,
  "files": [
    {"path": "/var/log/auth.log", "type": "syslog"},
    {"path": "/var/log/suricata/eve.json", "type": "suricata_eve"},
    {"path": "/var/log/app/*.log", "type": "syslog", "source": "app", "from_start": true}
  ],
  "syslog": {"udp": "127.0.0.1:5514", "tcp": "127.0.0.1:5514"}
}
```

| Field | Default | Meaning |
|---|---|---|
| `url` | required | `https://`, or `http://` to this machine only |
| `token_file` | `ALA_TOKEN` variable | Must be readable only by its owner (mode 0600) on Unix |
| `ca_file` | system CAs | Trust only this CA |
| `agent` | host name | The name shown in the console |
| `state_dir` | required | Read positions and undelivered data |
| `redact` | `false` | Mask passwords, tokens and keys before anything is written or sent, by the same rules as ALA itself |
| `batch_lines`, `batch_bytes`, `linger_ms` | 2000, 1 MB, 1000 | When a batch is sent |
| `heartbeat_s` | 60 | How often the agent reports in |
| `spool_max_mb` | 256 | Disk space for undelivered data. When it is full, the agent stops reading files instead of losing lines |
| `max_line_bytes` | 65536 | Longer lines are cut |

A misspelt field is an error, not silently ignored. Check a configuration before you roll it out:

```bash
ala-agent -config agent.json -check     # validates and prints it, without the token
ala-agent -config agent.json -once      # sends what is there and exits
```

**Syslog from other machines** needs `"allow_remote": true` and a list of senders in
`"allowed_peers": ["10.0.0.0/24"]`. Syslog has no authentication, so keep this list short.

| Exit code | Meaning |
|---|---|
| 0 | Finished or stopped normally |
| 1 | Runtime error |
| 2 | Bad options or configuration |
| 3 | `-once` could not deliver everything; it is kept for the next run |

Batches that ALA refuses as invalid are moved to `rejected/` in the spool (the newest 100 are kept),
so one bad batch cannot block the rest.

## Run as a service (systemd)

```ini
# /etc/systemd/system/ala-agent.service
[Unit]
Description=ALA endpoint agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/ala-agent -config /etc/ala-agent/agent.json -log-json
User=ala-agent
SupplementaryGroups=adm
StateDirectory=ala-agent
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
```

The agent does not need root. On Debian and Ubuntu the `adm` group can read `/var/log`. This unit has
not been tested on a live systemd host yet; run `systemd-analyze verify` on it first.
