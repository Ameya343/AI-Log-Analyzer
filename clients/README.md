# ALA clients

ALA's server and web console are Python and JavaScript. These three programs run next to your log
sources and SIEMs. None of them is required: ALA also reads syslog, files and SIEM APIs itself.

| Client | Language | Use it for |
|---|---|---|
| [rust/ala-fastpath](rust/ala-fastpath/README.md) | Rust | Very high volumes of Linux auth/syslog lines. Parses on the sending host, about 8 times faster per core than the Python parser |
| [go/ala-agent](go/ala-agent/README.md) | Go | Every endpoint: one static binary that follows log files, receives local syslog, buffers on disk and reports that it is alive |
| [java/ala-sdk](java/ala-sdk/README.md) | Java | Java-based SIEM, SOAR and ticketing integrations: a typed API client and signature checks for webhooks and alerts |

All three use an API token. Give collectors a token with only the `ingest` role and an expiry:

```bash
ala token create --name web-01 --roles ingest --days 365
```

All three refuse plain `http://` except to the local machine, never follow redirects with the token,
and never print it.
