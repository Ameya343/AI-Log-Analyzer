# Licensing (making ALA hard to copy)

ALA uses a **signed, offline licence file**. This is the legitimate, privacy-preserving way to make the
software hard to copy: it never phones home, never contacts an activation server, and never sends
anything about the machine anywhere. A licence either verifies locally against a key baked into the
build, or it does not.

It is honest about what it can and cannot do. It does **not** stop someone from reading the code (ship
the compiled builds in [`packaging/`](../packaging/README.md) for that) and it is not anti-debugging or
obfuscation. What it does guarantee:

- A licence cannot be edited. Changing any field breaks the Ed25519 signature, so the build refuses it.
- A licence cannot be forged. It is signed by the vendor's **private** key, which never ships; only the
  **public** key is in the build.
- An unlicensed or tampered build **fails closed** - it drops to the limited *community* edition (or
  refuses to start, if you set `require_license`) and says why.

## How it works

```
vendor (you)                              customer install (the build)
------------                              -----------------------------
vendor-private.key  --sign-->  licence.lic  --verify-->  vendor_pubkeys.json (bundled, public only)
(kept offline)                 (JSON + Ed25519 signature)
```

A licence is a small JSON document:

```json
{
  "schema": 1,
  "license_id": "lic-...",
  "licensee": "Acme SOC",
  "edition": "enterprise",
  "issued": "2026-01-01T00:00:00Z",
  "expires": "2027-01-01T00:00:00Z",
  "features": ["core", "siem", "cloud", "scale_out", "llm", "pcap", "compliance_report", "multi_tenant"],
  "max_tenants": 0,
  "host_ids": [],
  "notes": "",
  "signature": "ed25519:<key-id>:<base64 signature>"
}
```

The signature covers the canonical JSON of every field except `signature` itself. Verification checks
the key id against the bundled/configured public keys, then verifies the bytes - a document that names
a trusted key id but was signed by another key still fails.

## Editions, features and limits

| Edition | Features | Tenants | Typical use |
|---|---|---|---|
| `community` (no licence) | core detection, pcap, compliance report | 1 | evaluation, single-org |
| `trial` | all | 3 | time-boxed evaluation |
| `enterprise` | all (or exactly what the licence grants) | unlimited (or the licence's `max_tenants`) | production |
| `oem` | all | unlimited | embedding |

A licence may grant fewer features than its edition's ceiling; unknown feature names are ignored.
Features gate enterprise capabilities only when enforcement is on - currently: SIEM deploy (`siem`),
cloud log connectors (`cloud`), and the organisation limit (`max_tenants`).

## Enforcement is opt-in per build

| Setting (`security:`) | Default | Effect |
|---|---|---|
| `license_enforcement` | `false` | `true` gates enterprise features + tenant limit on a valid licence |
| `require_license` | `false` | `true` refuses to start without a valid licence |
| `license_file` | `{data_dir}/license/license.lic` | where the installed licence lives |
| `license_keys` | `[]` | extra vendor public keys (PEM), beyond the bundled one |

Enforcement is **off** in source and test runs, so development is never blocked, and **on** in the
shipped builds (the installers lay down `packaging/common/ala.release.yaml`; the Windows installer has its own
copy, `packaging/windows/ala.yaml`, with the same licence settings). In `environment: dev`
enforcement is always skipped and the edition shows as `development`.

## Commands

Runtime side (on the machine running ALA):

```
ala license show                 # edition, features, limits, machine fingerprint, why a licence was refused
ala license fingerprint          # this machine's fingerprint (for host-bound licences)
ala license verify  path.lic     # check a licence without installing it
ala license install path.lic     # verify, then store it at {data_dir}/license/license.lic
```

Vendor side (wherever you keep the private key - see `packaging/license/README.md`):

```
ala license keygen --out vendor-keys
ala license issue --key vendor-keys/vendor-private.key --licensee "Acme SOC" \
    --edition enterprise --days 365 --out acme.lic
# optional: --max-tenants 10, --feature siem --feature cloud, --host-id <fingerprint> (repeatable), --days 0 (perpetual)
```

## The machine fingerprint (privacy)

`host_ids` binds a licence to one or more machines. The fingerprint is derived **locally** from the OS
family, the CPU architecture and a random per-install id kept in `{data_dir}/license/install_id`. It
contains no hardware serial and no MAC address, and computing it opens no network connection - it is
only ever compared against the `host_ids` inside a signed licence. A licence with an empty `host_ids`
is a site licence and runs on any machine.
