# Vendor signing key

`vendor-PRIVATE.key` in this folder is the **Ed25519 private key** that signs ALA licences. The matching
public key is bundled in the product at `src/ala/data/license/vendor_pubkeys.json`.

**Keep the private key secret.**

- It is deliberately **outside `src/`**, so it is *not* in the wheel, the PyInstaller build, or the
  Docker image. A customer who has the binary has only the public key and cannot forge a licence.
- Do not commit it to a shared repository, and do not copy it into any build. `.gitignore` leaves out every
  `*.key` file and the `secrets/` folders of the Docker set-ups. Uploading files by hand, for example on a
  website, does not look at `.gitignore`: leave the key out yourself.
- Anyone who holds this key can mint licences for every build that trusts the matching public key.

## Rotating / using your own key

The key shipped here was generated during development. For production, make your own and replace the
bundled public key:

```
ala license keygen --out packaging/license           # writes vendor-private.key + vendor-public.pem
# then put the PEM from vendor-public.pem into src/ala/data/license/vendor_pubkeys.json
#   (keep the old entry too if existing licences must keep working - the file holds a list)
```

Issue a licence:

```
ala license issue --key packaging/license/vendor-private.key \
    --licensee "Acme SOC" --edition enterprise --days 365 --out acme.lic
```

To bind a licence to one machine, add its fingerprint (`ala license fingerprint` on that host) with
`--host-id <fingerprint>` (repeatable). Without `--host-id` the licence is a site licence that runs
anywhere.
