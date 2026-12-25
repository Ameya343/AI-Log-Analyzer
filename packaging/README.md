# Packaging ALA

Build standalone installers that need no Python on the target computer. Each OS has its own folder; all of them
drive the one shared PyInstaller spec (`pyi/ala.spec`) and the release config (`common/ala.release.yaml`). The Windows
installer has its own copy of that config, `windows/ala.yaml`; see below.

| Target | Build command | Produces | Needs |
|---|---|---|---|
| Windows | `powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1` | `dist\ala\ala.exe`, `dist\ALA-Setup-<ver>.exe` | Python 3.11+, [Inno Setup](https://jrsoftware.org/isinfo.php) for the installer |
| macOS | `packaging/macos/build.sh` | `dist/ALA.app`, `dist/ALA-<ver>.dmg` | macOS 11+, Python 3.11+, `create-dmg` (optional) |
| Linux | `packaging/linux/build.sh` | `dist/ala/ala`, `.AppImage`, `.deb` | Python 3.11+, `dpkg-deb`/`appimagetool` (optional) |
| Docker | the steps at the top of [`docker/compose.yaml`](docker/compose.yaml) | `ala:1.0.0` image | Docker; root `Dockerfile` |

Optional features are off by default (smaller binary, and no LightGBM advisory). Fold them in with
`ALA_PYI_EXTRAS=cloud,postgres,kafka` (PyInstaller builds) or the `EXTRAS` build arg (Docker).

## What was actually built and tested here

This repository was developed on Windows. To be honest about it:

| Artifact | Built here | Smoke-tested here |
|---|---|---|
| Windows `ala.exe` (one-folder) | yes | yes - `--version`, `keygen`, `serve` health check |
| Windows `ALA-Setup-<ver>.exe` | yes, with Inno Setup 6.7.3 (53 MB) | yes, on Windows 11 without administrator rights: installed, started from its Start menu entry, first administrator created and signed in with a real browser, installed again over itself (settings and key kept), uninstalled (data kept) |
| macOS `.app` / `.dmg` | **no** - needs a Mac | no |
| Linux `.AppImage` / `.deb` | **no** - needs Linux + the packaging tools | no |
| Docker image | yes, with the `postgres` extra (Docker Desktop) | yes - `deploy/docker-compose.yml` as documented: read-only root filesystem, no capabilities, uid 10001. It read 26,848 recorded log lines and raised the expected alerts |
| Release Compose file | the same image | yes - healthy after 5 seconds. That image still had the licence check that has since been removed; the image has not been rebuilt since |

The macOS and Linux tooling is written and reviewed but **not run** here. Build each on its own
OS (or in CI) before relying on it. `tests/test_packaging.py` checks that every script and spec is
present and internally consistent (entry point, data globs, version string, release config), which is
what *can* be verified cross-platform.

## The Windows installer

`ALA-Setup-<ver>.exe` installs for the current user only and needs no administrator rights:

| What | Where |
|---|---|
| Program | `%LOCALAPPDATA%\Programs\ALA` |
| Settings | `%LOCALAPPDATA%\ALA\ala.yaml` |
| Database, models and master key | `%LOCALAPPDATA%\ALA\var` |

**Start ALA** in the Start menu opens a window that shows the server's messages. On the first start it prints
the setup code for the first administrator. Then use **Open the ALA console** (`http://127.0.0.1:8443`).
Closing the window stops ALA. **ALA command prompt** opens a prompt in which the `ala` commands use the same
settings.

- On the first start ALA creates its master key in `var\master.key` (`allow_generated_key: true` in
  `windows/ala.yaml`). Back that file up: without it the encrypted data cannot be read. For a server, give the key
  through `ALA_MASTER_KEY`, a file or Vault instead (see `docs/operations.md`).
- Installing a newer version keeps settings and data. Uninstalling removes the program and keeps
  `%LOCALAPPDATA%\ALA`; delete that folder yourself if you no longer need the data.
- `build.ps1` looks for Inno Setup on the PATH and in its usual folders. For a copy somewhere else, set
  `$env:ALA_ISCC` to the full path of `ISCC.exe`. Without Inno Setup the script builds only `dist\ala`.

## Code signing (do this before distributing)

Unsigned binaries get flagged by SmartScreen / Gatekeeper. Signing is intentionally left to you so the
build never touches your private certs:

- **Windows:** `signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a dist\ala\ala.exe`
  then sign `ALA-Setup-<ver>.exe` the same way.
- **macOS:** `codesign --deep --force --options runtime --sign "Developer ID Application: ..." dist/ALA.app`,
  then notarize the `.dmg` with `xcrun notarytool submit ... --wait` and `xcrun stapler staple`.
- **Linux:** sign the `.deb` with `dpkg-sig`, or publish a signed `Release` in your apt repo.

## Licence

ALA is under the [MIT licence](../LICENSE), which asks that its text stays with every copy. The PyInstaller spec and
the Docker image therefore include the `LICENSE` file. See [docs/licensing.md](../docs/licensing.md) for the bundled
parts that keep their own terms.
