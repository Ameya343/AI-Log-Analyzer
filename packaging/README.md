# Packaging ALA

This page is for people who build the files. To download and install ALA, read [docs/install.md](../docs/install.md).

Build standalone installers that need no Python on the target computer. Each OS has its own folder; all of them
drive the one shared PyInstaller spec (`pyi/ala.spec`) and the release config (`common/ala.release.yaml`). The Windows
installer has its own copy of that config, `windows/ala.yaml`; see below.

| Target | Build command | Produces | Needs |
|---|---|---|---|
| Windows | `powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1` | `dist\ala\ala.exe`, `dist\ALA-Setup-<ver>.exe` | Python 3.11+, [Inno Setup](https://jrsoftware.org/isinfo.php) for the installer |
| macOS | `packaging/macos/build.sh` | `dist/ALA.app`, `dist/ALA-<ver>.dmg` | macOS 11+, Python 3.11+, `create-dmg` (optional) |
| Linux | `packaging/linux/build.sh` | `dist/ala/ala`, `.tar.gz`, `.deb`, `.rpm`, `SHA256SUMS-linux.txt` | Python 3.11+, `dpkg-deb` and `rpmbuild` for the packages |
| Docker | the steps at the top of [`docker/compose.yaml`](docker/compose.yaml) | `ala:1.0.1` image | Docker; root `Dockerfile` |

On Windows and macOS, optional features are off by default (smaller binary). Fold them in with
`ALA_PYI_EXTRAS=cloud,postgres,kafka`. The Linux build and the Docker image have these three from the start, because
servers need them; `ALA_PYI_EXTRAS` and the `EXTRAS` build arg change that. LightGBM is in none of them, because of its
open security advisory.

## What was actually built and tested here

This repository was developed on Windows. To be honest about it:

| Artifact | Built here | Smoke-tested here |
|---|---|---|
| Windows `ala.exe` (one-folder) | yes | yes - `--version`, `keygen`, `serve` health check |
| Windows `ALA-Setup-<ver>.exe` | yes, with Inno Setup 6.7.3 (53 MB) | yes, on Windows 11 without administrator rights: installed, started from its Start menu entry, first administrator created and signed in with a real browser, installed again over itself (settings and key kept), uninstalled (data kept) |
| macOS `.app` / `.dmg` | **no** - needs a Mac | no |
| Linux `.deb` | yes, on AlmaLinux 9 (73 MB) | yes, on Ubuntu 22.04 with systemd: installed, first administrator, log lines, updated, backup restored on a clean system, uninstalled |
| Linux `.rpm` | yes, on AlmaLinux 9 (77 MB) | yes, on AlmaLinux 9, the same steps |
| Linux `.tar.gz` | yes, on AlmaLinux 9 (97 MB) | yes, on both, started by an ordinary user |
| Docker image | yes, 1.0.1 with Docker Engine on Ubuntu 22.04 | yes, with the steps in [docs/install.md](../docs/install.md#docker): read-only root file system, no capabilities, uid 10001 |
| Release Compose file | the 1.0.0 image | yes, healthy after 5 seconds; not run again with 1.0.1 |

The macOS tooling is written and reviewed but **not run** here. Build it on a Mac before relying on it.
`tests/test_packaging.py` checks that every script and spec is present and internally consistent (entry point, data
globs, version number, release config), which is what *can* be verified on any system.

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

## The Linux packages

Build on the oldest system you want to support: the program needs at least the C library of the system it was built on.
The published files are built on AlmaLinux 9 (glibc 2.34) with
`dnf install python3.11 binutils rpm-build dpkg` and `PYTHON=python3.11 packaging/linux/build.sh`.

- `postinst.sh` runs after installing, for both packages. It creates the user `ala`, the data folder and the master key,
  and starts nothing on a new server. After an update it restarts ALA if it was running.
- `prerm.sh` stops the service before the package is removed. Data, settings and key stay.
- `ala-command.sh` becomes `/usr/bin/ala`. Run by root, it uses the server's settings and key, as the user `ala`.
- `ala.service` is the systemd service. It gives ALA no rights beyond its own data folder.

## Code signing (do this before distributing)

Unsigned binaries get flagged by SmartScreen / Gatekeeper. Signing is intentionally left to you so the
build never touches your private certs:

- **Windows:** `signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a dist\ala\ala.exe`
  then sign `ALA-Setup-<ver>.exe` the same way.
- **macOS:** `codesign --deep --force --options runtime --sign "Developer ID Application: ..." dist/ALA.app`,
  then notarize the `.dmg` with `xcrun notarytool submit ... --wait` and `xcrun stapler staple`.
- **Linux:** sign the `.rpm` with `rpmsign`, and publish the `.deb` in an apt repository with a signed `Release` file.

## Licence

ALA is under the [MIT licence](../LICENSE), which asks that its text stays with every copy. The PyInstaller spec and
the Docker image therefore include the `LICENSE` file. See [docs/licensing.md](../docs/licensing.md) for the bundled
parts that keep their own terms.
