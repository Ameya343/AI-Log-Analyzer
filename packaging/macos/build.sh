#!/usr/bin/env bash
# Build the macOS ALA app bundle and a .dmg. Run on macOS (11+), from the project root or anywhere:
#     packaging/macos/build.sh
# Outputs:
#     dist/ALA.app                 the application bundle
#     dist/ALA-<version>.dmg       drag-to-Applications disk image (needs create-dmg or hdiutil)
#
# A throwaway build venv is used so your project .venv is untouched. Set ALA_PYI_EXTRAS=cloud,postgres
# to include optional features. Signing + notarization are left to you (see README): a build made here
# is unsigned, so Gatekeeper will quarantine it until you codesign + notarize with your Developer ID.
set -euo pipefail
cd "$(cd "$(dirname "$0")/../.." && pwd)"
root="$PWD"
echo "ALA macOS build - project root: $root"

[[ "$(uname -s)" == "Darwin" ]] || { echo "This script must run on macOS." >&2; exit 2; }
version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' pyproject.toml | head -1)"
echo "version: $version"

bdir="$(mktemp -d)/venv"
python3 -m venv "$bdir"
py="$bdir/bin/python"
"$py" -m pip install --upgrade pip wheel >/dev/null
if [[ -n "${ALA_PYI_EXTRAS:-}" ]]; then "$py" -m pip install ".[${ALA_PYI_EXTRAS}]"; else "$py" -m pip install "."; fi
"$py" -m pip install "pyinstaller>=6.6"

rm -rf build dist
"$py" -m PyInstaller packaging/pyi/ala.spec --noconfirm --distpath "$root/dist" --workpath "$root/build"
[[ -x "$root/dist/ala/ala" ]] || { echo "PyInstaller did not produce dist/ala/ala" >&2; exit 1; }
cp packaging/common/ala.release.yaml "$root/dist/ala/ala.example.yaml"

echo "smoke-testing the frozen binary..."
"$root/dist/ala/ala" --version
"$root/dist/ala/ala" --data-dir "$(mktemp -d)" license fingerprint >/dev/null
echo "  CLI runs."
packaging/common/serve_smoke.sh "$root/dist/ala/ala"   # start the server and hit /api/v1/health

dmg="$root/dist/ALA-$version.dmg"
if command -v create-dmg >/dev/null 2>&1 && [[ -d "$root/dist/ALA.app" ]]; then
  echo "building .dmg with create-dmg..."
  create-dmg --volname "ALA $version" --app-drop-link 480 170 "$dmg" "$root/dist/ALA.app"
elif [[ -d "$root/dist/ALA.app" ]]; then
  echo "building .dmg with hdiutil..."
  hdiutil create -volname "ALA $version" -srcfolder "$root/dist/ALA.app" -ov -format UDZO "$dmg"
else
  echo "no ALA.app produced - skipping .dmg (check the spec's BUNDLE step)."
fi
echo "done. To ship: codesign --deep --options runtime, then notarize with notarytool (see README)."
