#!/usr/bin/env bash
# Build the Linux ALA binary and packages. Run on Linux (glibc; build on the oldest distro you must
# support), from anywhere:
#     packaging/linux/build.sh
# Outputs:
#     dist/ala/ala                       one-folder application
#     dist/ALA-<version>-x86_64.AppImage (if appimagetool is present)
#     dist/ala_<version>_amd64.deb       (if dpkg-deb is present)
#
# A throwaway build venv is used. Set ALA_PYI_EXTRAS=cloud,postgres,kafka to include optional features.
set -euo pipefail
cd "$(cd "$(dirname "$0")/../.." && pwd)"
root="$PWD"
echo "ALA Linux build - project root: $root"

version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' pyproject.toml | head -1)"
arch="$(uname -m)"
echo "version: $version  arch: $arch"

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

# ---- .deb (dpkg-deb) -----------------------------------------------------------------------------
if command -v dpkg-deb >/dev/null 2>&1; then
  echo "building .deb..."
  pkg="$(mktemp -d)/ala_${version}_amd64"
  mkdir -p "$pkg/DEBIAN" "$pkg/opt/ala" "$pkg/usr/bin" "$pkg/etc/ala" "$pkg/lib/systemd/system"
  cp -a "$root/dist/ala/." "$pkg/opt/ala/"
  ln -s /opt/ala/ala "$pkg/usr/bin/ala"
  cp packaging/common/ala.release.yaml "$pkg/etc/ala/ala.yaml"
  cp packaging/linux/ala.service "$pkg/lib/systemd/system/ala.service"
  cat > "$pkg/DEBIAN/control" <<EOF
Package: ala
Version: ${version}
Section: admin
Priority: optional
Architecture: amd64
Maintainer: ALA <noreply@example.com>
Description: AI Log Analyzer - explainable, ATT&CK-aware log, network and IDS analysis
 Offline, self-hosted detection engine with a web console, SIEM integration and
 signed-licence enforcement.
EOF
  cat > "$pkg/DEBIAN/conffiles" <<EOF
/etc/ala/ala.yaml
EOF
  dpkg-deb --build --root-owner-group "$pkg" "$root/dist/ala_${version}_amd64.deb"
else
  echo "dpkg-deb not found - skipping .deb."
fi

# ---- AppImage (appimagetool) ---------------------------------------------------------------------
if command -v appimagetool >/dev/null 2>&1; then
  echo "building AppImage..."
  ad="$(mktemp -d)/ALA.AppDir"
  mkdir -p "$ad/usr/bin"
  cp -a "$root/dist/ala/." "$ad/usr/bin/"
  cp packaging/linux/ala.desktop "$ad/ala.desktop"
  # a minimal icon so appimagetool is happy
  printf 'P1\n1 1\n0\n' > "$ad/ala.pnm" 2>/dev/null || true
  : > "$ad/ala.png"
  cat > "$ad/AppRun" <<'EOF'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/ala" "$@"
EOF
  chmod +x "$ad/AppRun"
  ARCH="$arch" appimagetool "$ad" "$root/dist/ALA-${version}-${arch}.AppImage" || echo "appimagetool failed (needs FUSE)."
else
  echo "appimagetool not found - skipping AppImage."
fi
echo "done."
