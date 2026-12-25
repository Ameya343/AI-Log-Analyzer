#!/usr/bin/env bash
# Build the Linux ALA binary and packages. Run on Linux (glibc; build on the oldest distro you must
# support), from anywhere:
#     packaging/linux/build.sh
# Outputs:
#     dist/ala/ala                       one-folder application
#     dist/ala-<version>-linux-<arch>.tar.gz
#     dist/ala_<version>_amd64.deb       (if dpkg-deb is present)
#     dist/ala-<version>-1.<arch>.rpm    (if rpmbuild is present)
#
# A throwaway build venv is used. PYTHON names the Python to use (3.11 or newer). ALA_PYI_EXTRAS chooses the optional
# features; a server gets PostgreSQL, Kafka and the Claude API unless it says otherwise.
set -euo pipefail
cd "$(cd "$(dirname "$0")/../.." && pwd)"
root="$PWD"
echo "ALA Linux build - project root: $root"

version="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' pyproject.toml | head -1)"
arch="$(uname -m)"
echo "version: $version  arch: $arch"

bdir="$(mktemp -d)/venv"
"${PYTHON:-python3}" -m venv "$bdir"
py="$bdir/bin/python"
"$py" -m pip install --upgrade pip wheel >/dev/null
export ALA_PYI_EXTRAS="${ALA_PYI_EXTRAS-cloud,postgres,kafka}"
if [[ -n "$ALA_PYI_EXTRAS" ]]; then "$py" -m pip install ".[${ALA_PYI_EXTRAS}]"; else "$py" -m pip install "."; fi
"$py" -m pip install "pyinstaller>=6.6"

rm -rf build dist
"$py" -m PyInstaller packaging/pyi/ala.spec --noconfirm --distpath "$root/dist" --workpath "$root/build"
[[ -x "$root/dist/ala/ala" ]] || { echo "PyInstaller did not produce dist/ala/ala" >&2; exit 1; }
cp packaging/common/ala.release.yaml "$root/dist/ala/ala.example.yaml"

echo "smoke-testing the frozen binary..."
"$root/dist/ala/ala" --version
"$root/dist/ala/ala" keygen >/dev/null
echo "  CLI runs."
bash packaging/common/serve_smoke.sh "$root/dist/ala/ala"   # start the server and hit /api/v1/health

# ---- plain archive: runs from any folder, without root ----------------------------------------------
tar -C "$root/dist" -czf "$root/dist/ala-${version}-linux-${arch}.tar.gz" ala

# ---- the files both packages install ----------------------------------------------------------------
# the program needs at least the C library of the system it was built on
glibc="$(getconf GNU_LIBC_VERSION | cut -d' ' -f2)"
summary="Explainable, ATT&CK-aware log, network and IDS analysis"
home="https://github.com/Ameya343/AI-Log-Analyzer"
tree="$(mktemp -d)/tree"
mkdir -p "$tree/opt/ala" "$tree/usr/bin" "$tree/etc/ala" "$tree/usr/lib/systemd/system"
cp -a "$root/dist/ala/." "$tree/opt/ala/"
install -m 0755 packaging/linux/ala-command.sh "$tree/usr/bin/ala"
install -m 0644 packaging/common/ala.release.yaml "$tree/etc/ala/ala.yaml"
install -m 0644 packaging/linux/ala.service "$tree/usr/lib/systemd/system/ala.service"
chmod -R go-w,a+rX "$tree"

# ---- .deb (Debian, Ubuntu) ----------------------------------------------------------------------------
if command -v dpkg-deb >/dev/null 2>&1 && [[ "$arch" == x86_64 ]]; then
  echo "building .deb..."
  pkg="$(mktemp -d)/deb"
  cp -a "$tree" "$pkg"
  mkdir "$pkg/DEBIAN"
  cat > "$pkg/DEBIAN/control" <<EOF
Package: ala
Version: ${version}
Section: admin
Priority: optional
Architecture: amd64
Depends: libc6 (>= ${glibc}), passwd, util-linux
Homepage: ${home}
Maintainer: Ameya343 <150920745+Ameya343@users.noreply.github.com>
Description: ${summary}
 Self-hosted detection engine with a web console and SIEM integration.
EOF
  echo /etc/ala/ala.yaml > "$pkg/DEBIAN/conffiles"
  install -m 0755 packaging/linux/postinst.sh "$pkg/DEBIAN/postinst"
  install -m 0755 packaging/linux/prerm.sh "$pkg/DEBIAN/prerm"
  dpkg-deb --build --root-owner-group "$pkg" "$root/dist/ala_${version}_amd64.deb"
else
  echo "dpkg-deb not found - skipping .deb."
fi

# ---- .rpm (Red Hat, AlmaLinux, Rocky, Oracle, SUSE) ------------------------------------------------------
if command -v rpmbuild >/dev/null 2>&1; then
  echo "building .rpm..."
  top="$(mktemp -d)"
  cat > "$top/ala.spec" <<EOF
# the program is finished: do not strip it, compile it again or guess what it needs from the libraries it brings
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
Name: ala
Version: ${version}
Release: 1
Summary: ${summary}
License: MIT
URL: ${home}
AutoReqProv: no
Requires: glibc >= ${glibc}, /usr/sbin/useradd, /usr/sbin/runuser
%description
Self-hosted detection engine with a web console and SIEM integration.
%install
cp -a "${tree}/." "%{buildroot}/"
%files
/opt/ala
/usr/bin/ala
/usr/lib/systemd/system/ala.service
%dir /etc/ala
%config(noreplace) /etc/ala/ala.yaml
%post
$(cat packaging/linux/postinst.sh)
%preun
$(cat packaging/linux/prerm.sh)
EOF
  rpmbuild -bb --quiet --define "_topdir $top" "$top/ala.spec"
  cp "$top"/RPMS/*/*.rpm "$root/dist/"
else
  echo "rpmbuild not found - skipping .rpm."
fi
(cd "$root/dist" && sha256sum ala[-_]*.* > SHA256SUMS-linux.txt && cat SHA256SUMS-linux.txt)
echo "done."
