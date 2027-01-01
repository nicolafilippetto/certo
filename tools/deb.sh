#!/bin/bash
# Crea il pacchetto per Debian 12+ e Ubuntu 24.04+: deb.sh ESEGUIBILE LICENZE CARTELLA
set -euo pipefail
bin=$1 licenses=$2 out=$3
cd_root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$cd_root/Cargo.toml" | head -1)

# Debian 12 ha glibc 2.36: un eseguibile che ne chiede una più recente non partirebbe.
glibc=$(objdump -T "$bin" | grep -oE 'GLIBC_[0-9.]+' | cut -d_ -f2 | sort -uV | tail -1)
[ "$(printf '%s\n2.36\n' "$glibc" | sort -V | tail -1)" = 2.36 ] || { echo "Richiede glibc $glibc: compila su Debian 12."; exit 1; }

t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
chmod 755 "$t"
doc=$t/usr/share/doc/certo icons=$t/usr/share/icons/hicolor
install -Dm755 "$bin" "$t/usr/bin/certo"
install -Dm644 "$cd_root/packaging/certo.desktop" "$t/usr/share/applications/certo.desktop"
install -Dm644 "$cd_root/assets/icon.svg" "$icons/scalable/apps/certo.svg"
install -Dm644 "$cd_root/assets/icon.png" "$icons/256x256/apps/certo.png"
install -Dm644 "$cd_root/LICENSE" "$doc/copyright"
gzip -9n < "$licenses" > "$doc/THIRD-PARTY-LICENSES.txt.gz"
maintainer='Certo contributors <nicolafilippetto@users.noreply.github.com>'
printf 'certo (%s) stable; urgency=medium\n\n  * https://github.com/nicolafilippetto/certo/releases/tag/v%s\n\n -- %s  %s\n' \
  "$version" "$version" "$maintainer" "$(date -R)" | gzip -9n > "$doc/changelog.gz"
chmod 644 "$doc"/*
mkdir "$t/DEBIAN"
# Le librerie grafiche vengono caricate all'avvio, quindi vanno elencate a mano.
cat > "$t/DEBIAN/control" <<EOF
Package: certo
Version: $version
Architecture: amd64
Maintainer: $maintainer
Installed-Size: $(du -sk --exclude=DEBIAN "$t" | cut -f1)
Depends: libc6 (>= 2.36), libgcc-s1, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxkbcommon0, libxkbcommon-x11-0, libegl1, libvulkan1, mesa-vulkan-drivers | vulkan-icd, ca-certificates, xdg-utils
Recommends: pkexec, xdg-desktop-portal, xdg-desktop-portal-gtk | xdg-desktop-portal-backend, xwayland
Section: utils
Priority: optional
Homepage: https://github.com/nicolafilippetto/certo
Description: check, merge, split and convert X.509 certificates
 Certo matches certificates with their private keys, rebuilds chains,
 explains how to fix what is wrong and exports to PFX, PEM, DER and P7B.
 It also creates requests and self-signed certificates, and supports
 post-quantum algorithms. Private keys never leave the computer.
EOF
mkdir -p "$out"
dpkg-deb --root-owner-group -Zxz --build "$t" "$out/Certo-Debian-Ubuntu-Installer.deb"
