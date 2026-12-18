#!/bin/sh
# Build the Tether app's .deb: sh build-deb.sh VERSION path/to/tether OUT_DIR
# Its dependencies come from the libraries the binary links (dpkg-shlibdeps).
set -eu
version=$1
bin=$2
out=$3
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
arch=$(dpkg --print-architecture)
work=$(mktemp -d)
pkg=$work/tether_${version}_$arch
mkdir -p "$pkg/DEBIAN" "$pkg/usr/bin" "$pkg/usr/share/applications" "$pkg/usr/share/doc/tether"
install -m 0755 "$bin" "$pkg/usr/bin/tether"
install -m 0644 "$here/tether.desktop" "$pkg/usr/share/applications/tether.desktop"
install -m 0644 "$root/LICENSE" "$pkg/usr/share/doc/tether/copyright"
# dpkg-shlibdeps wants a debian/control next to it.
mkdir -p "$work/debian"
printf 'Source: tether\n' > "$work/debian/control"
deps=$(cd "$work" && dpkg-shlibdeps -O "$pkg/usr/bin/tether" 2>/dev/null | sed -n 's/^shlibs:Depends=//p')
size=$(du -ks "$pkg/usr" | cut -f1)
cat > "$pkg/DEBIAN/control" <<CONTROL
Package: tether
Version: $version
Architecture: $arch
Maintainer: Tether <https://github.com/p1e2r/tether>
Installed-Size: $size
Depends: $deps
Section: net
Priority: optional
Homepage: https://github.com/p1e2r/tether
Description: Remote desktop: share this screen or control another computer
 Tether connects to other computers by ID through your own self-hosted
 server, with screen sharing, remote control, file transfer, chat and more.
CONTROL
mkdir -p "$out"
dpkg-deb --root-owner-group --build "$pkg" "$out/tether_${version}_$arch.deb"
rm -rf "$work"
