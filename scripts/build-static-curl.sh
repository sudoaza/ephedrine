#!/bin/sh
# Build a pinned HTTP/TLS-only libcurl for the self-contained binary.
set -eu
project=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
prefix=${1:-"$project/.deps/curl"}
case "$prefix" in /*) ;; *) prefix="$project/$prefix" ;; esac
version=8.24.0
expected=fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174
cache="$project/.deps/cache"
source="$project/.deps/curl-$version"
mkdir -p "$cache" "$prefix"
archive="$cache/curl-$version.tar.xz"
if [ ! -f "$archive" ]; then
    curl --fail --location --proto '=https' --tlsv1.2 --output "$archive.part" "https://curl.se/download/curl-$version.tar.xz"
    mv "$archive.part" "$archive"
fi
printf '%s  %s\n' "$expected" "$archive" | sha256sum --check --status
if [ ! -d "$source" ]; then
    tar -xf "$archive" -C "$project/.deps"
fi
cd "$source"
./configure --prefix="$prefix" --disable-shared --enable-static --with-openssl \
    --disable-docs --disable-ldap --disable-ldaps \
    --disable-ftp --disable-file --disable-dict --disable-telnet --disable-tftp \
    --disable-pop3 --disable-imap --disable-smtp --disable-rtsp --disable-gopher \
    --disable-websockets --disable-ipfs --disable-mqtt --disable-kerberos-auth --disable-negotiate-auth \
    --disable-netrc --disable-doh \
    --without-libpsl --without-libidn2 --without-libssh --without-libssh2 \
    --without-zlib --without-brotli --without-zstd \
    --without-nghttp2 --without-nghttp3 --without-ngtcp2 --without-libgsasl
# Reconfiguration must not reuse objects compiled with a different feature set.
make clean
make -j"${BUILD_JOBS:-2}"
make install
mkdir -p "$prefix/share/licenses/libcurl"
cp COPYING "$prefix/share/licenses/libcurl/COPYING"
printf 'Static curl prefix %s\n' "$prefix"
