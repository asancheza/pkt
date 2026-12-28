#!/bin/sh
set -eu

version=v0.2.1
prefix="${HOME:?HOME must be set}/.local/bin"
if [ "$#" -ne 0 ]; then
    if [ "$#" -ne 2 ] || [ "$1" != "--prefix" ]; then
        echo "Usage: sh install.sh [--prefix /absolute/bin/directory]" >&2
        exit 1
    fi
    prefix=$2
fi
case "$prefix" in
    /*) ;;
    *) echo "Installation directory must be absolute" >&2; exit 1 ;;
esac
if [ "$(uname -s)" != Linux ]; then
    echo "Release binaries require Linux. Build from source for macOS offline diagnostics." >&2
    exit 1
fi
if [ "$(id -u)" -eq 0 ]; then
    echo "Run the installer as your normal user, without sudo." >&2
    exit 1
fi
case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) echo "Supported Linux architectures: amd64 and arm64" >&2; exit 1 ;;
esac
for tool in curl sha256sum tar install mktemp; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Required tool missing: $tool" >&2
        exit 1
    fi
done
archive="pkt-${version}-linux-${arch}.tar.gz"
base="https://github.com/asancheza/pkt/releases/download/${version}"
tmp=$(mktemp -d)
trap 'rm -f "$tmp/archive.tar.gz" "$tmp/SHA256SUMS" "$tmp/expected" "$tmp/pkt"; rmdir "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 180 --retry 2 \
    "$base/$archive" -o "$tmp/archive.tar.gz"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 180 --retry 2 \
    "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
expected=$(awk -v name="$archive" '$2 == name { print $1 }' "$tmp/SHA256SUMS")
if [ "${#expected}" -ne 64 ] || ! printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "Missing or malformed checksum for $archive" >&2
    exit 1
fi
printf '%s  archive.tar.gz\n' "$expected" > "$tmp/expected"
(cd "$tmp" && sha256sum -c expected)
tar -xzf "$tmp/archive.tar.gz" -C "$tmp" pkt
mkdir -p "$prefix"
install -m 755 "$tmp/pkt" "$prefix/pkt"
echo "Installed $version at $prefix/pkt"
echo "Add $prefix to PATH if needed. Start with: pkt --trace google.com --web"
echo "No sudo or capture capabilities were granted. See the guide for live capture."
