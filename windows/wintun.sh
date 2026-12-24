#!/bin/bash
# Baixa a wintun.dll do site oficial, confere o SHA-256 e a põe em <pasta>, ao lado do executável que a
# carrega, com a licença dela, que acompanha a DLL no MSI. Nenhuma das duas entra no git. Roda no macOS, no
# Linux e no Git Bash do Windows.
#
# Uso: windows/wintun.sh aarch64|x86_64 <pasta>
set -euo pipefail

VERSION=0.14.1
# O publicado em https://www.wintun.net para o zip desta versão.
SHA256=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51

die() { echo "wintun.sh: $*" >&2; exit 1; }
[ $# -eq 2 ] || die "usage: windows/wintun.sh aarch64|x86_64 <folder>"
case "$1" in
  aarch64) arch=arm64 ;;
  x86_64) arch=amd64 ;;
  *) die "unknown architecture: $1" ;;
esac
[ -d "$2" ] || die "$2 is not a folder"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/wintun.zip" "https://www.wintun.net/builds/wintun-$VERSION.zip"
# O Linux nem sempre tem o shasum, e o macOS nem sempre tem o sha256sum.
if command -v sha256sum >/dev/null; then sum="$(sha256sum <"$tmp/wintun.zip")"; else sum="$(shasum -a 256 <"$tmp/wintun.zip")"; fi
[ "${sum%% *}" = "$SHA256" ] || die "SHA-256 mismatch for Wintun $VERSION: ${sum%% *}"
dll="wintun/bin/$arch/wintun.dll"
license=wintun/LICENSE.txt
# O Git Bash pode vir sem o unzip, e o tar dele não lê zip; o do próprio Windows lê.
if command -v unzip >/dev/null; then unzip -q "$tmp/wintun.zip" "$dll" "$license" -d "$tmp"; else "$SYSTEMROOT/System32/tar.exe" -xf "$tmp/wintun.zip" -C "$tmp" "$dll" "$license"; fi
mv "$tmp/$dll" "$2/wintun.dll"
mv "$tmp/$license" "$2/wintun-LICENSE.txt"
echo "wintun.sh: Wintun $VERSION ($arch) in $2"
