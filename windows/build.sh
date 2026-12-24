#!/bin/sh
# Monta o app do Windows em contêiner Linux, do macOS ou de qualquer máquina com docker. No debug, o app
# respeita o VPNCONNECT_TEST_HOME; o release o ignora. A casca sai otimizada nos dois.
#
# Uso: windows/build.sh <debug|release> [aarch64|x86_64]
# Sem a arquitetura, vale a desta máquina.
# Saída: windows/.build/app/<debug|release>/<arquitetura>/, a pasta inteira que o "VPN Connect.exe" pede, com a
# CLI, o Helper e a wintun.dll, e no release o MSI ao lado dela.
# O SDK do Windows, os crates e os pacotes do NuGet ficam em ~/.cache/vpnconnect-windows.
set -eu
usage() { echo "usage: $0 <debug|release> [aarch64|x86_64]" >&2; exit 2; }
case "${1:-}" in
  debug | release) config="$1" ;;
  *) usage ;;
esac
case "${2:-$(uname -m)}" in
  aarch64 | arm64) arch=aarch64 asset_arch=aarch64 ;;
  x86_64) arch=x86_64 asset_arch=x64 ;;
  *) usage ;;
esac
cd "$(dirname "$0")"
repo="$(cd .. && pwd)"
cache="$HOME/.cache/vpnconnect-windows"
mkdir -p .build "$cache"

docker build -t vpnconnect-windows-build container
docker run --rm -v "$repo:/src:ro" -v "$repo/windows/.build:/build" -v "$cache:/cache" \
  vpnconnect-windows-build /src/windows/container/build.sh "$config" "$arch"
echo "$(pwd)/.build/app/$config/$arch"
[ "$config" = debug ] || ls "$(pwd)/.build/app/$config"/*_"$asset_arch".msi
