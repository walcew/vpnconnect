#!/bin/sh
# Monta o .app da casca SwiftUI, só com as Command Line Tools e o rustup. No debug, o app respeita o
# VPNCONNECT_TEST_HOME; o release o ignora.
#
# Uso: macos/build.sh <debug|release> [aarch64|x86_64]
# Sem a arquitetura, vale a desta máquina; a outra pede o alvo do rustup (rustup target add).
# Saída: macos/.build/app/<debug|release>/VPN Connect.app e, no release, o DMG e o .app.tar.gz ao lado. O
# app é sempre o do último build, de qualquer arquitetura; o DMG e o .app.tar.gz têm a deles no nome.
#
# A assinatura é ad hoc, que basta para desenvolver. O macos/release.sh, que lança as versões, põe a do Developer ID
# com CODESIGN_IDENTITY e CODESIGN_KEYCHAIN (ADR 0009).
set -eu
sign() {
  if [ -n "${CODESIGN_IDENTITY:-}" ]; then
    codesign --force --sign "$CODESIGN_IDENTITY" --keychain "$CODESIGN_KEYCHAIN" --timestamp --options runtime "$1"
  else
    codesign --force --sign - "$1"
  fi
}
usage() { echo "usage: $0 <debug|release> [aarch64|x86_64]" >&2; exit 2; }
case "${1:-}" in
  debug) profile=dev ;;
  release) profile=release ;;
  *) usage ;;
esac
config="$1"
# O nome da arquitetura no Rust, no Swift e nos arquivos da release.
case "${2:-$(uname -m)}" in
  aarch64 | arm64) target=aarch64-apple-darwin arch=arm64 asset_arch=aarch64 ;;
  x86_64) target=x86_64-apple-darwin arch=x86_64 asset_arch=x64 ;;
  *) usage ;;
esac
cd "$(dirname "$0")"
manifest=../rust/Cargo.toml
CARGO_TARGET_DIR="$(cd ../rust && pwd)/target"
export CARGO_TARGET_DIR
built="$CARGO_TARGET_DIR/$target/$config"

cargo build --locked --manifest-path "$manifest" --profile "$profile" --target "$target" -p vpnconnect-helper
# O core leva o hash do Helper já assinado, que o instalador confere: a assinatura muda o arquivo, então ela
# vem antes, e o app recebe esta mesma cópia.
helper=.build/helper/vpnconnect-helper
mkdir -p .build/helper
cp "$built/vpnconnect-helper" "$helper"
sign "$helper"
helper_sha256="$(shasum -a 256 < "$helper")"
VPNCONNECT_HELPER_SHA256="${helper_sha256%% *}" \
  cargo rustc --locked --manifest-path "$manifest" --profile "$profile" --target "$target" -p vpnconnect-core --lib --crate-type staticlib
lib="$built/libvpnconnect_core.a"

# Os bindings saem dos metadados da própria biblioteca e não são versionados.
rm -rf Bindings
mkdir -p Bindings/VPNConnectCore Bindings/vpnconnect_coreFFI
cargo run --quiet --locked --manifest-path "$manifest" -p vpnconnect-core --features bindgen --bin uniffi-bindgen -- \
  generate "$lib" --language swift --no-format --out-dir Bindings
mv Bindings/vpnconnect_core.swift Bindings/VPNConnectCore/
mv Bindings/vpnconnect_coreFFI.h Bindings/vpnconnect_coreFFI/
mv Bindings/vpnconnect_coreFFI.modulemap Bindings/vpnconnect_coreFFI/module.modulemap

# O SwiftPM não vê a biblioteca Rust mudar; sem o executável, ele liga de novo.
bin="$(swift build -c "$config" --arch "$arch" --show-bin-path)"
rm -f "$bin/VPNConnect"
# A versão do SDK vai explícita: o SwiftPM grava nela o macOS mínimo, e o AppKit desenha a janela no
# visual antigo.
sdk="$(xcrun --show-sdk-version)"
swift build -c "$config" --arch "$arch" -Xlinker "$lib" \
  -Xlinker -platform_version -Xlinker macos -Xlinker 13.0 -Xlinker "$sdk"

out=".build/app/$config"
app="$out/VPN Connect.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$bin/VPNConnect" "$app/Contents/MacOS/vpnconnect"
cp "$helper" AppIcon.icns Assets.car "$app/Contents/Resources/"
version="$(cargo pkgid --manifest-path "$manifest" -p vpnconnect-core)"
version="${version##*[#@]}"
cp Info.plist "$app/Contents/"
plutil -insert CFBundleShortVersionString -string "$version" "$app/Contents/Info.plist"
plutil -insert CFBundleVersion -string "$version" "$app/Contents/Info.plist"
sign "$app"
echo "$(pwd)/$app"
[ "$config" = release ] || exit 0

# Os nomes que o cask do Homebrew e o README esperam.
dmg="$out/VPN.Connect_${version}_$asset_arch.dmg"
rm -f "$out"/*_"$asset_arch".dmg "$out/VPN.Connect_$asset_arch.app.tar.gz"
COPYFILE_DISABLE=1 tar -czf "$out/VPN.Connect_$asset_arch.app.tar.gz" -C "$out" "VPN Connect.app"
stage=.build/dmg
rm -rf "$stage"
mkdir "$stage"
cp -R "$app" "$stage/"
ln -s /Applications "$stage/Applications"
# O hdiutil monta a imagem para copiar, e nos runners do GitHub isso falha às vezes com "Resource busy".
tries=1
until hdiutil create -ov -volname "VPN Connect" -srcfolder "$stage" -fs HFS+ -format UDZO "$dmg"; do
  [ "$tries" -lt 5 ] || exit 1
  tries=$((tries + 1))
  sleep 5
done
rm -rf "$stage"
echo "$(pwd)/$dmg"
