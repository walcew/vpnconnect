#!/bin/sh
# Monta o .app da casca SwiftUI para a arquitetura desta máquina, só com as Command Line Tools e o
# rustup. No debug, o app respeita o VPNCONNECT_TEST_HOME; o release o ignora.
#
# Uso: macos/build.sh <debug|release>
# Saída: macos/.build/app/<debug|release>/VPN Connect.app
set -eu
case "${1:-}" in
  debug) profile=dev ;;
  release) profile=release ;;
  *) echo "usage: $0 <debug|release>" >&2; exit 2 ;;
esac
config="$1"
cd "$(dirname "$0")"
manifest=../src-tauri/Cargo.toml
target="$(cd ../src-tauri && pwd)/target"
export CARGO_TARGET_DIR="$target"

cargo build --locked --manifest-path "$manifest" --profile "$profile" -p vpnconnect-helper
cargo rustc --locked --manifest-path "$manifest" --profile "$profile" -p vpnconnect-core --lib --crate-type staticlib
lib="$target/$config/libvpnconnect_core.a"

# Os bindings saem dos metadados da própria biblioteca e não são versionados.
rm -rf Bindings
mkdir -p Bindings/VPNConnectCore Bindings/vpnconnect_coreFFI
cargo run --quiet --locked --manifest-path "$manifest" -p vpnconnect-core --features bindgen --bin uniffi-bindgen -- \
  generate "$lib" --language swift --no-format --out-dir Bindings
mv Bindings/vpnconnect_core.swift Bindings/VPNConnectCore/
mv Bindings/vpnconnect_coreFFI.h Bindings/vpnconnect_coreFFI/
mv Bindings/vpnconnect_coreFFI.modulemap Bindings/vpnconnect_coreFFI/module.modulemap

# O SwiftPM não vê a biblioteca Rust mudar; sem o executável, ele liga de novo.
bin="$(swift build -c "$config" --show-bin-path)"
rm -f "$bin/VPNConnect"
# A versão do SDK vai explícita: o SwiftPM grava nela o macOS mínimo, e o AppKit desenha a janela no
# visual antigo.
sdk="$(xcrun --show-sdk-version)"
swift build -c "$config" -Xlinker "$lib" \
  -Xlinker -platform_version -Xlinker macos -Xlinker 13.0 -Xlinker "$sdk"

app=".build/app/$config/VPN Connect.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$bin/VPNConnect" "$app/Contents/MacOS/vpnconnect"
cp "$target/$config/vpnconnect-helper" "$app/Contents/Resources/"
cp ../src-tauri/icons/icon.icns "$app/Contents/Resources/"
version="$(cargo pkgid --manifest-path "$manifest" -p vpnconnect-core)"
version="${version##*[#@]}"
cp Info.plist "$app/Contents/"
plutil -insert CFBundleShortVersionString -string "$version" "$app/Contents/Info.plist"
plutil -insert CFBundleVersion -string "$version" "$app/Contents/Info.plist"
codesign --force --sign - "$app/Contents/Resources/vpnconnect-helper"
codesign --force --sign - "$app"
echo "$(pwd)/$app"
