#!/bin/bash
# Lança uma versão: monta o app das duas arquiteturas, assina com o Developer ID, notariza e deixa os DMGs e os
# .app.tar.gz num rascunho da release. A tag, enviada no fim, faz o workflow juntar os MSIs e publicar (ADR 0009).
#
# Uso: macos/release.sh --dry-run    monta, assina, notariza e confere, sem tocar no GitHub
#      macos/release.sh <notas.md>   o mesmo, na main limpa e atualizada, e lança com essas notas
#
# As credenciais vêm do pass, pelas entradas destas variáveis:
#   CODESIGN_ENTRY  a senha do .p12 na 1ª linha e o .p12 em base64 na linha depois de "p12_b64"
#   NOTARY_ENTRY    a chave da API do App Store Connect: "key_id: …", "issuer_id: …" e o .p8
set -euo pipefail
: "${CODESIGN_ENTRY:?}" "${NOTARY_ENTRY:?}"
[ $# -eq 1 ] || { echo "usage: $0 --dry-run | <notes.md>" >&2; exit 2; }
notes="$1"
[ "$notes" = --dry-run ] || notes="$(cd "$(dirname "$notes")" && pwd)/$(basename "$notes")"
cd "$(dirname "$0")/.."

team=LNRMP923RR
identity="Developer ID Application: NUVEM.ONLINE LTDA ($team)"
# O SDK decide o visual da janela. Fixo, para ele só mudar de propósito.
export DEVELOPER_DIR=/Library/Developer/CommandLineTools
export SDKROOT="$DEVELOPER_DIR/SDKs/MacOSX26.5.sdk"
[ -d "$SDKROOT" ] || { echo "error: $SDKROOT not found" >&2; exit 1; }

version="$(cargo pkgid --manifest-path rust/Cargo.toml -p vpnconnect-core)"
version="${version##*[#@]}"
tag="v$version"
if [ "$notes" != --dry-run ]; then
  [ -s "$notes" ] || { echo "error: no release notes in $notes" >&2; exit 1; }
  git fetch --quiet origin main
  [ -z "$(git status --porcelain)" ] && [ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] ||
    { echo "error: release from a clean checkout of origin/main" >&2; exit 1; }
  [ -z "$(git ls-remote --tags origin "$tag")" ] || { echo "error: tag $tag already exists" >&2; exit 1; }
fi

work="$(mktemp -d)"
keychain="$work/codesign.keychain-db"
cleanup() {
  hdiutil detach -quiet "$work/dmg" 2> /dev/null || true
  security delete-keychain "$keychain" 2> /dev/null || true
  rm -rf "${work:?}"
}
trap cleanup EXIT

# O certificado fica num keychain temporário, sem diálogo e sem mexer no de login. A intermediária da Apple não vem
# no .p12 nem no macOS, e sem ela o codesign não fecha a cadeia.
curl -fsSL -o "$work/g2.cer" https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer
echo "f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a  $work/g2.cer" | shasum -a 256 -c - > /dev/null
secret="$(pass show "$CODESIGN_ENTRY")"
password="$(openssl rand -hex 16)"
(umask 077; sed -n '/^p12_b64/{n;p;}' <<< "$secret" | base64 -d > "$work/cert.p12")
security create-keychain -p "$password" "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$work/cert.p12" -k "$keychain" -P "${secret%%$'\n'*}" -T /usr/bin/codesign > /dev/null
security import "$work/g2.cer" -k "$keychain" > /dev/null
security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" > /dev/null
rm -f "$work/cert.p12"

secret="$(pass show "$NOTARY_ENTRY")"
(umask 077; sed -n '/BEGIN/,/END/p' <<< "$secret" > "$work/key.p8")
notary=(--key "$work/key.p8" --key-id "$(sed -n 's/^key_id: //p' <<< "$secret")" --issuer "$(sed -n 's/^issuer_id: //p' <<< "$secret")")
unset secret

export CODESIGN_IDENTITY="$identity" CODESIGN_KEYCHAIN="$keychain"
macos/build.sh release aarch64
macos/build.sh release x86_64
out=macos/.build/app/release

# O notarytool sai com 0 mesmo quando a Apple recusa: o que vale é o status.
notarize() {
  codesign --force --sign "$identity" --keychain "$keychain" --timestamp "$1"
  xcrun notarytool submit "$1" "${notary[@]}" --wait --output-format json > "$2"
  if [ "$(jq -r .status "$2")" != Accepted ]; then
    echo "error: Apple refused $1" >&2
    xcrun notarytool log "$(jq -r .id "$2")" "${notary[@]}" >&2 || true
    return 1
  fi
  xcrun stapler staple -q "$1"
}
notarize "$out/VPN.Connect_${version}_aarch64.dmg" "$work/aarch64.json" & arm=$!
notarize "$out/VPN.Connect_${version}_x64.dmg" "$work/x64.json" & intel=$!
wait "$arm"
wait "$intel"

# Sobre o app de dentro do DMG, que é o que se instala.
verify() {
  local dmg="$out/VPN.Connect_${version}_$1.dmg" app="$work/dmg/VPN Connect.app" file sha256
  xcrun stapler validate -q "$dmg"
  mkdir -p "$work/dmg"
  hdiutil attach -quiet -nobrowse -readonly -mountpoint "$work/dmg" "$dmg"
  for file in "$app/Contents/MacOS/vpnconnect" "$app/Contents/Resources/vpnconnect-helper"; do
    lipo "$file" -verify_arch "$2"
    codesign --verify --strict -R="anchor apple generic and certificate leaf[subject.OU] = $team" "$file"
  done
  codesign --verify --deep --strict "$app"
  spctl --assess --type execute "$app"
  # O instalador recusa um Helper com outro hash que não o que o build.sh gravou no executável.
  sha256="$(shasum -a 256 < "$app/Contents/Resources/vpnconnect-helper")"
  /usr/bin/grep -qF "${sha256%% *}" "$app/Contents/MacOS/vpnconnect" ||
    { echo "error: the Helper in $dmg is not the one the app was built with" >&2; return 1; }
  hdiutil detach -quiet "$work/dmg"
  echo "$dmg: signed, notarized and verified"
}
verify aarch64 arm64
verify x64 x86_64
[ "$notes" != --dry-run ] || exit 0

gh release create "$tag" --draft --target "$(git rev-parse HEAD)" --title "VPN Connect $tag" --notes-file "$notes" \
  "$out/VPN.Connect_${version}_aarch64.dmg" "$out/VPN.Connect_${version}_x64.dmg" \
  "$out/VPN.Connect_aarch64.app.tar.gz" "$out/VPN.Connect_x64.app.tar.gz"
git push origin "HEAD:refs/tags/$tag"
