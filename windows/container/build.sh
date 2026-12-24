#!/bin/sh
# A parte do windows/build.sh que roda no contêiner: build.sh <debug|release> <aarch64|x86_64>. O
# repositório vem só para leitura em /src; a saída vai para /build.
set -eu
config="$1"
arch="$2"
case "$config" in debug) profile=dev ;; *) profile=release ;; esac
case "$arch" in aarch64) rid=win-arm64 ;; *) rid=win-x64 ;; esac
target="$arch-pc-windows-msvc"
manifest=/src/rust/Cargo.toml

# O runtime do C vai dentro da DLL: o VCRUNTIME140.dll não vem com o Windows. O 4099 é o aviso de que o SDK
# não traz os símbolos de depuração dele.
export RUSTFLAGS="-C target-feature=+crt-static -C link-arg=/ignore:4099"
cargo xwin rustc --locked --manifest-path "$manifest" --profile "$profile" --target "$target" -p vpnconnect-core --lib --crate-type cdylib
# No ARM64 o ring troca o clang-cl por clang, que não conhece o /imsvc com que o cargo-xwin lhe diz onde está o SDK. O
# clang troca as próprias opções pelo que esta variável manda.
[ "$arch" != aarch64 ] || export CCC_OVERRIDE_OPTIONS='# s/^.imsvc$/-isystem/'
cargo xwin build --locked --manifest-path "$manifest" --profile "$profile" --target "$target" -p vpnconnect-core -p vpnconnect-helper \
  --bin vpnconnect --bin vpnconnect-helper
built="$CARGO_TARGET_DIR/$target/$config"
core="$built/vpnconnect_core.dll"

# Fora do virtiofs do colima, e descartado com o contêiner.
shell=/tmp/shell
mkdir "$shell"
cp /src/windows/app/* "$shell/"
# Os bindings saem dos metadados da própria biblioteca e não são versionados.
(cd /src/rust && uniffi-bindgen-cs --library --no-format --out-dir "$shell" "$core")
cd "$shell"
# O CsWinRT toma o IDisposable dos objetos gerados pelo IClosable do WinRT e pede `partial`.
sed -i 's/^internal class \([A-Za-z]*\) : \(.*IDisposable\)/internal partial class \1 : \2/' vpnconnect_core.cs

# O ícone é o do macOS: o mesmo escudo, sobre o fundo do icon.json.
cp /src/macos/AppIcon.icon/Assets/shield.svg .
icon() { # $1: o SVG; $2: o .ico
  for size in 16 20 24 32 40 48 64 256; do
    rsvg-convert -w "$size" -h "$size" "$1" -o "$size.png"
  done
  icotool --create --output "$2" 16.png 20.png 24.png 32.png 40.png 48.png 64.png --raw=256.png
}
icon AppIcon.svg AppIcon.ico
# Os da área de notificação têm uma cor só: escura para a barra clara, e clara para a escura.
for state in Off Busy Connected FullTunnel; do
  for bar in light:#1b1b1b dark:#ffffff; do
    sed "s/currentColor/${bar#*:}/" "Tray$state.svg" > tray.svg
    icon tray.svg "Tray$state-${bar%%:*}.ico"
  done
done

version="$(cargo pkgid --manifest-path "$manifest" -p vpnconnect-core)"
version="${version##*[#@]}"
out="/build/app/$config/$arch"
rm -rf "$out"
# O .NET só liga o Native AOT no próprio sistema; o link.sh faz as vezes do link.exe, e o mt.sh, do mt.exe.
XWIN_ARCH="$arch" dotnet publish -c Release -r "$rid" -o "$out" -p:Version="$version" \
  -p:DisableUnsupportedError=true -p:IlcUseEnvironmentalTools=true \
  -p:CppLinker=/src/windows/container/link.sh -p:ManifestTool=/src/windows/container/mt.sh
cp "$core" "$built/vpnconnect.exe" "$built/vpnconnect-helper.exe" ./*.ico "$out/"
/src/windows/wintun.sh "$arch" "$out"
rm -f "$out"/*.pdb
# Sem o MakePri, que só roda no Windows: a PRI dos controles do WinUI faz as vezes da do app.
cp "$out/Microsoft.UI.Xaml.Controls.pri" "$out/resources.pri"
if llvm-objdump -p "$out/vpnconnect_core.dll" "$out"/*.exe | grep -i 'DLL Name: vcruntime'; then
  echo "build.sh: the app depends on the VC++ runtime" >&2
  exit 1
fi

[ "$config" = release ] || exit 0
# Os nomes seguem os do DMG.
case "$arch" in x86_64) asset_arch=x64 ;; *) asset_arch="$arch" ;; esac
rm -f "/build/app/$config"/*_"$asset_arch".msi
/src/windows/container/msi.sh "$out" "$arch" "$version" "/build/app/$config/VPN.Connect_${version}_$asset_arch.msi"
