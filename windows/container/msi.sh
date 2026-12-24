#!/bin/sh
# Empacota em MSI a pasta do app já montada: msi.sh <pasta> <aarch64|x86_64> <versão> <arquivo.msi>.
set -eu
app="$1"
version="$3"
msi="$4"
# Os nomes de arquitetura do Windows Installer.
case "$2" in aarch64) platform=Arm64 ;; *) platform=x64 ;; esac

# O wixl só aceita Source relativo à pasta do .wxs.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp /src/windows/container/installer.wxs "$work/"
ln -s "$app" "$work/app"
cd "$work"
# Os três executáveis têm componente próprio no installer.wxs.
find app/ -type f | sort | grep -vxE 'app/(VPN Connect|vpnconnect|vpnconnect-helper)\.exe' |
  wixl-heat -p app/ --directory-ref INSTALLFOLDER --component-group AppFiles --var var.App --win64 > files.wxs
rm -f "$msi"
wixl -a x64 -D App=app -D Win64=yes -D "Version=$version" -o "$msi" installer.wxs files.wxs

# O wixl não conhece o elemento Environment nem o ARM64. No nome, "=" cria a entrada na instalação, "-" a tira na
# remoção e "*" é o ambiente da máquina; no valor, "[~];" é o que já estava no PATH.
msibuild "$msi" \
  -q 'CREATE TABLE `Environment` (`Environment` CHAR(72) NOT NULL, `Name` CHAR(255) NOT NULL LOCALIZABLE, `Value` CHAR(255) LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Environment`)' \
  -q "INSERT INTO \`Environment\` (\`Environment\`, \`Name\`, \`Value\`, \`Component_\`) VALUES ('Path', '=-*PATH', '[~];[INSTALLFOLDER]', 'Cli')" \
  -q "INSERT INTO \`InstallExecuteSequence\` (\`Action\`, \`Sequence\`) VALUES ('RemoveEnvironmentStrings', 3300)" \
  -q "INSERT INTO \`InstallExecuteSequence\` (\`Action\`, \`Sequence\`) VALUES ('WriteEnvironmentStrings', 5200)" \
  -s "VPN Connect" "Wallacy Santos Ferreira" "$platform;1033"

# O que o wixl já gravou diferente do pedido.
fail() { echo "msi.sh: $*" >&2; exit 1; }
table() { msiinfo export "$msi" "$1" | tr -d '\r' | tail -n +4; }
[ "$(table File | wc -l)" -eq "$(find app/ -type f | wc -l)" ] || fail "the MSI does not have every file of the app"
table Property | grep -qxF "$(printf 'ProductVersion\t%s' "$version")" || fail "the MSI is not version $version"
table Environment | grep -qF '=-*PATH' || fail "the MSI does not change the PATH"
table LaunchCondition | grep -q '^NOT NEWERVERSIONFOUND	' || fail "the MSI accepts a downgrade"
msiinfo suminfo "$msi" | grep -qxF "Template: $platform;1033" || fail "the MSI is not for $platform"
