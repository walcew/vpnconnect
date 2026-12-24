#!/bin/bash
# A CLI de ponta a ponta no Windows, dentro da VM (windows/vm.sh): o serviço real instalado em Program Files e um usuário
# comum no console, contra gateways falsos que rodam no Mac, só no loopback, e que a VM alcança em 10.0.2.2. O usuário é
# criado e apagado pelo roteiro, e a VM volta com o usuário vpn no console. Nada na rede do Mac muda.
#
# Uso: windows/e2e.sh [--shutdown] [pasta]
#   --shutdown  no fim, desliga e liga a VM com uma Sessão no ar, e confere que o Helper a encerrou.
#   pasta       onde a árvore e o target ficam na VM (padrão e2e).
# Precisa de: jq e o cargo do rustup no PATH.
set -euo pipefail
cd "$(dirname "$0")/.."

shutdown=
[ "${1:-}" != --shutdown ] || { shutdown=1; shift; }
folder="${1:-e2e}"

tmp="$(mktemp -d)"
gateways=
started=
# O ssh roda em PowerShell.
step() { windows/vm.sh ssh "powershell -NoProfile -ExecutionPolicy Bypass -File $folder\\e2e.ps1 -Step $*"; }
finish() {
  status=$?
  [ -z "$started" ] || step cleanup || status=1
  [ -z "$gateways" ] || kill "$gateways" 2>/dev/null || true
  rm -rf "$tmp"
  exit "$status"
}
trap finish EXIT

helper="$(cargo test --manifest-path rust/Cargo.toml -p vpnconnect-helper --no-run --message-format=json |
  jq -r 'select(.executable != null and .profile.test) | .executable')"
VPNCONNECT_TEST_VM_PROFILE="$tmp/gateways.json" "$helper" --ignored --exact testing::fake_gateway::gateways_for_the_vm >/dev/null &
gateways=$!
disown
for _ in $(seq 100); do
  [ ! -s "$tmp/gateways.json" ] || break
  sleep 0.2
done
[ -s "$tmp/gateways.json" ] || { echo "e2e.sh: the fake gateways did not start" >&2; exit 1; }

windows/wintun.sh aarch64 "$tmp"
COPYFILE_DISABLE=1 tar czf "$tmp/rust.tgz" --exclude rust/target rust
windows/vm.sh start
windows/vm.sh ssh "New-Item -Force -ItemType Directory $folder | Out-Null"
for file in "$tmp/rust.tgz" "$tmp/gateways.json" "$tmp/wintun.dll" windows/vm/e2e.ps1 windows/vm/profiles.ps1; do
  windows/vm.sh put "$file" "$folder/$(basename "$file")"
done

# Daqui em diante há o que desfazer. Se o `setup` recusar uma VM que já tem o VPN Connect, o `cleanup` não toca em nada.
started=1
step setup
step run
step stop
if [ -n "$shutdown" ]; then
  step run -Phase leave
  windows/vm.sh stop
  windows/vm.sh start
  step booted
fi
