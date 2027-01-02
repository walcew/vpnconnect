#!/bin/bash
# O roteiro da queda da rede no Windows, dentro da VM (windows/vm.sh): com uma Sessão contra um gateway
# falso, a placa de rede perde a rede e a recupera. Com a Reconexão automática, a Sessão volta; sem ela, termina.
# O gateway roda no Mac, só no loopback, e a VM o alcança em 10.0.2.2: a queda corta o caminho de verdade.
# Nada na rede do Mac muda. A queda corta também o ssh: o teste roda numa tarefa do Windows, e outra religa a rede.
#
# Uso: windows/network-drop.sh [fortinet|openvpn|openvpn-tcp], com a VM ligada; sem argumento, o Fortinet.
# Precisa de: jq e o cargo do rustup no PATH.
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-fortinet}" in
  fortinet) fake=fake_gateway::gateway_for_the_vm ;;
  openvpn) fake=fake_openvpn::gateway_for_the_vm ;;
  openvpn-tcp) fake=fake_openvpn::tcp_gateway_for_the_vm ;;
  *) echo "usage: windows/network-drop.sh [fortinet|openvpn|openvpn-tcp]" >&2; exit 2 ;;
esac

tmp="$(mktemp -d)"
gateway=
trap '[ -z "$gateway" ] || kill "$gateway" 2>/dev/null || true; rm -rf "$tmp"' EXIT

helper="$(cargo test --manifest-path rust/Cargo.toml -p vpnconnect-helper --no-run --message-format=json |
  jq -r 'select(.executable != null and .profile.test) | .executable')"
VPNCONNECT_TEST_VM_PROFILE="$tmp/profile.json" "$helper" --ignored --exact "testing::$fake" >/dev/null &
gateway=$!
disown
for _ in $(seq 50); do
  [ ! -s "$tmp/profile.json" ] || break
  sleep 0.2
done

windows/wintun.sh aarch64 "$tmp"
tar czf "$tmp/rust.tgz" --exclude rust/target rust
windows/vm.sh ssh 'New-Item -Force -ItemType Directory network-drop | Out-Null'
for file in "$tmp/rust.tgz" "$tmp/profile.json" "$tmp/wintun.dll" windows/vm/network-drop.ps1; do
  windows/vm.sh put "$file" "network-drop/$(basename "$file")"
done
windows/vm.sh ssh 'powershell -NoProfile -ExecutionPolicy Bypass -File network-drop\network-drop.ps1 start'
# O ssh cai com a rede e volta com ela.
for _ in $(seq 30); do
  sleep 5
  if windows/vm.sh ssh 'if (-not (Test-Path network-drop\exit-code)) { exit 1 }' 2>/dev/null; then
    windows/vm.sh ssh 'powershell -NoProfile -ExecutionPolicy Bypass -File network-drop\network-drop.ps1 finish'
    exit
  fi
done
echo "network-drop.sh: no result from the VM" >&2
exit 1
