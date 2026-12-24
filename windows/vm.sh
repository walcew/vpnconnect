#!/bin/bash
# VM de Windows 11 ARM64 no Mac de desenvolvimento, para os testes e as capturas do Windows. QEMU
# com HVF, sem janela. A rede é a NAT de usuário do QEMU: nada dentro dela muda rota ou DNS do
# Mac, e a VM vê o Mac em 10.0.2.2. O usuário é o vpn, com login automático e a senha no pass
# (vpnconnect/windows-vm); o ssh entra pela chave ~/.ssh/id_ed25519, em 127.0.0.1:2223.
#
# Uso: windows/vm.sh create|start|stop|ssh [comando]|put <local> <remoto>|get <remoto> <local>
#                    |shot <arquivo.png>|open <programa> [argumentos]
#   create  baixa o que faltar, instala o Windows sem cliques e as ferramentas de build (vm/).
#   start   liga e espera o ssh. stop desliga o Windows e espera o QEMU sair.
#   ssh     roda um comando em PowerShell, como administrador.
#   put,get copiam arquivos e pastas.
#   shot    captura a tela pelo monitor do QEMU, sem passar pelo Windows.
#   open    abre um programa de janela na sessão do usuário (o ssh não tem área de trabalho).
#           Programa no PATH ou com o caminho inteiro; os argumentos, como numa linha do Windows.
# Precisa de: qemu 11 ou mais novo (brew), jq e pass. Disco, ISOs e sockets ficam em ~/VMs/vpnconnect-windows.
# Para refazer do zero, desligue a VM e apague o .qcow2 de lá.
set -euo pipefail
umask 077

NAME=vpnconnect-windows
HERE="$(cd "$(dirname "$0")" && pwd)"
DIR="$HOME/VMs/$NAME"
DISK="$DIR/$NAME.qcow2"
ISO="$DIR/$NAME-win11-arm64.iso"
TOOLS="$DIR/$NAME-utm-guest-tools.iso"
PORT=2223
SSHO=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$DIR/known_hosts" -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=15)

die() { echo "vm.sh: $*" >&2; exit 1; }
usage() { sed -n '/^# Uso:/,/^set /p' "$0" | sed '$d' >&2; exit 2; }
ssh_vm() { ssh -p "$PORT" "${SSHO[@]}" vpn@127.0.0.1 "$@"; }
scp_vm() { scp -r -q -P "$PORT" "${SSHO[@]}" "$@"; }
qmp() { printf '{"execute":"qmp_capabilities"}\n%s\n' "$1" | nc -U -w 3 "$DIR/qmp.sock" >/dev/null; }
# O nome na linha de comando confere que o pid ainda é o desta VM, e não um reaproveitado.
running() {
  [ -f "$DIR/qemu.pid" ] && [[ $(ps -ww -o command= -p "$(cat "$DIR/qemu.pid")") == *"-name $NAME "* ]]
}
# kernel-irqchip=off: com o controlador de interrupções do próprio HVF, o padrão do QEMU 11, o
# Windows fica ocioso à espera de interrupção e a instalação leva horas.
qemu() {
  local share
  share="$(brew --prefix qemu)/share/qemu"
  rm -f "$DIR/qmp.sock"
  qemu-system-aarch64 -name "$NAME" -M virt,highmem=on -accel hvf,kernel-irqchip=off -cpu host -smp 6 -m 8G -rtc base=localtime \
    -drive if=pflash,format=raw,readonly=on,file="$share/edk2-aarch64-code.fd" \
    -drive if=pflash,format=raw,file="$DIR/$NAME-efivars.fd" \
    -device "${GPU:-virtio-gpu-pci,xres=1920,yres=1080}" -device qemu-xhci -device usb-kbd -device usb-tablet \
    -drive if=none,id=hd,file="$DISK",discard=unmap -device nvme,drive=hd,serial=vpn0,bootindex=0 \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=n0 \
    -display none -qmp unix:"$DIR/qmp.sock",server=on,wait=off \
    -daemonize -pidfile "$DIR/qemu.pid" "$@"
}
# Espera o ssh e a área de trabalho do login automático, de que o open precisa.
# $1: quantas tentativas, uma a cada 15 s.
wait_up() {
  local tries=0
  until ssh_vm 'if (-not (Get-Process explorer -ErrorAction Ignore)) { exit 1 }' >/dev/null 2>&1; do
    tries=$((tries + 1))
    running || die "QEMU is not running"
    [ "$tries" -le "$1" ] || die "ssh did not answer"
    sleep 15
  done
  echo "vm.sh: $NAME is up (ssh -p $PORT vpn@127.0.0.1)"
}
# A ISO oficial, pelos mesmos pedidos que o Fido (github.com/pbatard/Fido) faz aos servidores da
# Microsoft; o Fido em si só roda no Windows. O SHA-256 tem que estar na página de download.
download_iso() {
  local ua='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36'
  local page=https://www.microsoft.com/en-us/software-download/windows11arm64
  local api=https://www.microsoft.com/software-download-connector/api
  local org=y6jn8c31 instance=560dc9f3-1aa5-4a2f-b63c-9e18f8d0e175
  local sid mdt w rticks query sku url sha
  local help="get the Windows 11 ARM64 ISO (English) at $page and save it as $ISO"
  local get=(curl -fsS -A "$ua")
  sid="$(uuidgen | tr '[:upper:]' '[:lower:]')"
  # Sem estes três pedidos a Microsoft recusa a sessão.
  "${get[@]}" -o /dev/null "https://vlscppe.microsoft.com/tags?org_id=$org&session_id=$sid"
  mdt="$("${get[@]}" "https://ov-df.microsoft.com/mdt.js?instanceId=$instance&PageId=si&session_id=$sid")"
  w="$(sed -nE 's/.*[?&]w=([A-F0-9]+).*/\1/p' <<<"$mdt" | sed -n 1p)"
  rticks="$(sed -nE 's/.*rticks="\+?([0-9]+).*/\1/p' <<<"$mdt" | sed -n 1p)"
  "${get[@]}" -o /dev/null "https://ov-df.microsoft.com/?session_id=$sid&CustomerId=$instance&PageId=si&w=$w&mdt=$(date +%s)000&rticks=$rticks"
  query="profile=606624d44113&friendlyFileName=undefined&Locale=en-US&sessionID=$sid"
  # 3816: a ISO ARM64 com as várias edições.
  sku="$("${get[@]}" "$api/getskuinformationbyproductedition?$query&productEditionId=3816&SKU=undefined" |
    jq -r '.Skus[] | select(.Language == "English") | .Id')"
  url="$("${get[@]}" -H 'Referer: https://www.microsoft.com/software-download/windows11' \
    "$api/GetProductDownloadLinksBySku?$query&productEditionId=undefined&SKU=$sku" |
    jq -r '.ProductDownloadOptions[] | select(.DownloadType == 2) | .Uri')" ||
    die "Microsoft refused the automatic download; $help"
  [ -n "$url" ] || die "Microsoft refused the automatic download; $help"
  echo "vm.sh: downloading the Windows 11 ARM64 ISO"
  curl -fsSL -o "$ISO.part" "$url"
  sha="$(shasum -a 256 "$ISO.part" | cut -d' ' -f1)"
  page="$("${get[@]}" "$page")"
  grep -qi "$sha" <<<"$page" || die "the ISO SHA-256 $sha is not in Microsoft's list ($ISO.part)"
  mv "$ISO.part" "$ISO"
}
create() {
  local tool mount password template share
  for tool in qemu-system-aarch64 qemu-img jq pass; do
    command -v "$tool" >/dev/null || die "$tool is not installed"
  done
  [ -f ~/.ssh/id_ed25519.pub ] || die "missing ~/.ssh/id_ed25519.pub"
  [ ! -e "$DISK" ] || die "the VM already exists ($DISK)"
  mkdir -p "$DIR"
  [ -f "$ISO" ] || download_iso
  if [ ! -f "$TOOLS" ]; then
    # Os drivers virtio (rede e vídeo), empacotados pelo projeto UTM.
    curl -fsSL -o "$TOOLS.part" https://getutm.app/downloads/utm-guest-tools-latest.iso
    mv "$TOOLS.part" "$TOOLS"
  fi
  [ -f "${PASSWORD_STORE_DIR:-$HOME/.password-store}/vpnconnect/windows-vm.gpg" ] ||
    pass generate -n vpnconnect/windows-vm 24 >/dev/null

  # A ISO de configuração leva a senha: fica fora do git e é apagada quando o create sai.
  trap 'rm -rf "$DIR/config" "$DIR/config.iso"' EXIT
  rm -rf "$DIR/config" "$DIR/config.iso" "$DIR/known_hosts"
  mkdir "$DIR/config"
  cp "$HERE/vm/setup.ps1" "$DIR/config/"
  cp ~/.ssh/id_ed25519.pub "$DIR/config/authorized_keys"
  # Só o instalador das ferramentas: a ISO delas traz um Autounattend.xml que o Windows poderia ler
  # no lugar do nosso.
  mount="$(hdiutil attach -readonly -nobrowse "$TOOLS" | tail -1 | awk -F'\t' '{print $NF}')"
  cp "$mount"/utm-guest-tools-*.exe "$DIR/config/"
  hdiutil detach -quiet "$mount"
  # Só por comandos internos do bash: a senha não aparece em linha de comando nenhuma.
  password="$(pass show vpnconnect/windows-vm)"
  password="${password%%$'\n'*}"
  [[ $password =~ ^[[:alnum:]]+$ ]] || die "the password in pass must be alphanumeric"
  template="$(<"$HERE/vm/autounattend.xml")"
  printf '%s\n' "${template//@PASSWORD@/$password}" >"$DIR/config/autounattend.xml"
  hdiutil makehybrid -quiet -iso -joliet -default-volume-name VPNCONFIG -o "$DIR/config.iso" "$DIR/config"
  rm -rf "$DIR/config"

  share="$(brew --prefix qemu)/share/qemu"
  cp "$share/edk2-aarch64-vars.fd" "$DIR/$NAME-efivars.fd"
  qemu-img create -q -f qcow2 "$DISK" 64G
  # O instalador não tem driver do virtio-gpu: instala no ramfb. A ISO vem depois do disco: vazio, o
  # firmware o pula; com a ISO na frente, o reinício no meio da instalação pode travar nela.
  GPU=ramfb qemu -drive if=none,id=cd0,media=cdrom,readonly=on,file="$ISO" -device usb-storage,drive=cd0,bootindex=1 \
    -drive if=none,id=cd1,media=cdrom,readonly=on,file="$DIR/config.iso" -device usb-storage,drive=cd1
  # "Press any key to boot from CD or DVD": sem tecla o UEFI pula a ISO. Espaço por 15 s numa
  # conexão só; depois o instalador já abriu e o espaço apertaria um botão dele. O -w do nc tem que
  # passar do intervalo entre as teclas, ou ele fecha a conexão no meio.
  {
    echo '{"execute":"qmp_capabilities"}'
    for _ in $(seq 15); do
      sleep 1
      echo '{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"spc"}]}}'
    done
  } | nc -U -w 5 "$DIR/qmp.sock" >/dev/null
  echo "vm.sh: installing Windows"
  wait_up 240
  # Religa sem as ISOs e já no virtio-gpu.
  "$0" stop
  rm -f "$DIR/config.iso"
  "$0" start
  scp_vm "$HERE/vm/resolution.ps1" vpn@127.0.0.1:resolution.ps1
  open_window powershell.exe -NoProfile -WindowStyle Hidden -File resolution.ps1
  echo "vm.sh: installing the build tools"
  scp_vm "$HERE/vm/tools.ps1" vpn@127.0.0.1:tools.ps1
  ssh_vm '.\tools.ps1'
  # Religa para o PATH novo valer no ssh.
  "$0" stop
  "$0" start
  ssh_vm 'cargo --version'
}
# Aspas simples do PowerShell.
psq() { printf "'%s'" "$(printf %s "$1" | sed "s/'/''/g")"; }
open_window() {
  local program="$1"
  shift
  # Uma tarefa agendada interativa é o caminho do ssh até a área de trabalho do usuário.
  ssh_vm "\$ErrorActionPreference = 'Stop'
    \$action = @{ Execute = $(psq "$program"); WorkingDirectory = \$env:USERPROFILE }
    \$arguments = $(psq "$*")
    if (\$arguments) { \$action.Argument = \$arguments }
    \$task = New-ScheduledTask -Action (New-ScheduledTaskAction @action) \`
      -Principal (New-ScheduledTaskPrincipal -UserId \$env:USERNAME -LogonType Interactive) \`
      -Settings (New-ScheduledTaskSettingsSet -MultipleInstances Parallel)
    Register-ScheduledTask vpnconnect-open -InputObject \$task -Force | Out-Null
    Start-ScheduledTask vpnconnect-open
    Start-Sleep 2
    \$result = (Get-ScheduledTaskInfo vpnconnect-open).LastTaskResult
    if (\$result -notin 0, 267009) { throw ('the program did not start: task result {0}' -f \$result) }"
}

case "${1:-}" in
  create) create ;;
  start)
    running || qemu
    wait_up 40
    ;;
  stop)
    running || exit 0
    ssh_vm 'Stop-Computer -Force' || qmp '{"execute":"system_powerdown"}'
    # Cinco minutos: o Windows pode estar terminando atualizações. Depois, o QEMU é encerrado.
    for _ in $(seq 150); do
      running || exit 0
      sleep 2
    done
    echo "vm.sh: Windows did not shut down in 300 s, killing QEMU" >&2
    kill "$(cat "$DIR/qemu.pid")"
    ;;
  ssh) shift; ssh_vm "$@" ;;
  put) [ $# -eq 3 ] || usage; scp_vm "$2" "vpn@127.0.0.1:$3" ;;
  get) [ $# -eq 3 ] || usage; scp_vm "vpn@127.0.0.1:$2" "$3" ;;
  shot)
    [ $# -eq 2 ] || usage
    # O QEMU grava o arquivo a partir do próprio diretório: o caminho vai absoluto.
    out="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
    rm -f "$out"
    qmp "{\"execute\":\"screendump\",\"arguments\":{\"filename\":\"$out\",\"format\":\"png\"}}"
    [ -s "$out" ] || die "no screenshot written to $out"
    ;;
  open) [ $# -ge 2 ] || usage; shift; open_window "$@" ;;
  *) usage ;;
esac
