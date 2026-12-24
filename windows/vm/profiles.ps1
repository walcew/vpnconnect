# Os Profiles fictícios dos testes na VM e das capturas da casca, um de cada tipo de login. Sem -Gateways, apontam
# para um nome que não existe. Com o JSON dos gateways falsos (windows/e2e.sh), apontam para eles, com o certificado
# confiado e a senha salva. Roda de novo sem repetir: apaga antes os que têm os mesmos nomes.
# Com VPNCONNECT_TEST_HOME (e o vpnconnect.exe de debug), ficam fora dos Profiles de quem roda.
#
# Uso: powershell -File profiles.ps1 -Cli <vpnconnect.exe> [-Gateways <gateways.json>]
param([Parameter(Mandatory)][string]$Cli, [string]$Gateways)
$ErrorActionPreference = 'Stop'
# O script apaga os Profiles com os mesmos nomes, com a senha salva: fora da VM, só num diretório de teste.
if (-not $env:VPNCONNECT_TEST_HOME -and (Get-CimInstance Win32_ComputerSystem).Manufacturer -ne 'QEMU') {
    throw 'set VPNCONNECT_TEST_HOME: outside the VM this script would replace your own Profiles'
}
$fake = if ($Gateways) { Get-Content -Raw $Gateways | ConvertFrom-Json }

function Invoke-Cli {
    $output = & $Cli @args
    if ($LASTEXITCODE -ne 0) { throw "vpnconnect $($args[0..1] -join ' ') exited with $LASTEXITCODE" }
    $output
}

# $gateway: a chave no JSON; $login: fortinet, checkpoint ou o nada de quem não salva senha; $trust: confia no certificado.
function Add-Profile([string]$name, [string]$gateway, [string]$login, [bool]$trust, [string[]]$options) {
    $address = if ($fake) { '--host', $fake.$gateway.host, '--port', $fake.$gateway.port } else { '--host', 'vpn.example' }
    $old = Invoke-Cli profile ls '--json' | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.name -eq $name }
    if ($old) { Invoke-Cli profile rm $old.id | Out-Null }
    Invoke-Cli profile add '--name' $name @address @options | Out-Null
    if (-not $fake) { return }
    if ($trust) { Invoke-Cli profile trust $name $fake.$gateway.digest | Out-Null }
    $password = @{ fortinet = $fake.logins.password; checkpoint = $fake.logins.checkpoint_password }[$login]
    if (-not $password) { return }
    # Fora do Invoke-Cli: uma função não repassa ao programa o que chega a ela pelo pipe.
    $password | & $Cli profile set-password $name --password-stdin | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "vpnconnect profile set-password exited with $LASTEXITCODE" }
}

$user = if ($fake) { $fake.logins.username } else { 'alice' }
$cpUser = if ($fake) { $fake.logins.checkpoint_username } else { 'alice' }
$option = if ($fake) { $fake.logins.checkpoint_option } else { 'vpn_Standard' }
$idp = if ($fake) { $fake.logins.checkpoint_idp_option } else { 'vpn_Corp_SSO' }

Add-Profile 'Fortinet' password fortinet $true '--username', $user
Add-Profile 'Fortinet OTP' otp fortinet $true '--username', $user, '--otp-required'
Add-Profile 'Fortinet SAML' saml '' $true '--auth', 'saml'
Add-Profile 'Fortinet Full Tunnel' full_tunnel fortinet $true '--username', $user
Add-Profile 'Check Point Password' checkpoint_password checkpoint $true '--engine', 'checkpoint', '--auth', 'password', '--username', $cpUser, '--realm', $option
Add-Profile 'Check Point SAML' checkpoint_saml '' $true '--engine', 'checkpoint', '--realm', $idp
# Acentos, reticências e um nome que não cabe na lista, sem certificado confiado. O arquivo fica em ASCII: o Windows
# PowerShell lê um .ps1 sem marca na página de código do Windows.
$long = "Filial S$([char]0xE3)o Paulo$([char]0x2026) conex$([char]0xE3)o com um nome comprido demais para a lista"
Add-Profile $long password fortinet $false '--username', $user

Invoke-Cli profile ls
