# A parte do windows/e2e.sh que roda dentro da VM.
#   setup    pelo ssh, elevado: compila, instala o Helper em Program Files, cria um usuário comum e o põe no console.
#   run      pelo ssh: roda o `user` numa tarefa desse usuário e mostra o resultado.
#   user     o percurso pela CLI, como o usuário comum. Com -Phase leave, só deixa uma Sessão no ar.
#   stop     pelo ssh: para o serviço com a Sessão no ar e confere que a rede voltou.
#   booted   pelo ssh, depois de desligar e ligar a VM com a Sessão no ar: confere o mesmo.
#   cleanup  pelo ssh: tira o Helper, o usuário e o que o roteiro pôs, e devolve o console ao usuário da VM.
#   signal   o que o `user` usa para mandar o Ctrl+C e fechar um console.
param(
    [Parameter(Mandatory)][ValidateSet('setup', 'run', 'user', 'stop', 'booted', 'cleanup', 'signal')][string]$Step,
    [ValidateSet('all', 'leave')][string]$Phase = 'all',
    [int]$Target,
    [ValidateSet('ctrlc', 'close')][string]$Signal
)
$ErrorActionPreference = 'Stop'
if ((Get-CimInstance Win32_ComputerSystem).Manufacturer -ne 'QEMU') { throw 'this script only runs inside the VM' }

$user = 'vpne2e'
$shared = 'C:\Users\Public\vpnconnect-e2e'
$installed = 'C:\Program Files\VPN Connect'
$cli = "$installed\vpnconnect.exe"
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$data = "$env:ProgramData\VPN Connect"
$script:failed = 0

function Log($line) {
    if ($Step -eq 'user') { Add-Content -Encoding UTF8 "$shared\user.log" $line } else { Write-Output $line }
}

function Check($what, $condition, $detail) {
    if ($condition) { Log "ok    $what" } else { Log "FAIL  $what $detail"; $script:failed++ }
}

# O console da VM é do usuário do explorer.
function Wait-Console($name) {
    for ($i = 0; $i -lt 90; $i++) {
        if (Get-Process explorer -IncludeUserName -ErrorAction Ignore | Where-Object { $_.UserName -like "*\$name" }) { return }
        Start-Sleep 2
    }
    throw "$name did not log on at the console"
}

# Faz do próximo logon automático o deste usuário e sai do que está no console. Sem -Password, o Windows usa a senha
# que a instalação da VM guardou, a do usuário vpn.
function Switch-Console($name, $password) {
    Set-ItemProperty $winlogon DefaultUserName $name
    if ($password) { Set-ItemProperty $winlogon DefaultPassword $password }
    else { Remove-ItemProperty $winlogon DefaultPassword -ErrorAction Ignore }
    Set-ItemProperty $winlogon ForceAutoLogon '1'
    logoff.exe console
    Wait-Console $name
    Remove-ItemProperty $winlogon ForceAutoLogon
}

function Get-VpnNetwork {
    $rules = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
    [pscustomobject]@{
        Adapter = @(Get-NetAdapter -Name 'VPN Connect' -ErrorAction Ignore).Count
        Routes = @(Get-NetRoute -InterfaceAlias 'VPN Connect' -AddressFamily IPv4 -ErrorAction Ignore).Count
        Gateway = @(Get-NetRoute -DestinationPrefix '10.0.2.2/32' -ErrorAction Ignore).Count
        Dns = @(Get-ChildItem $rules -ErrorAction Ignore | Where-Object { $_.PSChildName -like 'VPNConnect-*' }).Count
        Saved = [int](Test-Path "$data\session-state.json")
    }
}

function Check-Undone($when) {
    $now = Get-VpnNetwork
    foreach ($part in 'Adapter', 'Routes', 'Gateway', 'Dns', 'Saved') { Check "$($when): no $part left" ($now.$part -eq 0) "($($now.$part))" }
}

function Check-Ended($log, $when) {
    $text = Get-Content -Raw $log
    Check "$($when): the Helper ended the session" ($text -match 'shutdown: ending the active session') $log
    Check "$($when): logged out from the gateway" ($text -match '(?s)shutdown: ending the active session.*logged out') $log
}

# Aspas na linha de comando.
function Join-Arguments([string[]]$arguments) {
    ($arguments | ForEach-Object { if ($_ -match '^$|[\s"]') { '"' + $_ + '"' } else { $_ } }) -join ' '
}

# Roda a CLI até o fim, com as duas saídas em UTF-8 e o código de saída.
function Run {
    $info = New-Object Diagnostics.ProcessStartInfo $cli, (Join-Arguments $args)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = $info.StandardErrorEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::Start($info)
    $errors = $process.StandardError.ReadToEndAsync()
    # Também assíncrona: lida aqui até o fim, o prazo nunca venceria.
    $output = $process.StandardOutput.ReadToEndAsync()
    if (-not $process.WaitForExit(60000)) {
        $process.Kill()
        $process.WaitForExit()
        Check "no answer in 60 s: vpnconnect $args" $false
    }
    [pscustomobject]@{ Code = $process.ExitCode; Out = $output.Result; Err = $errors.Result }
}

# Roda a CLI com --json e confere o código de saída e, num erro, o `code`.
function Expect($what, $exit, $errorCode, [string[]]$arguments) {
    $result = Run @arguments '--json'
    $code = if ($errorCode) { try { ($result.Err.Trim() -split "`n")[-1] | ConvertFrom-Json | ForEach-Object { $_.error.code } } catch { } }
    Check $what ($result.Code -eq $exit -and "$code" -eq "$errorCode") "(exit $($result.Code): $($result.Err.Trim()))"
    if ($result.Out) { $result.Out | ConvertFrom-Json }
}

function Start-Cli($name, [string[]]$arguments) {
    $process = Start-Process $cli (Join-Arguments $arguments) -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput "$shared\$name.out" -RedirectStandardError "$shared\$name.err"
    # Sem ler o Handle aqui, o ExitCode vem vazio.
    $null = $process.Handle
    $process
}

function Wait-Text($name, $pattern) {
    for ($i = 0; $i -lt 150; $i++) {
        if ((Get-Content -Raw "$shared\$name" -ErrorAction Ignore) -match $pattern) { return $true }
        Start-Sleep -Milliseconds 200
    }
    $false
}

function Check-Exit($what, $process, $exit, $name) {
    if (-not $process.WaitForExit(30000)) { $process.Kill() }
    $process.WaitForExit()
    $detail = if ($name) { Get-Content -Raw "$shared\$name.err" -ErrorAction Ignore }
    Check $what ($process.ExitCode -eq $exit) "(exit $($process.ExitCode): $detail)"
}

function Wait-State($state) {
    for ($i = 0; $i -lt 100; $i++) {
        if (((Run status '--json').Out | ConvertFrom-Json).state -eq $state) { return $true }
        Start-Sleep -Milliseconds 200
    }
    $false
}

# O login pelo navegador: o `connect` espera, e o curl faz o papel do IdP, que chama o Helper no loopback.
function Test-Browser($what, $name, $callback, [switch]$OpenBrowser) {
    Remove-Item "$shared\saml.out", "$shared\saml.err" -ErrorAction Ignore
    $flags = @('connect', $name, '--json')
    if (-not $OpenBrowser) { $flags += '--no-browser' }
    $connect = Start-Cli saml $flags
    Check "$($what): prints the login URL" (Wait-Text saml.err 'Log in through the browser: https?://')
    if ($OpenBrowser) {
        $opened = $false
        for ($i = 0; $i -lt 100 -and -not $opened; $i++) {
            $opened = [bool](Get-Process msedge -ErrorAction Ignore | Where-Object { $_.SessionId -eq (Get-Process -Id $PID).SessionId })
            Start-Sleep -Milliseconds 200
        }
        Check "$($what): opens the default browser" $opened
    }
    curl.exe -s -o NUL $callback
    Check-Exit "$($what): connect exits 0" $connect 0 saml
    Check "$($what): status is connected" (((Run status '--json').Out | ConvertFrom-Json).state -eq 'connected')
    Expect "$($what): disconnect" 0 '' disconnect | Out-Null
    if ($OpenBrowser) { Get-Process msedge -ErrorAction Ignore | Stop-Process -Force -ErrorAction Ignore }
}

function Send-Signal($process, $signal) {
    $sender = Start-Process powershell.exe -PassThru -Wait -WindowStyle Hidden -ArgumentList `
        "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Step signal -Target $($process.Id) -Signal $signal"
    Check "sends $signal" ($sender.ExitCode -eq 0)
}

$console = @'
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool FreeConsole();
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool AttachConsole(uint process);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(System.IntPtr handler, bool add);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint e, uint group);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern System.IntPtr GetConsoleWindow();
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool PostMessage(System.IntPtr window, uint message, System.IntPtr w, System.IntPtr l);
'@

function Test-User {
    Set-Location $env:USERPROFILE
    $fake = Get-Content -Raw "$shared\gateways.json" | ConvertFrom-Json
    $logins = $fake.logins
    if ($Phase -eq 'leave') {
        Expect 'connects in full tunnel and leaves the session up' 0 '' connect, 'Fortinet Full Tunnel' | Out-Null
        return
    }

    $admins = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    Check 'runs without administrator rights' (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole($admins))
    $helper = Expect 'helper status' 0 '' helper, status
    Check 'the Helper is installed, running and of this version' ($helper.installed -and $helper.running -and $helper.version -and -not $helper.needs_update)
    $made = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$shared\profiles.ps1" -Cli $cli -Gateways "$shared\gateways.json"
    Check 'creates the fictitious Profiles' ($LASTEXITCODE -eq 0 -and $made.Count -eq 8) "($made)"
    $long = (Expect 'profile ls' 0 '' profile, ls | ForEach-Object { $_ } | Where-Object { $_.name -like 'Filial*' }).name

    # Recusas e códigos da tabela de saída.
    Expect 'missing argument is INVALID_ARGUMENT' 255 INVALID_ARGUMENT connect | Out-Null
    Expect 'unknown Profile is PROFILE_NOT_FOUND' 1 PROFILE_NOT_FOUND connect, Nope | Out-Null
    Expect 'OTP Profile without --otp is OTP_REQUIRED' 1 OTP_REQUIRED connect, 'Fortinet OTP' | Out-Null
    Expect 'otp with no login waiting is NO_OTP_PENDING' 1 NO_OTP_PENDING otp, '000000' | Out-Null
    Expect 'untrusted gateway is CERT_UNTRUSTED' 1 CERT_UNTRUSTED connect, $long | Out-Null
    Expect 'trust the certificate' 0 '' profile, trust, $long, $fake.password.digest | Out-Null
    'wrong' | & $cli profile set-password Fortinet --password-stdin | Out-Null
    Expect 'wrong password is LOGIN_FAILED' 1 LOGIN_FAILED connect, Fortinet | Out-Null
    $logins.password | & $cli profile set-password Fortinet --password-stdin | Out-Null
    Expect 'disconnect without a session' 0 '' disconnect | Out-Null

    # Senha, com o `watch` acompanhando.
    $watch = Start-Cli watch 'watch'
    Check 'watch starts' (Wait-Text watch.out '"event":"state"')
    $state = Expect 'connect with a password' 0 '' connect, Fortinet
    Check 'connect prints the session' ($state.state -eq 'connected' -and $state.ip -and -not $state.full_tunnel)
    Expect 'second connect is SESSION_ACTIVE' 1 SESSION_ACTIVE connect, Fortinet | Out-Null
    $state = Expect 'status' 0 '' status
    Check 'status shows the Profile' ($state.profile.name -eq 'Fortinet')
    Check 'watch sees the session' (Wait-Text watch.out '"state":"connected"')
    $state = Expect 'disconnect' 0 '' disconnect
    Check 'disconnect prints disconnected' ($state.state -eq 'disconnected')
    Send-Signal $watch ctrlc
    Check-Exit 'Ctrl+C stops watch with 130' $watch 130 'watch'

    $state = Expect 'connect with a password and an OTP' 0 '' connect, 'Fortinet OTP', '--otp', $logins.otp
    Check 'the OTP session is up' ($state.state -eq 'connected')
    Expect 'disconnect' 0 '' disconnect | Out-Null

    Test-Browser 'Fortinet SAML' 'Fortinet SAML' "http://127.0.0.1:$($fake.saml.sso_port)/?id=$($logins.saml_id)"
    Test-Browser 'Fortinet SAML opening the browser' 'Fortinet SAML' "http://127.0.0.1:$($fake.saml.sso_port)/?id=$($logins.saml_id)" -OpenBrowser
    Test-Browser 'Check Point SAML' 'Check Point SAML' "http://127.0.0.1:7779/$($logins.idp_code)"

    # Sem a opção de login no Profile, o gateway com várias devolve a lista; a gravada conecta logo abaixo.
    Expect 'profile edit clears the login option' 0 '' profile, edit, 'Check Point Password', '--realm', '' | Out-Null
    Expect 'several login options is LOGIN_OPTION_REQUIRED' 1 LOGIN_OPTION_REQUIRED connect, 'Check Point Password' | Out-Null
    Expect 'profile edit saves the login option' 0 '' profile, edit, 'Check Point Password', '--realm', $logins.checkpoint_option | Out-Null

    # Check Point por senha: o gateway pede o código, que vai por outro comando.
    $connect = Start-Cli otp 'connect', 'Check Point Password', '--json'
    Check 'the gateway prompt reaches stderr' (Wait-Text otp.err 'The gateway asks for an OTP: ')
    Expect 'otp sends the code' 0 '' otp, $logins.checkpoint_otp | Out-Null
    Check-Exit 'connect with the gateway OTP exits 0' $connect 0 'otp'
    Expect 'disconnect' 0 '' disconnect | Out-Null

    $result = Run connect 'Fortinet Full Tunnel'
    Check 'full tunnel connects with a warning' ($result.Code -eq 0 -and $result.Err -match 'warning: full tunnel') "($($result.Code): $($result.Err))"
    Check 'status says full tunnel' ((Run status).Out -match 'all of this machine')
    Expect 'disconnect' 0 '' disconnect | Out-Null

    # Login pendente: prazo, cancelamento de outro comando, Ctrl+C e o console fechado.
    Expect 'login not answered is TIMEOUT' 1 TIMEOUT connect, 'Fortinet SAML', '--no-browser', '--timeout', '3' | Out-Null
    $connect = Start-Cli cancel 'connect', 'Fortinet SAML', '--no-browser', '--json'
    Check 'login is pending' (Wait-State 'waiting-saml')
    Expect 'disconnect cancels the login' 0 '' disconnect | Out-Null
    Check-Exit 'the cancelled connect exits 1' $connect 1 'cancel'
    Check 'the cancelled connect says CONNECT_CANCELLED' (Wait-Text cancel.err 'CONNECT_CANCELLED')

    Add-Type -Namespace E2E -Name Console -MemberDefinition $console
    # O "ignorar Ctrl+C" passa aos processos filhos: a tarefa não pode tê-lo ligado.
    $null = [E2E.Console]::SetConsoleCtrlHandler([IntPtr]::Zero, $false)
    $connect = Start-Cli ctrlc 'connect', 'Fortinet SAML', '--no-browser'
    Check 'login is pending before Ctrl+C' (Wait-State 'waiting-saml')
    Send-Signal $connect ctrlc
    Check-Exit 'Ctrl+C ends connect with 130' $connect 130 'ctrlc'
    Check 'Ctrl+C cancels the login' (Wait-State 'disconnected')

    # O conhost, e não o terminal padrão, dá uma janela que dá para fechar.
    Start-Process conhost.exe "`"$cli`" connect `"Fortinet SAML`" --no-browser"
    Check 'login is pending before closing the console' (Wait-State 'waiting-saml')
    $connect = @(Get-Process vpnconnect)[0]
    $null = $connect.Handle
    Send-Signal $connect close
    Check-Exit 'closing the console ends connect with 130' $connect 130
    Check 'closing the console cancels the login' (Wait-State 'disconnected')

    # Demais comandos.
    Expect 'settings show' 0 '' settings, show | Out-Null
    Expect 'settings set' 0 '' settings, set, auto-reconnect, off | Out-Null
    Expect 'settings set back' 0 '' settings, set, auto-reconnect, on | Out-Null
    Expect 'profile show' 0 '' profile, show, Fortinet | Out-Null
    Expect 'profile edit' 0 '' profile, edit, Fortinet, '--route', 10.9.0.0/16 | Out-Null
    Expect 'profile edit clears the routes' 0 '' profile, edit, Fortinet, '--clear-routes' | Out-Null
    $skill = Run skill
    Check 'skill speaks of Windows' ($skill.Code -eq 0 -and $skill.Out -match '%APPDATA%' -and $skill.Out -notmatch 'Keychain|macOS')
    Expect 'skill install' 0 '' skill, install | Out-Null

    # A leitura no PowerShell e no Prompt de Comando, na página de código do console desta sessão.
    Log "console code page $([Console]::OutputEncoding.CodePage)"
    & $cli profile ls > "$shared\ps.txt"
    Check 'PowerShell redirects accents and ellipsis' ((Get-Content -Raw "$shared\ps.txt").Contains($long))
    cmd.exe /c "`"$cli`" profile ls > `"$shared\cmd.txt`""
    Check 'Command Prompt redirects accents and ellipsis' ((Get-Content -Raw -Encoding UTF8 "$shared\cmd.txt").Contains($long))
    $listed = & $cli profile ls --json | ConvertFrom-Json | ForEach-Object { $_ }
    Check 'PowerShell reads the JSON' ([bool]($listed | Where-Object { $_.name -ceq $long }))
    Expect 'connect the Profile with the long name' 0 '' connect, $long | Out-Null
    Check 'PowerShell captures status with accents' (((& $cli status) -join "`n").Contains($long))
    Expect 'disconnect' 0 '' disconnect | Out-Null
    $ErrorActionPreference = 'Continue'
    $missing = "N$([char]0xE3)o existe$([char]0x2026)"
    $message = (& $cli profile show $missing 2>&1 | ForEach-Object { "$_" }) -join "`n"
    $ErrorActionPreference = 'Stop'
    Check 'PowerShell reads an error with accents' ($message.Contains($missing)) "($message)"

    Expect 'profile rm' 0 '' profile, rm, $long | Out-Null
    Expect 'connects in full tunnel and leaves the session up' 0 '' connect, 'Fortinet Full Tunnel' | Out-Null
}

switch ($Step) {
    setup {
        if ((Get-Service VPNConnectHelper -ErrorAction Ignore) -or (Test-Path $installed)) {
            throw 'the VM already has VPN Connect: run the cleanup step or uninstall it first'
        }
        if (Get-LocalUser $user -ErrorAction Ignore) { throw "the user $user already exists: run the cleanup step first" }
        New-Item -Force -ItemType Directory $shared | Out-Null
        Set-Content "$shared\owned" 'created by windows/e2e.sh'
        Set-Location $PSScriptRoot
        # O -m troca a data dos arquivos, para o cargo recompilar.
        tar -xmf rust.tgz
        # O PowerShell trata como erro o que o cargo escreve na stderr: quem junta as duas saídas é o cmd.
        cmd /c 'cargo build --manifest-path rust\Cargo.toml -p vpnconnect-core -p vpnconnect-helper --bin vpnconnect --bin vpnconnect-helper 2>&1' |
            Select-Object -Last 3
        if ($LASTEXITCODE -ne 0) { throw 'the build failed' }
        New-Item -ItemType Directory $installed | Out-Null
        Copy-Item rust\target\debug\vpnconnect.exe, rust\target\debug\vpnconnect-helper.exe, wintun.dll $installed
        & $cli helper install
        if ($LASTEXITCODE -ne 0) { throw 'helper install failed' }

        $bytes = New-Object byte[] 24
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $password = [Convert]::ToBase64String($bytes) + 'aA1!'
        New-LocalUser $user -Password (ConvertTo-SecureString $password -AsPlainText -Force) -AccountNeverExpires | Out-Null
        Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
        Copy-Item e2e.ps1, profiles.ps1, gateways.json $shared
        icacls $shared /grant "$($user):(OI)(CI)M" | Out-Null
        Switch-Console $user $password
        Log "$user is at the console"
    }
    run {
        Remove-Item "$shared\exit-code", "$shared\user.log" -ErrorAction Ignore
        $action = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File $shared\e2e.ps1 -Step user -Phase $Phase"
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive
        Register-ScheduledTask vpnconnect-e2e -Action $action -Principal $principal -Force | Out-Null
        # No primeiro logon o perfil ainda está sendo montado.
        Start-Sleep 10
        Start-ScheduledTask vpnconnect-e2e
        for ($i = 0; $i -lt 300 -and -not (Test-Path "$shared\exit-code"); $i++) { Start-Sleep 2 }
        Get-Content "$shared\user.log" -Encoding UTF8
        if (-not (Test-Path "$shared\exit-code")) { throw 'the user step did not finish' }
        $script:failed = [int](Get-Content "$shared\exit-code")
    }
    user {
        $code = 1
        try {
            Test-User
            $code = $script:failed
        } catch {
            Log "FAIL  $($_.Exception.Message) $($_.ScriptStackTrace)"
        } finally {
            Set-Content "$shared\exit-code" $code
        }
    }
    stop {
        $before = Get-VpnNetwork
        foreach ($part in 'Adapter', 'Routes', 'Gateway', 'Dns', 'Saved') { Check "session up: $part in place" ($before.$part -gt 0) "($($before.$part))" }
        Stop-Service VPNConnectHelper
        Check 'service stopped' ((Get-Service VPNConnectHelper).Status -eq 'Stopped')
        Check-Undone 'service stop'
        Check-Ended "$data\helper.log" 'service stop'
        Start-Service VPNConnectHelper
    }
    booted {
        Check 'the service started with the system' ((Get-Service VPNConnectHelper).Status -eq 'Running')
        Check-Ended "$data\helper.old.log" 'shutdown'
        Check 'shutdown: nothing left for the next start' ((Get-Content -Raw "$data\helper.log") -notmatch 'undoing leftovers')
        Check-Undone 'shutdown'
    }
    cleanup {
        # Só o que o `setup` marcou como seu.
        if (-not (Test-Path "$shared\owned")) { return }
        Unregister-ScheduledTask vpnconnect-e2e -Confirm:$false -ErrorAction Ignore
        if (Get-Service VPNConnectHelper -ErrorAction Ignore) {
            & "$installed\vpnconnect-helper.exe" uninstall
            Check 'helper uninstalled' ($LASTEXITCODE -eq 0)
        }
        if ((Get-ItemProperty $winlogon).DefaultUserName -eq $user) { Switch-Console 'vpn' $null }
        for ($i = 0; $i -lt 30; $i++) {
            $profiles = Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like "*\$user" }
            if (-not $profiles) { break }
            $profiles | Remove-CimInstance -ErrorAction Ignore
            Start-Sleep 2
        }
        Check 'the profile of the test user is gone' (-not (Test-Path "C:\Users\$user"))
        if (Get-LocalUser $user -ErrorAction Ignore) { Remove-LocalUser $user }
        for ($i = 0; $i -lt 30 -and (Test-Path $installed); $i++) {
            Remove-Item -Recurse -Force $installed -ErrorAction Ignore
            Start-Sleep 1
        }
        Check 'Program Files folder removed' (-not (Test-Path $installed))
        Check-Undone 'cleanup'
        # Os logs das Sessões de teste: o `uninstall` não os tira.
        Remove-Item -Recurse -Force $data -ErrorAction Ignore
        Check 'Helper data folder removed' (-not (Test-Path $data))
        Wait-Console 'vpn'
        Log 'vpn is back at the console'
        # Com alguma falha a marca fica, e o `cleanup` pode rodar de novo.
        if (-not $script:failed) { Remove-Item -Recurse -Force $shared }
    }
    signal {
        Add-Type -Namespace E2E -Name Console -MemberDefinition $console
        $null = [E2E.Console]::FreeConsole()
        if (-not [E2E.Console]::AttachConsole($Target)) { exit 1 }
        if ($Signal -eq 'ctrlc') {
            $null = [E2E.Console]::SetConsoleCtrlHandler([IntPtr]::Zero, $true)
            $sent = [E2E.Console]::GenerateConsoleCtrlEvent(0, 0)
        } else {
            # Fora do console antes de fechá-lo: quem está nele é encerrado junto.
            $window = [E2E.Console]::GetConsoleWindow()
            $null = [E2E.Console]::FreeConsole()
            # WM_CLOSE
            $sent = [E2E.Console]::PostMessage($window, 0x10, [IntPtr]::Zero, [IntPtr]::Zero)
        }
        Start-Sleep 1
        exit [int](-not $sent)
    }
}
if ($script:failed) { Log "$($script:failed) check(s) failed"; if ($Step -ne 'user') { exit 1 } }
