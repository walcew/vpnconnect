# A parte do windows/network-drop.sh que roda dentro da VM.
#   start   compila o teste e o deixa rodando numa tarefa do Windows, que não cai com o ssh.
#   run     o que a tarefa faz: o teste, com prazo, e a rede de volta.
#   finish  mostra o resultado, tira as tarefas e sai com o código do teste.
param([Parameter(Mandatory)][ValidateSet('start', 'run', 'finish')][string]$Step, [string]$Test)
$ErrorActionPreference = 'Stop'
if ((Get-CimInstance Win32_ComputerSystem).Manufacturer -ne 'QEMU') { throw 'this script only runs inside the VM' }
Set-Location $PSScriptRoot

function Register-Step($name, $command, $trigger) {
    $task = @{
        TaskName = $name
        Action = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass $command"
        User = 'SYSTEM'
        RunLevel = 'Highest'
    }
    if ($trigger) { $task.Trigger = $trigger }
    Register-ScheduledTask @task -Force | Out-Null
}

switch ($Step) {
    start {
        Remove-Item exit-code, test.log -ErrorAction Ignore
        # O -m troca a data dos arquivos, para o cargo recompilar.
        tar -xmf rust.tgz
        New-Item -Force -ItemType Directory rust\target\debug | Out-Null
        Copy-Item wintun.dll rust\target\debug
        # O PowerShell trata como erro o que o cargo escreve na stderr: quem junta as duas saídas é o cmd.
        $build = (cmd /c 'cargo test --manifest-path rust\Cargo.toml -p vpnconnect-helper --no-run 2>&1') -join "`n"
        if ($LASTEXITCODE -ne 0 -or $build -notmatch 'Executable .*\((.+\.exe)\)') { throw $build }
        $test = Join-Path $PSScriptRoot (Join-Path rust ($Matches[1] -replace '^rust[\\/]'))
        # A rede volta mesmo que o teste e o script morram no meio: esta tarefa não depende deles.
        # Ela para sozinha depois de dez minutos, para não mexer na rede da VM quando ninguém chama o finish.
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Minutes 10)
        Register-Step network-drop-restore '-Command ipconfig /renew' $trigger
        Register-Step network-drop "-File `"$PSCommandPath`" run `"$test`""
        Start-ScheduledTask network-drop
    }
    run {
        $env:VPNCONNECT_TEST_VM_PROFILE = Join-Path $PSScriptRoot profile.json
        $code = 1
        try {
            $arguments = '--ignored --nocapture --exact net::system::real_network::lost_network_ends_the_session_or_brings_it_back'
            $process = Start-Process $Test $arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput test.log -RedirectStandardError test.err
            # Sem ler o Handle aqui, o ExitCode vem vazio.
            $null = $process.Handle
            if ($process.WaitForExit(90000)) { $code = $process.ExitCode } else { $process.Kill() }
        } finally {
            ipconfig /renew | Out-Null
            Set-Content exit-code $code
        }
    }
    finish {
        Get-Content test.log, test.err
        Unregister-ScheduledTask network-drop, network-drop-restore -Confirm:$false
        exit [int](Get-Content exit-code)
    }
}
