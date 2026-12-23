# Ferramentas de build da VM vpnconnect-windows, rodadas pelo vm.sh create por ssh: o Build Tools
# da Microsoft e o Rust stable para Windows ARM64. Pode rodar de novo.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-Location $env:TEMP

Invoke-WebRequest -UseBasicParsing https://aka.ms/vs/17/release/vs_buildtools.exe -OutFile vs_buildtools.exe
$vs = Start-Process .\vs_buildtools.exe -Wait -PassThru -ArgumentList '--quiet', '--wait', '--norestart', '--nocache',
    '--add', 'Microsoft.VisualStudio.Component.VC.Tools.ARM64',
    '--add', 'Microsoft.VisualStudio.Component.Windows11SDK.26100',
    '--add', 'Microsoft.VisualStudio.Component.VC.Llvm.Clang'
# 3010: instalou e pede para reiniciar, o que o vm.sh faz em seguida.
if ($vs.ExitCode -notin 0, 3010) { throw "vs_buildtools failed with exit code $($vs.ExitCode)" }

# O ring, do TLS, só compila no Windows ARM64 com o clang, que ele procura no PATH.
$clang = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools\VC\Tools\Llvm\ARM64\bin"
if (-not (Test-Path "$clang\clang.exe")) { throw "clang not found in $clang" }
$path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if ($path -notlike "*$clang*") { [Environment]::SetEnvironmentVariable('Path', "$path;$clang", 'Machine') }

Invoke-WebRequest -UseBasicParsing https://win.rustup.rs/aarch64 -OutFile rustup-init.exe
.\rustup-init.exe -y --default-toolchain stable
if ($LASTEXITCODE -ne 0) { throw "rustup-init failed with exit code $LASTEXITCODE" }
