# Primeiro login da VM vpnconnect-windows, chamado pelo autounattend.xml a partir da ISO de
# configuração (rótulo VPNCONFIG): drivers virtio, servidor ssh com a chave do Mac e tela sempre
# ligada. O log fica em C:\vpnconnect-setup.log.
Start-Transcript C:\vpnconnect-setup.log
$cfg = (Get-Volume -FileSystemLabel VPNCONFIG).DriveLetter + ':'

# Ferramentas do UTM: a rede e o vídeo virtio.
Start-Process (Get-Item "$cfg\utm-guest-tools*.exe").FullName /S -Wait

# Servidor ssh do próprio Windows: o recurso opcional vem do Windows Update, pela rede virtio.
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Set-Service sshd -StartupType Automatic
Start-Service sshd
New-NetFirewallRule -Name vpnconnect-ssh -DisplayName 'OpenSSH (vpnconnect)' -Protocol TCP -LocalPort 22 -Action Allow
New-ItemProperty HKLM:\SOFTWARE\OpenSSH -Name DefaultShell -Value C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -Force
Restart-Service sshd

# Os scripts copiados para a VM rodam por ssh: o Windows cliente vem com Restricted.
Set-ExecutionPolicy RemoteSigned -Scope LocalMachine -Force

# Sem atualização automática: ela reinicia o Windows no meio de um teste, e o reinício a quente pode
# travar no boot. O Windows Update continua disponível à mão.
New-Item HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU -Force | Out-Null
Set-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU NoAutoUpdate 1

# Tela e máquina nunca dormem nem bloqueiam: a captura sairia preta.
powercfg /change monitor-timeout-ac 0
powercfg /change standby-timeout-ac 0
New-Item HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization -Force | Out-Null
Set-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization NoLockScreen 1
# Sem GPU de verdade o DWM desliga os efeitos e o Mica vira cor sólida; este valor os força.
New-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\Dwm -Name ForceEffectMode -PropertyType DWord -Value 2 -Force

# A senha não vence: com o prazo padrão, de 42 dias, o login automático pararia na tela de troca.
Set-LocalUser vpn -PasswordNeverExpires $true
# A cópia que o Windows guarda do autounattend.xml leva a senha em texto puro, e qualquer usuário a lê.
Remove-Item C:\Windows\Panther\unattend-original.xml -Force

# A chave fica por último: é o primeiro ssh aceito que diz ao vm.sh que o setup acabou.
# Administrador usa o arquivo de chaves global, com a ACL que o sshd exige.
Copy-Item "$cfg\authorized_keys" C:\ProgramData\ssh\administrators_authorized_keys
icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F'
Stop-Transcript
