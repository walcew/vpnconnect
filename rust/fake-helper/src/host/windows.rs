//! O sistema dos testes no Windows.

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use windows_sys::Win32::System::Console::{GenerateConsoleCtrlEvent, CTRL_BREAK_EVENT};
use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;

/// Prepara `command` para receber [`interrupt`]: num grupo só dele, a interrupção não atinge o teste.
pub fn interruptible(command: &mut Command) -> &mut Command {
    command.creation_flags(CREATE_NEW_PROCESS_GROUP)
}

/// Ctrl+Break no processo que o teste criou: o Ctrl+C não se manda a um grupo só, e a CLI trata os dois igual.
pub fn interrupt(child: &Child) {
    // SAFETY: só leva números; o grupo é o do filho, criado com `interruptible`.
    let sent = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) };
    assert_ne!(sent, 0, "{}", std::io::Error::last_os_error());
}

/// Muda a ACL do diretório. `*S-1-1-0` é o grupo Everyone em qualquer idioma, e `WD`, criar arquivos.
fn icacls(dir: &Path, change: [&str; 2]) {
    let out = Command::new("icacls").arg(dir).args(change).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn set_read_only(file: &Path, read_only: bool) {
    let mut permissions = fs::metadata(file).unwrap().permissions();
    permissions.set_readonly(read_only);
    fs::set_permissions(file, permissions).unwrap();
}

/// Tira a escrita do arquivo ou do diretório; no diretório, nada nasce nele.
pub fn lock(path: &Path) {
    // O atributo de só leitura não vale para diretório.
    if path.is_dir() { icacls(path, ["/deny", "*S-1-1-0:(WD)"]) } else { set_read_only(path, true) }
}

/// Desfaz o [`lock`].
pub fn unlock(path: &Path) {
    if path.is_dir() { icacls(path, ["/remove:d", "*S-1-1-0"]) } else { set_read_only(path, false) }
}

/// No Windows não há o que falsear: o pedido não sai de um comando do `PATH`, e sim de uma chamada ao sistema com o
/// caminho do Helper. Nada cria este arquivo; quem segura o instalador é a trava do modo de teste.
pub fn fake_admin_prompt(dir: &Path) -> PathBuf {
    dir.join("admin-prompt-ran")
}

/// Põe em `dir` um falso navegador, que escreve nas duas saídas, grava os dois primeiros argumentos em `browser-args`, ao
/// lado dele, um por linha, e só acaba 8 s depois, como uma janela aberta. É um `.cmd`, como os que o npm instala.
/// Devolve o caminho dele.
pub fn fake_browser(dir: &Path) -> PathBuf {
    let browser = dir.join("browser.cmd");
    // Pela variável, o `&` e o `%` de um argumento saem como vieram, sem as aspas.
    let script = [
        "@echo off", "echo noise", "echo noise 1>&2", "setlocal enabledelayedexpansion", "set \"first=%~1\"", "set \"second=%~2\"",
        "(echo !first!", "echo !second!) > \"%~dp0browser-args\"", "ping -n 9 127.0.0.1 > nul",
    ];
    fs::write(&browser, script.join("\r\n") + "\r\n").unwrap();
    browser
}

/// O DNS do sistema como ele o mostra a uma pessoa.
pub fn shown_dns() -> String {
    let command = "(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses";
    String::from_utf8_lossy(&Command::new("powershell").args(["-NoProfile", "-Command", command]).output().unwrap().stdout).into_owned()
}

/// O valor esperado neste sistema, o Windows.
pub fn per_system<T>(_macos: T, windows: T) -> T {
    windows
}
