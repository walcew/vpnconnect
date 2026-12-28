//! O sistema dos testes no macOS.

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

/// Prepara `command` para receber [`interrupt`]; no macOS não há o que preparar.
pub fn interruptible(command: &mut Command) -> &mut Command {
    command
}

/// Ctrl-C no processo que o teste criou.
pub fn interrupt(child: &Child) {
    // SAFETY: SIGINT ao filho, que ainda não foi colhido.
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
}

fn chmod(path: &Path, change: impl FnOnce(u32) -> u32) {
    let mode = fs::metadata(path).unwrap().permissions().mode();
    fs::set_permissions(path, Permissions::from_mode(change(mode))).unwrap();
}

/// Tira a escrita do arquivo ou do diretório; no diretório, nada nasce nele.
pub fn lock(path: &Path) {
    chmod(path, |mode| mode & !0o222);
}

/// Desfaz o [`lock`].
pub fn unlock(path: &Path) {
    chmod(path, |mode| mode | 0o200);
}

/// Põe em `dir` um falso do comando que pede administrador, para um teste com `dir` no `PATH` nunca chegar ao de
/// verdade. Devolve o arquivo que ele cria se rodar.
pub fn fake_admin_prompt(dir: &Path) -> PathBuf {
    let (prompt, ran) = (dir.join("osascript"), dir.join("osascript-ran"));
    fs::write(&prompt, format!("#!/bin/sh\n/usr/bin/touch '{}'\nexit 1\n", ran.display())).unwrap();
    fs::set_permissions(&prompt, Permissions::from_mode(0o755)).unwrap();
    ran
}

/// Põe em `dir` um falso navegador, que escreve nas duas saídas, grava os argumentos em `browser-args`, ao lado dele, um
/// por linha, e só acaba 8 s depois, como uma janela aberta. Devolve o caminho dele.
pub fn fake_browser(dir: &Path) -> PathBuf {
    let browser = dir.join("browser");
    fs::write(&browser, "#!/bin/sh\necho noise\necho noise >&2\nprintf '%s\\n' \"$@\" > \"${0%/*}/browser-args\"\nsleep 8\n").unwrap();
    fs::set_permissions(&browser, Permissions::from_mode(0o755)).unwrap();
    browser
}

/// O DNS do sistema como ele o mostra a uma pessoa.
pub fn shown_dns() -> String {
    String::from_utf8_lossy(&Command::new("scutil").arg("--dns").output().unwrap().stdout).into_owned()
}

/// O valor esperado neste sistema, o macOS.
pub fn per_system<T>(macos: T, _windows: T) -> T {
    macos
}
