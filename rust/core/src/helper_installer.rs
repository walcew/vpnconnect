use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{helper_client, paths};

const HELPER_INSTALL_PATH: &str = "/Library/PrivilegedHelperTools/com.vpnconnect.helper";
const HELPER_DIR: &str = "/Library/PrivilegedHelperTools";
const PLIST_INSTALL_PATH: &str = "/Library/LaunchDaemons/com.vpnconnect.helper.plist";

// Artefatos da 0.3.0 (label, binário, plist, socket e log do Helper antigo, o openfortivpn
// bundlado e a chave de DNS dele), removidos no mesmo passo que instala o Helper novo.
const LEGACY_LABEL: &str = "com.openvpngui.helper";
const LEGACY_PLIST_PATH: &str = "/Library/LaunchDaemons/com.openvpngui.helper.plist";
const LEGACY_FILES: [&str; 5] = [
    "/Library/PrivilegedHelperTools/com.openvpngui.helper",
    "/Library/PrivilegedHelperTools/openfortivpn",
    "/var/run/openvpngui-helper.sock",
    "/var/log/openvpngui-helper.log",
    "/tmp/openvpngui-*.log",
];
// Par de `LEGACY_DNS_KEY` em helper/src/net/system.rs, que também apaga a chave.
const LEGACY_DNS_KEY: &str = "State:/Network/Service/OpenFortiVPN/DNS";

/// O SHA-256 do Helper empacotado com este app, que o `macos/build.sh` põe no build.
const HELPER_SHA256: Option<&str> = option_env!("VPNCONNECT_HELPER_SHA256");

const PLIST_CONTENT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.vpnconnect.helper</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Library/PrivilegedHelperTools/com.vpnconnect.helper</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>RUST_LOG</key>
        <string>info</string>
    </dict>
    <key>KeepAlive</key>
    <true/>
    <key>RunAtLoad</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/var/log/vpnconnect-helper.log</string>
    <key>StandardOutPath</key>
    <string>/var/log/vpnconnect-helper.log</string>
</dict>
</plist>
"#;

/// No modo de teste, "instalado" é este arquivo do diretório de teste.
const FAKE_INSTALLED: &str = "helper-installed";
/// Se existir, diz como o instalador falso responde: "cancel" é a recusa do diálogo, outro texto é o
/// erro, vazio é sucesso.
#[cfg(debug_assertions)]
const FAKE_ANSWER: &str = "helper-answer";

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct HelperStatus {
    pub installed: bool,
    pub running: bool,
    pub version: Option<String>,
    pub needs_update: bool,
}

/// Estado atual do Helper.
pub fn check_status() -> HelperStatus {
    let installed = match paths::test_home() {
        Some(home) => home.join(FAKE_INSTALLED).exists(),
        None => Path::new(HELPER_INSTALL_PATH).exists() && Path::new(PLIST_INSTALL_PATH).exists(),
    };

    let (running, version) = match helper_client::version(&helper_client::socket_path()) {
        Ok(v) => (true, Some(v)),
        Err(_) => (false, None),
    };

    let update_needed = needs_update(version.as_deref(), env!("CARGO_PKG_VERSION"));

    HelperStatus {
        installed,
        running,
        version,
        needs_update: update_needed,
    }
}

/// Um Helper ativo precisa ser reinstalado quando a versão difere da do app.
pub(crate) fn needs_update(installed_version: Option<&str>, expected_version: &str) -> bool {
    installed_version.is_some_and(|v| v != expected_version)
}

/// Escapa uma string para ir dentro de aspas duplas do AppleScript, que só reconhece
/// `\\` e `\"` como escape. Metacaracteres do shell (`$`, `` ` ``, `&`) ficam como estão,
/// porque o `do shell script` entrega a string ao `/bin/sh`, que os interpreta.
fn applescript_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Põe um valor entre aspas simples para o shell. Dentro delas o shell não interpreta nada,
/// então só o `'` precisa de tratamento.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// AppleScript que roda `cmd` como root. Segunda camada do escape: os valores
/// variáveis de `cmd` já vêm com shell_quote; aqui só `\\` e `"` do AppleScript.
/// O PATH é o do sistema: o que vem de quem abriu o app pode ter à frente um diretório do usuário.
fn admin_script(cmd: &str) -> String {
    format!(
        "do shell script \"export PATH=/usr/bin:/bin:/usr/sbin:/sbin; {}\" with administrator privileges",
        applescript_escape(cmd)
    )
}

/// O osascript que roda `script`, sem o ambiente de quem abriu o app: o `do shell script` o repassa, e uma função
/// exportada ou um `PERL5OPT` rodaria como root. Fica só o PATH, que acha o osascript; o script troca o dele.
fn osascript(script: &str) -> Command {
    let mut command = Command::new("osascript");
    command.args(["-e", script]).env_clear().envs(std::env::var_os("PATH").map(|path| ("PATH", path)));
    command
}

/// Comandos de shell que removem o Helper da 0.3.0. Tolerantes: numa instalação nova nada disso
/// existe, e o passo não pode derrubar o `set -e` do chamador. `root` vem antes de cada caminho: vazio no
/// Mac, um diretório temporário nos testes.
fn legacy_cleanup_cmd(root: &str) -> String {
    // Com uma sessão da 0.3.0 ativa, o openfortivpn e o pppd ficam órfãos: mesmos comandos do
    // `kill-vpn` antigo (SIGTERM e depois SIGKILL no pppd, que ignora SIGTERM quando o peer sumiu).
    // Só se o Helper antigo existe, para não matar o pppd de outra VPN numa instalação nova.
    // O unload derruba o Helper antigo e os filhos dele; o `remove` cobre o label carregado sem plist.
    let mut cmd = format!(
        "if [ -e {plist} ]; then \
           pkill -x openfortivpn || true; sleep 1; \
           killall pppd 2>/dev/null || true; sleep 1; \
           killall -KILL pppd 2>/dev/null || true; \
           for i in ppp0 ppp1 ppp2; do ifconfig $i down 2>/dev/null || true; done; \
         fi; \
         launchctl unload -w {plist} 2>/dev/null || true; \
         launchctl remove {label} 2>/dev/null || true; \
         echo {remove_dns} | scutil || true; ",
        plist = shell_quote(&format!("{root}{LEGACY_PLIST_PATH}")),
        label = LEGACY_LABEL,
        remove_dns = shell_quote(&format!("remove {}", LEGACY_DNS_KEY)),
    );
    // Sem aspas: o glob do /tmp precisa expandir.
    cmd.push_str("rm -f");
    for file in LEGACY_FILES.iter().chain([&LEGACY_PLIST_PATH]) {
        cmd.push_str(&format!(" {root}{file}"));
    }
    // Qualquer usuário cria no /tmp um nome destes que o `rm -f` não apaga, como um diretório.
    cmd.push_str(" || true");
    cmd
}

/// O que o script diz quando a cópia não bate. Um app atualizado com a janela aberta também cai aqui.
const WRONG_HELPER: &str = "The Helper in this copy of the app is not the one it was built with, so it was not installed. \
    Quit VPN Connect and open it again; if the error stays, download the app again.";

/// Script único de instalação. `set -e`: qualquer passo que falhe faz o osascript falhar.
///
/// O Helper é conferido numa cópia que só o root altera, para o arquivo não mudar entre a conferência e a
/// troca, e o nome novo do `mktemp` não segue o que alguém tenha deixado no diretório. O `chmod -N` tira a ACL,
/// que o `go-w` não alcança e a cópia herdaria. A cópia, a conferência e a troca vêm antes de mexer no Helper
/// que está no ar, e uma falha nelas o deixa como estava; a limpeza da 0.3.0, depois, tolera falha.
fn install_cmd(root: &str, bundled_helper: &str, sha256: &str) -> String {
    format!(
        "set -e; \
         mkdir -p {dir}; \
         chown root:wheel {dir}; \
         chmod -N {dir}; \
         chmod go-w {dir}; \
         new=$(mktemp -d {helper_dst}.XXXXXX); \
         trap 'rm -rf \"$new\"' EXIT; \
         cp {helper_src} \"$new/helper\"; \
         if [ \"$(/usr/bin/shasum -a 256 < \"$new/helper\")\" != '{sha256}  -' ]; then \
           echo {wrong_helper} >&2; exit 1; \
         fi; \
         echo {plist_content} > \"$new/plist\"; \
         chown root:wheel \"$new/helper\" \"$new/plist\"; \
         chmod 755 \"$new/helper\"; \
         chmod 644 \"$new/plist\"; \
         mv -f \"$new/helper\" {helper_dst}; \
         mv -f \"$new/plist\" {plist_path}; \
         {legacy}; \
         launchctl unload -w {plist_path} 2>/dev/null || true; \
         launchctl load -w {plist_path}",
        dir = format!("{root}{HELPER_DIR}"),
        helper_dst = format!("{root}{HELPER_INSTALL_PATH}"),
        helper_src = shell_quote(bundled_helper),
        wrong_helper = shell_quote(WRONG_HELPER),
        plist_content = shell_quote(PLIST_CONTENT),
        plist_path = format!("{root}{PLIST_INSTALL_PATH}"),
        legacy = legacy_cleanup_cmd(root),
    )
}

/// O que o osascript roda para instalar `bundled_helper`, ou por que não dá para pedir a senha.
fn install_script(bundled_helper: &Path, sha256: Option<&str>) -> Result<String, AdminError> {
    let Some(sha256) = sha256 else {
        return Err(AdminError::Failed(
            "This build does not know the checksum of its Helper, so it can't install it: build the app with macos/build.sh".into(),
        ));
    };
    if !bundled_helper.exists() {
        return Err(AdminError::Failed(format!(
            "Helper binary not found in bundle at {:?}",
            bundled_helper
        )));
    }
    Ok(admin_script(&install_cmd("", &bundled_helper.to_string_lossy(), sha256)))
}

/// Falha de instalar ou remover. `Cancelled` quando a pessoa recusou o diálogo de administrador.
/// O texto é o que a GUI mostra.
#[derive(Debug)]
pub enum AdminError {
    Cancelled(String),
    Failed(String),
    /// Trocar o Helper derrubaria a Sessão ou o login que ele tem.
    SessionActive,
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled(m) | Self::Failed(m) => f.write_str(m),
            Self::SessionActive => f.write_str("A session is active: disconnect before changing the Helper."),
        }
    }
}

/// `-128` (ou "User canceled") é a recusa do diálogo de administrador; o resto é falha.
fn osascript_error(stderr: &str, cancelled: &str, failed: &str) -> AdminError {
    if stderr.contains("User canceled") || stderr.contains("-128") {
        AdminError::Cancelled(cancelled.to_string())
    } else {
        // Sem o prefixo (`0:59: execution error: `) e o código que o osascript põe em volta do que o script disse.
        let reason = stderr.split_once("execution error: ").map_or(stderr, |(_, reason)| reason).trim_end();
        AdminError::Failed(format!("{failed}: {}", reason.strip_suffix(" (1)").unwrap_or(reason)))
    }
}

/// Os resources do bundle, onde o app guarda o Helper: `Contents/Resources`, ao lado de `Contents/MacOS`.
/// Canonicaliza o executável antes: aberto pelo symlink `vpnconnect` do PATH (o cask do Homebrew cria um),
/// o caminho do symlink não serve de base (#68).
fn bundle_resource_dir(exe: &Path) -> std::io::Result<PathBuf> {
    let exe = exe.canonicalize()?;
    let dir = exe.parent().ok_or_else(|| std::io::Error::other("executable has no parent dir"))?;
    Ok(dir.join("../Resources"))
}

/// Quem confere, instala e remove o Helper, atrás de uma interface para a fachada.
pub struct Installer {
    pub status: Box<dyn Fn() -> HelperStatus + Send>,
    pub install: AdminStep,
    pub uninstall: AdminStep,
}

/// Uma instalação ou remoção. Bloqueia enquanto o diálogo de administrador está aberto.
pub type AdminStep = Box<dyn Fn() -> Result<(), AdminError> + Send>;

impl Installer {
    /// O do sistema; com `VPNCONNECT_TEST_HOME` (só em debug), o falso, que só mexe em arquivos de lá.
    pub fn current() -> Self {
        #[cfg(debug_assertions)]
        if let Some(home) = paths::test_home() {
            let other = home.clone();
            let install: AdminStep = Box::new(move || fake_step(&home, true));
            return Self { status: Box::new(check_status), install, uninstall: Box::new(move || fake_step(&other, false)) };
        }
        Self { status: Box::new(check_status), install: Box::new(install), uninstall: Box::new(uninstall) }
    }
}

#[cfg(debug_assertions)]
fn fake_step(home: &Path, install: bool) -> Result<(), AdminError> {
    match std::fs::read_to_string(home.join(FAKE_ANSWER)).unwrap_or_default().trim() {
        "" => {}
        "cancel" => {
            let what = if install { "Installation" } else { "Uninstall" };
            return Err(AdminError::Cancelled(format!("{what} cancelled by user")));
        }
        reason => return Err(AdminError::Failed(reason.to_string())),
    }
    let marker = home.join(FAKE_INSTALLED);
    let done = if install { std::fs::write(marker, "") } else { std::fs::remove_file(marker) };
    done.map_err(|e| AdminError::Failed(e.to_string()))
}

/// A segunda trava do modo de teste: nem quem chama o do sistema direto (a CLI) alcança o
/// osascript, que mexeria no Helper de verdade.
fn refuse_test_home() -> Result<(), AdminError> {
    match paths::test_home() {
        Some(_) => Err(AdminError::Failed("The Helper can't be installed or removed in test mode".into())),
        None => Ok(()),
    }
}

/// A trava de Sessão de `install` e `uninstall`. Sem resposta do Helper não há o que conferir, e trocá-lo
/// pode ser a única saída.
// shortcut: a CLI ainda pode conectar com o diálogo de senha aberto, e a troca derruba essa Sessão; fechar isso exige o Helper recusar o `connect` durante a troca.
pub fn refuse_in_session(socket: &Path) -> Result<(), AdminError> {
    match helper_client::status_frame(socket) {
        Ok(frame) if frame["state"].as_str().is_some_and(|state| state != "disconnected") => Err(AdminError::SessionActive),
        _ => Ok(()),
    }
}

/// Instala o Helper com osascript (uma senha de admin) a partir dos resources do bundle do app.
/// GUI e CLI chamam igual: os dois são o mesmo executável.
pub fn install() -> Result<(), AdminError> {
    refuse_in_session(&helper_client::socket_path())?;
    refuse_test_home()?;
    let resource_dir = std::env::current_exe()
        .and_then(|exe| bundle_resource_dir(&exe))
        .map_err(|e| AdminError::Failed(format!("Could not find the app bundle: {e}")))?;
    let bundled_helper = resource_dir.join("vpnconnect-helper");

    let script = install_script(&bundled_helper, HELPER_SHA256)?;

    log::info!("Installing helper daemon via osascript");

    let output = osascript(&script)
        .output()
        .map_err(|e| AdminError::Failed(format!("Failed to run osascript: {}", e)))?;

    if !output.status.success() {
        return Err(osascript_error(
            &String::from_utf8_lossy(&output.stderr),
            "Installation cancelled by user",
            "Installation failed",
        ));
    }

    // Espera o daemon subir
    std::thread::sleep(std::time::Duration::from_secs(2));

    // Confere se o Helper responde
    match helper_client::version(&helper_client::socket_path()) {
        Ok(version) => {
            log::info!("Helper daemon installed and running (v{})", version);
            Ok(())
        }
        Err(e) => Err(AdminError::Failed(format!(
            "Helper installed but not responding: {}. Check /var/log/vpnconnect-helper.log",
            e
        ))),
    }
}

/// Desinstala o Helper e qualquer resto da 0.3.0.
pub fn uninstall() -> Result<(), AdminError> {
    refuse_in_session(&helper_client::socket_path())?;
    refuse_test_home()?;
    let script = admin_script(&format!(
        "set -e; \
         {legacy}; \
         launchctl unload -w {plist} 2>/dev/null || true; \
         rm -f {helper}; \
         rm -f {plist}; \
         rm -f {socket}",
        legacy = legacy_cleanup_cmd(""),
        helper = HELPER_INSTALL_PATH,
        plist = PLIST_INSTALL_PATH,
        socket = helper_client::SOCKET_PATH,
    ));

    let output = osascript(&script)
        .output()
        .map_err(|e| AdminError::Failed(format!("Failed to run osascript: {}", e)))?;

    if !output.status.success() {
        return Err(osascript_error(
            &String::from_utf8_lossy(&output.stderr),
            "Uninstall cancelled by user",
            "Uninstall failed",
        ));
    }

    log::info!("Helper daemon uninstalled");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Roda o AppleScript de verdade, sem o privilégio de admin, e devolve o stdout.
    fn run_without_admin(script: &str) -> String {
        let script = script
            .strip_suffix(" with administrator privileges")
            .expect("admin suffix");
        let out = osascript(script).output().expect("osascript");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim_end_matches('\n').to_string()
    }

    #[test]
    fn bundle_paths_survive_both_escape_layers() {
        for path in [
            "/Applications/VPN Connect.app/x",
            "/tmp/it's/x",
            "/tmp/say \"hi\"/x",
            "/tmp/back\\slash/x",
            "/tmp/'; touch /tmp/pwned; '\"\\$(id)`id`/x",
        ] {
            let script = admin_script(&format!("printf %s {}", shell_quote(path)));
            assert_eq!(run_without_admin(&script), path);
        }
        // O próprio script de instalação também chega inteiro ao shell; o osascript devolve `\n` como `\r`.
        let cmd = install_cmd("/nowhere", "/nowhere/it's \"x\"/vpnconnect-helper", "0");
        let script = admin_script(&format!("printf %s {}", shell_quote(&cmd)));
        assert_eq!(run_without_admin(&script).replace('\r', "\n"), cmd);
    }

    #[test]
    fn admin_script_escapes_applescript_quotes_and_backslashes() {
        assert_eq!(
            admin_script(r#"echo "a\b""#),
            r#"do shell script "export PATH=/usr/bin:/bin:/usr/sbin:/sbin; echo \"a\\b\"" with administrator privileges"#
        );
    }

    #[test]
    fn failing_step_fails_the_whole_command() {
        let script = admin_script("set -e; false; echo reached");
        let script = script.strip_suffix(" with administrator privileges").unwrap();
        let out = std::process::Command::new("osascript").args(["-e", script]).output().unwrap();
        assert!(!out.status.success());
    }

    /// Uma função exportada vale mais que o PATH, e o Perl do `shasum` obedece ao `PERL5OPT`.
    #[test]
    fn nothing_of_the_callers_environment_reaches_the_admin_script() {
        let function = "BASH_FUNC_cp%%";
        if std::env::var_os(function).is_none() {
            // Este mesmo teste de novo, num processo com o ambiente hostil: mudar o deste mudaria o dos vizinhos.
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "helper_installer::tests::nothing_of_the_callers_environment_reaches_the_admin_script"])
                .env(function, "() { echo hijacked; }")
                .env("PERL5OPT", "-Mhijacked")
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
            return;
        }
        let script = admin_script("echo \"${PERL5OPT-unset}, $(type cp), não\"");
        assert_eq!(run_without_admin(&script), "unset, cp is /bin/cp, não");
    }

    #[test]
    fn bundle_resources_resolve_through_the_path_symlink() {
        let root = std::env::temp_dir().join(format!("vpnconnect-bundle-{}", std::process::id()));
        let macos = root.join("VPN Connect.app/Contents/MacOS");
        let resources = root.join("VPN Connect.app/Contents/Resources");
        std::fs::create_dir_all(&macos).unwrap();
        std::fs::create_dir_all(&resources).unwrap();
        std::fs::write(macos.join("vpnconnect"), b"").unwrap();
        std::fs::write(resources.join("vpnconnect-helper"), b"").unwrap();
        let link = root.join("vpnconnect");
        std::os::unix::fs::symlink(macos.join("vpnconnect"), &link).unwrap();

        let dir = bundle_resource_dir(&link).unwrap();
        let found = dir.join("vpnconnect-helper").exists();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(found, "{dir:?}");
    }

    #[test]
    fn up_to_date_helper_needs_no_update() {
        assert!(!needs_update(Some("0.4.0"), "0.4.0"));
    }

    #[test]
    fn version_mismatch_needs_update() {
        assert!(needs_update(Some("0.3.0"), "0.4.0"));
    }

    #[test]
    fn helper_not_running_is_not_an_update() {
        assert!(!needs_update(None, "0.4.0"));
    }

    #[test]
    fn osascript_cancel_is_told_apart_from_other_failures() {
        let cancelled = osascript_error("execution error: User canceled. (-128)\n", "Uninstall cancelled by user", "Uninstall failed");
        assert!(matches!(cancelled, AdminError::Cancelled(_)), "{cancelled}");
        let failed = osascript_error("some other error", "Uninstall cancelled by user", "Uninstall failed");
        assert_eq!(failed.to_string(), "Uninstall failed: some other error");
        // Do osascript, só o que o script escreveu.
        let refused = osascript_error("0:59: execution error: The Helper is wrong. (1)\n", "", "Installation failed");
        assert_eq!(refused.to_string(), "Installation failed: The Helper is wrong.");
    }

    /// Um Mac de mentira para rodar o script de instalação de verdade: os caminhos ficam sob `root`, e o PATH
    /// só tem ferramentas de arquivo e falsos que anotam a chamada.
    struct FakeMac {
        root: PathBuf,
        bundled: PathBuf,
    }

    const FAKES: [&str; 7] = ["launchctl", "chown", "pkill", "killall", "ifconfig", "scutil", "sleep"];

    impl FakeMac {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("vpnconnect-install-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let bundle = root.join(r#"it's "my" App.app"#);
            for dir in [&bundle, &root.join("bin"), &root.join("Library/LaunchDaemons"), &root.join("var/run"), &root.join("var/log"), &root.join("tmp")] {
                std::fs::create_dir_all(dir).unwrap();
            }
            let mac = Self { bundled: bundle.join("vpnconnect-helper"), root };
            std::fs::write(&mac.bundled, "new helper").unwrap();
            for tool in ["cp", "mv", "mkdir", "chmod", "rm", "mktemp"] {
                let real = ["/bin", "/usr/bin"].map(|dir| Path::new(dir).join(tool)).into_iter().find(|p| p.exists()).unwrap();
                std::os::unix::fs::symlink(real, mac.root.join("bin").join(tool)).unwrap();
            }
            for tool in FAKES {
                mac.fake(tool, &format!("echo \"{tool} $*\" >> '{}'", mac.path("/calls").display()));
            }
            mac
        }

        fn fake(&self, tool: &str, body: &str) {
            use std::os::unix::fs::PermissionsExt;
            let path = self.root.join("bin").join(tool);
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn path(&self, real: &str) -> PathBuf {
            self.root.join(real.trim_start_matches('/'))
        }

        fn read(&self, real: &str) -> String {
            std::fs::read_to_string(self.path(real)).unwrap_or_default()
        }

        fn mode(&self, real: &str) -> u32 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::symlink_metadata(self.path(real)).unwrap().permissions().mode() & 0o7777
        }

        /// Já com um Helper desta geração instalado.
        fn with_installed(self) -> Self {
            std::fs::create_dir_all(self.path(HELPER_DIR)).unwrap();
            std::fs::write(self.path(HELPER_INSTALL_PATH), "old helper").unwrap();
            std::fs::write(self.path(PLIST_INSTALL_PATH), "old plist").unwrap();
            self
        }

        /// O Helper e o plist de antes no lugar, sem sobra da cópia e sem nada ter mexido no que está no ar.
        fn assert_untouched(&self) {
            assert_eq!((self.read(HELPER_INSTALL_PATH), self.read(PLIST_INSTALL_PATH)), ("old helper".into(), "old plist".into()));
            assert_eq!(self.files(HELPER_DIR), ["com.vpnconnect.helper"]);
            let calls = self.read("/calls");
            assert!(calls.lines().all(|c| c.starts_with("chown ")), "{calls}");
        }

        fn files(&self, dir: &str) -> Vec<String> {
            std::fs::read_dir(self.path(dir)).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect()
        }

        /// Roda o script e devolve o erro, se falhou.
        fn install(&self) -> Result<(), String> {
            let root = self.root.to_str().unwrap();
            let sha256 = "f65a1550536c62028536b4813dcd59f87e5fdf010ec1bcf39c192b011283ec5c";
            let cmd = install_cmd(root, self.bundled.to_str().unwrap(), sha256);
            // Nenhum caminho do Mac de verdade no script; o conteúdo do plist é só texto.
            let outside = cmd.replace(&shell_quote(PLIST_CONTENT), "").replace("/usr/bin/shasum", "").replace(&format!("{root}/"), "");
            for real in ["/Library", "/var", "/tmp", "/usr", "/bin", "/sbin"] {
                assert!(!outside.contains(real), "{real} in {outside}");
            }
            let out = Command::new("/bin/sh").args(["-c", &cmd]).env_clear().env("PATH", self.root.join("bin")).output().unwrap();
            if out.status.success() { Ok(()) } else { Err(String::from_utf8(out.stderr).unwrap()) }
        }
    }

    impl Drop for FakeMac {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn a_new_install_leaves_the_helper_owned_by_root_and_loaded() {
        let mac = FakeMac::new("new");
        mac.install().unwrap();
        assert_eq!((mac.read(HELPER_INSTALL_PATH), mac.read(PLIST_INSTALL_PATH)), ("new helper".into(), format!("{PLIST_CONTENT}\n")));
        assert_eq!((mac.mode(HELPER_INSTALL_PATH), mac.mode(PLIST_INSTALL_PATH)), (0o755, 0o644));
        assert_eq!(mac.files(HELPER_DIR), ["com.vpnconnect.helper"]);
        let calls = mac.read("/calls");
        // O diretório passa a ser do root antes de receber a cópia.
        assert!(calls.starts_with(&format!("chown root:wheel {}\n", mac.path(HELPER_DIR).display())), "{calls}");
        let owned = |c: &str| c.starts_with("chown root:wheel ") && c.contains("/helper ") && c.ends_with("/plist");
        assert!(calls.lines().any(owned), "{calls}");
        assert!(calls.ends_with(&format!("launchctl load -w {}\n", mac.path(PLIST_INSTALL_PATH).display())), "{calls}");
        assert!(!calls.contains("pkill") && !calls.contains("killall"), "another VPN's pppd stays: {calls}");
    }

    #[test]
    fn an_update_replaces_the_helper_and_what_the_0_3_0_left() {
        let mac = FakeMac::new("update").with_installed();
        for file in LEGACY_FILES.iter().chain([&LEGACY_PLIST_PATH]) {
            std::fs::write(mac.path(&file.replace('*', "1")), "").unwrap();
        }
        mac.install().unwrap();
        assert_eq!((mac.read(HELPER_INSTALL_PATH), mac.read(PLIST_INSTALL_PATH)), ("new helper".into(), format!("{PLIST_CONTENT}\n")));
        assert_eq!(mac.files(HELPER_DIR), ["com.vpnconnect.helper"]);
        for dir in ["/var/run", "/var/log", "/tmp"] {
            assert!(mac.files(dir).is_empty(), "{dir}");
        }
        assert_eq!(mac.files("/Library/LaunchDaemons"), ["com.vpnconnect.helper.plist"]);
        let calls = mac.read("/calls");
        let at = |needle: &str| calls.find(needle).unwrap_or_else(|| panic!("missing {needle} in {calls}"));
        assert!(at("pkill -x openfortivpn") < at("killall -KILL pppd") && at("killall -KILL pppd") < at("ifconfig ppp0 down"));
        let old = format!("launchctl unload -w {}", mac.path(LEGACY_PLIST_PATH).display());
        let [unload, load] = ["unload", "load"].map(|v| format!("launchctl {v} -w {}", mac.path(PLIST_INSTALL_PATH).display()));
        assert!(at("ifconfig ppp2 down") < at(&old) && at(&old) < at("scutil") && at("scutil") < at(&unload) && at(&unload) < at(&load));
    }

    #[test]
    fn a_helper_other_than_the_packaged_one_is_refused_and_the_installed_one_stays() {
        let mac = FakeMac::new("other").with_installed();
        std::fs::write(&mac.bundled, "another helper").unwrap();
        let error = mac.install().unwrap_err();
        assert!(error.contains("not the one it was built with"), "{error}");
        mac.assert_untouched();
    }

    #[test]
    fn what_is_checked_is_the_copy_and_not_the_file_in_the_app() {
        let mac = FakeMac::new("copied").with_installed();
        mac.fake("cp", "for to; do :; done; printf other > \"$to\"");
        assert!(mac.install().unwrap_err().contains("not the one it was built with"));
        mac.assert_untouched();
    }

    #[test]
    fn a_leftover_of_the_0_3_0_that_cannot_be_removed_does_not_stop_the_install() {
        let mac = FakeMac::new("stuck").with_installed();
        // Qualquer usuário cria um diretório destes no /tmp, e o `rm -f` não o apaga.
        std::fs::create_dir(mac.path("/tmp/openvpngui-x.log")).unwrap();
        mac.install().unwrap();
        assert!(mac.read("/calls").contains("launchctl load -w"));
    }

    #[test]
    fn an_acl_on_the_directory_does_not_open_the_helper_to_others() {
        let mac = FakeMac::new("acl").with_installed();
        let acl = "everyone allow write,add_file,add_subdirectory,delete_child,file_inherit,directory_inherit";
        let set = Command::new("/bin/chmod").args(["+a", acl]).args([mac.path(HELPER_DIR), mac.bundled.clone()]).status().unwrap();
        assert!(set.success());
        mac.install().unwrap();
        let out = Command::new("/bin/ls").arg("-lde").args([HELPER_DIR, HELPER_INSTALL_PATH, PLIST_INSTALL_PATH].map(|p| mac.path(p))).output().unwrap();
        let listed = String::from_utf8(out.stdout).unwrap();
        assert!(listed.lines().count() == 3 && !listed.contains("allow"), "{listed}");
    }

    #[test]
    fn a_failure_before_the_swap_leaves_the_installed_helper_running() {
        // A cópia para no meio; o plist novo não se grava; a troca falha.
        for (name, tool, body) in [
            ("copy", "cp", "for to; do :; done; printf new > \"$to\"; echo 'cp: No space left' >&2; exit 1"),
            ("missing", "cp", "exit 1"),
            ("temporary", "mktemp", "exit 1"),
            ("swap", "mv", "exit 1"),
        ] {
            let mac = FakeMac::new(name).with_installed();
            mac.fake(tool, body);
            assert!(mac.install().is_err(), "{name}");
            mac.assert_untouched();
        }
    }

    #[test]
    fn what_was_left_in_the_directory_is_neither_followed_nor_trusted() {
        let mac = FakeMac::new("left").with_installed();
        // Um link no lugar do Helper, e o diretório aberto a todos.
        let victim = mac.path("/victim");
        std::fs::write(&victim, "victim").unwrap();
        std::fs::remove_file(mac.path(HELPER_INSTALL_PATH)).unwrap();
        std::os::unix::fs::symlink(&victim, mac.path(HELPER_INSTALL_PATH)).unwrap();
        std::fs::set_permissions(mac.path(HELPER_DIR), std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap();
        mac.install().unwrap();
        assert_eq!(mac.read("/victim"), "victim");
        assert!(std::fs::symlink_metadata(mac.path(HELPER_INSTALL_PATH)).unwrap().is_file());
        assert_eq!((mac.read(HELPER_INSTALL_PATH), mac.mode(HELPER_DIR)), ("new helper".into(), 0o755));
    }

    #[test]
    fn a_build_without_the_checksum_refuses_before_the_password() {
        let error = install_script(Path::new("/nowhere/vpnconnect-helper"), None).unwrap_err();
        assert!(matches!(&error, AdminError::Failed(m) if m.contains("macos/build.sh")), "{error}");
    }

    #[test]
    fn no_new_artifact_carries_the_old_names() {
        for new in [HELPER_INSTALL_PATH, PLIST_INSTALL_PATH, PLIST_CONTENT, helper_client::SOCKET_PATH] {
            assert!(!new.contains("openvpngui") && !new.to_lowercase().contains("openfortivpn"), "{new}");
        }
    }
}
