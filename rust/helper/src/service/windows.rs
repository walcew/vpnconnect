//! O Helper no Windows: um serviço que inicia com o sistema, posto e tirado por este mesmo executável. Sem
//! argumentos, ele roda no terminal de quem o chamou.

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::mpsc;
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};
use windows_sys::Win32::Foundation::{
    ERROR_ACTIVE_CONNECTIONS, ERROR_BAD_PATHNAME, ERROR_PROCESS_ABORTED, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_REQUEST_TIMEOUT, NO_ERROR,
};
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};

use crate::net::system::{private_dir, private_file};
use crate::net::{Os, SystemOs};
use crate::server::system::SOCKET_PATH;
use crate::shutdown;

/// Par de `SERVICE_NAME` em core/src/helper_installer/windows.rs.
const SERVICE_NAME: &str = "VPNConnectHelper";
/// O argumento com que o Windows inicia o serviço.
const RUN_AS_SERVICE: &str = "service";
/// Depois de `install` ou `uninstall`, recusa a troca com uma Sessão no ar; sem ele, a troca a encerra. Par do de
/// core/src/helper_installer/windows.rs.
const KEEP_SESSION: &str = "--keep-session";
/// Quanto o Helper no ar tem para dizer o estado da Sessão.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(5);
/// Quanto o serviço tem para iniciar ou parar; a parada espera o fim da Sessão.
const CHANGE_TIMEOUT: Duration = Duration::from_secs(30);

define_windows_service!(ffi_service_main, service_main);

/// O código de saída é o do erro do Windows: é o que o pedido de elevação deixa ver a quem instala.
pub fn main() -> i32 {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let done = match args.iter().map(|a| a.to_str()).collect::<Vec<_>>()[..] {
        [] => {
            env_logger::init();
            return crate::run(shutdown::requested());
        }
        [Some(RUN_AS_SERVICE)] => service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(os_error),
        [Some("install")] => install(),
        [Some("uninstall")] => uninstall(),
        [Some("install"), Some(KEEP_SESSION)] => refuse_in_session(Path::new(SOCKET_PATH)).and_then(|()| install()),
        [Some("uninstall"), Some(KEEP_SESSION)] => refuse_in_session(Path::new(SOCKET_PATH)).and_then(|()| uninstall()),
        _ => {
            eprintln!("Usage: vpnconnect-helper [install | uninstall [--keep-session]]");
            return 1;
        }
    };
    match done {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            e.raw_os_error().unwrap_or(1)
        }
    }
}

fn os_error(e: windows_service::Error) -> io::Error {
    match e {
        windows_service::Error::Winapi(e) => e,
        e => io::Error::other(e),
    }
}

fn windows_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

/// Onde ficam o estado e o log do Helper.
fn data_dir() -> PathBuf {
    let mut dir = SystemOs::default().state_file();
    dir.pop();
    dir
}

/// A trava de Sessão, conferida aqui porque quem pediu a troca pode não ter acesso ao pipe, e este processo, elevado,
/// tem. Sem resposta do Helper não há o que conferir, e trocá-lo pode ser a única saída.
fn refuse_in_session(pipe: &Path) -> io::Result<()> {
    let (answer, state) = mpsc::channel();
    let pipe = pipe.to_path_buf();
    // A leitura do pipe não tem prazo: se o Helper travou, a thread acaba com este processo.
    thread::spawn(move || answer.send(session_state(&pipe)));
    match state.recv_timeout(ANSWER_TIMEOUT) {
        Ok(Ok(Some(state))) if state != "disconnected" => Err(windows_error(ERROR_ACTIVE_CONNECTIONS)),
        _ => Ok(()),
    }
}

/// O estado que o Helper no ar informa ao receber o primeiro comando.
fn session_state(pipe: &Path) -> io::Result<Option<String>> {
    // Com SECURITY_IDENTIFICATION quem atende não age em nome deste administrador.
    let mut pipe = OpenOptions::new().read(true).write(true).security_qos_flags(SECURITY_IDENTIFICATION).open(pipe)?;
    pipe.write_all(b"{\"v\":2,\"cmd\":\"status\"}\n")?;
    let mut line = String::new();
    BufReader::new(pipe).read_line(&mut line)?;
    let frame: serde_json::Value = serde_json::from_str(&line)?;
    Ok(frame["state"].as_str().map(Into::into))
}

/// A pasta Program Files, dita pelo Windows: a variável de ambiente, quem chama pode trocar.
fn program_files() -> io::Result<PathBuf> {
    let mut text = ptr::null_mut();
    // SAFETY: `text` recebe um texto acabado em zero, que fica deste processo até o `CoTaskMemFree`.
    unsafe {
        let failed = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, ptr::null_mut(), &mut text);
        let found = if failed == 0 {
            let len = (0..).take_while(|&i| *text.add(i) != 0).count();
            Ok(OsString::from_wide(std::slice::from_raw_parts(text, len)).into())
        } else {
            Err(io::Error::from_raw_os_error(failed))
        };
        CoTaskMemFree(text.cast());
        found
    }
}

/// O caminho a registrar para `exe`, sem links. Recusa um de fora de `program_files`, onde só administradores
/// escrevem: em outra pasta, qualquer usuário trocaria o que o serviço roda como SYSTEM.
fn trusted_path(exe: &Path, program_files: &Path) -> io::Result<PathBuf> {
    match fs::canonicalize(exe)?.strip_prefix(fs::canonicalize(program_files)?) {
        Ok(inside) => Ok(program_files.join(inside)),
        Err(_) => Err(windows_error(ERROR_BAD_PATHNAME)),
    }
}

/// Registra o serviço e o inicia. Se ele já existe, troca o registro e o reinicia, o que encerra a Sessão.
fn install() -> io::Result<()> {
    let executable_path = trusted_path(&std::env::current_exe()?, &program_files()?)?;
    private_dir(&data_dir())?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: "VPN Connect Helper".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path,
        launch_arguments: vec![RUN_AS_SERVICE.into()],
        dependencies: vec![],
        // LocalSystem.
        account_name: None,
        account_password: None,
    };
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG;
    let service = match open(access)? {
        Some(service) => {
            stop(&service)?;
            service.change_config(&info).map_err(os_error)?;
            service
        }
        None => ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CREATE_SERVICE)
            .and_then(|manager| manager.create_service(&info, access))
            .map_err(os_error)?,
    };
    start(&service).map_err(os_error)?;
    wait_for(&service, ServiceState::Running)
}

/// Inicia o serviço, que volta sozinho se o processo cair, como no launchd do macOS: é ao iniciar que ele desfaz as
/// rotas e o DNS de uma Sessão interrompida.
fn start(service: &Service) -> windows_service::Result<()> {
    service.set_description("Runs the VPN sessions of VPN Connect.")?;
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) }]),
    })?;
    service.set_failure_actions_on_non_crash_failures(true)?;
    service.start::<&OsStr>(&[])
}

/// Para o serviço e tira o registro dele.
fn uninstall() -> io::Result<()> {
    let Some(service) = open(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE)? else { return Ok(()) };
    stop(&service)?;
    service.delete().map_err(os_error)
}

/// `None` se o serviço não está instalado.
fn open(access: ServiceAccess) -> io::Result<Option<Service>> {
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT).map_err(os_error)?;
    match manager.open_service(SERVICE_NAME, access).map_err(os_error) {
        Ok(service) => Ok(Some(service)),
        Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Para o serviço, se não está parado, e espera ele encerrar a Sessão. Um que ainda inicia recusa a parada, por
/// isso o pedido se repete até valer.
fn stop(service: &Service) -> io::Result<()> {
    let deadline = Instant::now() + CHANGE_TIMEOUT;
    loop {
        match service.query_status().map_err(os_error)?.current_state {
            ServiceState::Stopped => return Ok(()),
            ServiceState::StopPending => return wait_for(service, ServiceState::Stopped),
            // O pedido aceito também tem prazo: um Helper travado o aceita e não para.
            _ => match service.stop().map_err(os_error) {
                Err(e) if Instant::now() > deadline => return Err(e),
                Ok(_) if Instant::now() > deadline => return Err(windows_error(ERROR_SERVICE_REQUEST_TIMEOUT)),
                _ => sleep(Duration::from_millis(100)),
            },
        }
    }
}

/// Espera o serviço chegar a `state`; um que parou em vez de iniciar volta com o erro que ele deu.
fn wait_for(service: &Service, state: ServiceState) -> io::Result<()> {
    let deadline = Instant::now() + CHANGE_TIMEOUT;
    loop {
        let status = service.query_status().map_err(os_error)?;
        if status.current_state == state {
            return Ok(());
        }
        if status.current_state == ServiceState::Stopped {
            return Err(windows_error(match status.exit_code {
                ServiceExitCode::Win32(code) if code != NO_ERROR => code,
                _ => ERROR_PROCESS_ABORTED,
            }));
        }
        if Instant::now() > deadline {
            return Err(windows_error(ERROR_SERVICE_REQUEST_TIMEOUT));
        }
        sleep(Duration::from_millis(100));
    }
}

/// O serviço, numa thread que o Windows cria. Sem como informar o estado, não há a quem relatar o erro.
fn service_main(_arguments: Vec<OsString>) {
    let _ = serve();
}

fn serve() -> windows_service::Result<()> {
    let handle = service_control_handler::register(SERVICE_NAME, |control| match control {
        // O Preshutdown vem antes de o Windows parar os outros serviços, com a rede ainda no ar para o logout.
        ServiceControl::Stop | ServiceControl::Preshutdown => {
            shutdown::system::request();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let report = |current_state, controls_accepted, exit_code| {
        handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted,
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint: CHANGE_TIMEOUT,
            process_id: None,
        })
    };
    let none = ServiceControlAccept::empty();
    report(ServiceState::StartPending, none, NO_ERROR)?;
    let code = match log_to_file() {
        Err(e) => e.raw_os_error().map_or(ERROR_PROCESS_ABORTED, |code| code as u32),
        // O server só espera a parada depois de abrir o pipe: até lá o serviço ainda está iniciando.
        Ok(()) => match crate::run(async {
            let _ = report(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::PRESHUTDOWN, NO_ERROR);
            shutdown::requested().await;
            let _ = report(ServiceState::StopPending, none, NO_ERROR);
        }) {
            0 => NO_ERROR,
            _ => ERROR_PROCESS_ABORTED,
        },
    };
    report(ServiceState::Stopped, none, code)
}

/// Um serviço não tem stderr: o log vai para o `helper.log`, e o da vez anterior fica no `helper.old.log`.
fn log_to_file() -> io::Result<()> {
    let dir = data_dir();
    private_dir(&dir)?;
    let log = dir.join("helper.log");
    let _ = std::fs::rename(&log, dir.join("helper.old.log"));
    let file = private_file(&log)?;
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .target(env_logger::Target::Pipe(Box::new(file)))
        .init();
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::testing::fake_gateway::{FakeGateway, GatewayOptions, PASSWORD};
    use crate::testing::{allow_all, client, start};

    #[test]
    fn only_a_helper_in_program_files_becomes_the_service() {
        let root = std::env::temp_dir().join(format!("ovg-trusted-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (programs, other) = (root.join("Programs"), root.join("Other"));
        for dir in [&programs, &other] {
            fs::create_dir_all(dir.join("App")).unwrap();
            fs::write(dir.join("App").join("helper.exe"), "").unwrap();
        }
        let helper = Path::new("App").join("helper.exe");
        let refused = |exe: &Path| trusted_path(exe, &programs).unwrap_err().raw_os_error() == Some(ERROR_BAD_PATHNAME as i32);

        assert_eq!(trusted_path(&programs.join(&helper), &programs).unwrap(), programs.join(&helper));
        // O Windows não diferencia maiúsculas.
        assert_eq!(trusted_path(&root.join("PROGRAMS").join(&helper), &programs).unwrap(), programs.join(&helper));
        assert!(refused(&other.join(&helper)));
        assert!(refused(&programs.join("..").join("Other").join(&helper)));

        // Por um link de fora, o registrado é o arquivo de dentro.
        let link = root.join("link");
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).args([&link, &programs]).output().unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        assert_eq!(trusted_path(&link.join(&helper), &programs).unwrap(), programs.join(&helper));
        fs::remove_dir(&link).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn program_files_is_a_folder_that_exists() {
        assert!(program_files().unwrap().is_dir());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_refuses_the_change_until_it_ends() {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session) = start(allow_all()).await;
        assert!(refuse_in_session(&path).is_ok());

        let mut c = client(&path).await;
        c.send(json!({"v": 2, "cmd": "connect", "profile": gw.profile(), "password": PASSWORD, "otp": null})).await;
        while c.recv_skipping_logs().await["state"] != "connected" {}
        assert_eq!(refuse_in_session(&path).unwrap_err().raw_os_error(), Some(ERROR_ACTIVE_CONNECTIONS as i32));

        c.send(json!({"v": 2, "cmd": "disconnect"})).await;
        while c.recv_skipping_logs().await["state"] != "disconnected" {}
        assert!(refuse_in_session(&path).is_ok());
    }

    #[test]
    fn a_helper_that_does_not_answer_does_not_refuse_the_change() {
        assert!(refuse_in_session(Path::new(r"\\.\pipe\vpnconnect-nobody-here")).is_ok());
    }
}
