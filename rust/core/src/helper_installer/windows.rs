//! A instalação do Helper no Windows: um serviço, que o executável dele, ao lado deste, põe e tira. Sem um terminal
//! elevado, é o Windows que pede a permissão de administrador.

use std::ffi::OsStr;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr;

use windows_service::service::ServiceAccess;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DISABLED_BY_POLICY, ERROR_ACTIVE_CONNECTIONS, ERROR_BAD_PATHNAME, ERROR_CANCELLED, ERROR_INVALID_OWNER,
    ERROR_SERVICE_DOES_NOT_EXIST,
};
use windows_sys::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::StationsAndDesktops::{GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, CREATE_NO_WINDOW, INFINITE};
use windows_sys::Win32::UI::Shell::{
    IsUserAnAdmin, ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, WSF_VISIBLE};

use super::AdminError;

/// O log do Helper; par de `log_to_file` em helper/src/service/windows.rs.
pub const LOG_PATH: &str = r"%ProgramData%\VPN Connect\helper.log";

/// Par de `SERVICE_NAME` em helper/src/service/windows.rs.
const SERVICE_NAME: &str = "VPNConnectHelper";
/// Par do `KEEP_SESSION` de lá: o Helper recusa a troca com uma Sessão no ar.
const KEEP_SESSION: &str = "--keep-session";

/// Um serviço que não deixa este usuário consultá-lo também está instalado.
pub fn is_installed() -> bool {
    ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT).is_ok_and(|manager| {
        match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
            Err(windows_service::Error::Winapi(e)) => e.raw_os_error() != Some(ERROR_SERVICE_DOES_NOT_EXIST as i32),
            _ => true,
        }
    })
}

pub fn install() -> Result<(), AdminError> {
    change("install", "Installation")
}

pub fn uninstall() -> Result<(), AdminError> {
    change("uninstall", "Uninstall")
}

/// Roda `vpnconnect-helper.exe <action>` como administrador e espera ele acabar; `what` é o nome da ação nos erros.
fn change(action: &str, what: &str) -> Result<(), AdminError> {
    let failed = |e: io::Error| AdminError::Failed(format!("{what} failed: {e}"));
    let helper = std::env::current_exe().map_err(failed)?.with_file_name("vpnconnect-helper.exe");
    if !helper.exists() {
        return Err(AdminError::Failed(format!("Helper binary not found at {}", helper.display())));
    }
    // SAFETY: não recebe nada; diz se este processo já é de um administrador elevado.
    let code = if unsafe { IsUserAnAdmin() } != 0 {
        let out = Command::new(&helper).args([action, KEEP_SESSION]).creation_flags(CREATE_NO_WINDOW).output();
        out.map(|out| out.status.code().unwrap_or(1))
    } else if someone_can_answer() {
        run_elevated(&helper, &format!("{action} {KEEP_SESSION}"))
    } else {
        return Err(AdminError::ElevationDenied(format!(
            "{what} needs administrator permission, and nobody can answer the Windows prompt here: run it in an elevated terminal"
        )));
    };
    match code.map_err(|e| refusal(e, what))? {
        0 => Ok(()),
        code => Err(failure(code, what)),
    }
}

/// O Helper sai com o erro do Windows que o parou; o texto do sistema não diz o que fazer com os que ele mesmo escolhe.
fn failure(code: i32, what: &str) -> AdminError {
    let reason = match code as u32 {
        ERROR_ACTIVE_CONNECTIONS => return AdminError::SessionActive,
        ERROR_BAD_PATHNAME => "the Helper runs as the system, so VPN Connect must be in Program Files, where only administrators can change it".into(),
        ERROR_INVALID_OWNER => r"%ProgramData%\VPN Connect belongs to another user: delete that folder and try again".into(),
        _ => io::Error::from_raw_os_error(code).to_string(),
    };
    AdminError::Failed(format!("{what} failed: {reason}"))
}

/// O erro de quem não chegou a rodar o Helper: a permissão recusada, pela pessoa, pelo prazo do pedido ou pela
/// política da máquina, ou outra falha.
fn refusal(e: io::Error, what: &str) -> AdminError {
    match e.raw_os_error().map(|code| code as u32) {
        Some(ERROR_CANCELLED | ERROR_ACCESS_DISABLED_BY_POLICY) => {
            AdminError::ElevationDenied(format!("{what} cancelled: it needs administrator permission, and it was refused"))
        }
        _ => AdminError::Failed(format!("{what} failed: {e}")),
    }
}

/// Este processo roda na área de trabalho de alguém. Num serviço, no ssh ou numa tarefa em segundo plano ninguém
/// veria o pedido.
fn someone_can_answer() -> bool {
    let mut flags = USEROBJECTFLAGS::default();
    // SAFETY: a window station é a deste processo, que não a fecha, e `flags` recebe o resultado.
    let read = unsafe {
        GetUserObjectInformationW(GetProcessWindowStation(), UOI_FLAGS, (&raw mut flags).cast(), size_of::<USEROBJECTFLAGS>() as u32, ptr::null_mut())
    };
    read != 0 && flags.dwFlags & WSF_VISIBLE as u32 != 0
}

/// Roda `program parameters` com o pedido de elevação do Windows e devolve o código de saída. Bloqueia enquanto o pedido
/// está aberto; sem resposta, o Windows o recusa sozinho.
fn run_elevated(program: &Path, parameters: &str) -> io::Result<i32> {
    let wide = |text: &OsStr| text.encode_wide().chain([0]).collect::<Vec<u16>>();
    let (verb, file, parameters) = (wide(OsStr::new("runas")), wide(program.as_os_str()), wide(OsStr::new(parameters)));
    let mut request = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        // Sem outra janela de erro, e com o processo de volta para esperar por ele.
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    let mut code = 0;
    // SAFETY: os textos vivem até o fim da chamada. Com sucesso, `hProcess` é um handle que fica deste processo, e o
    // OwnedHandle o fecha. O pedido pode usar um objeto COM, que pede o COM iniciado nesta thread; iniciá-lo de novo
    // não é erro.
    unsafe {
        CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32);
        if ShellExecuteExW(&mut request) == 0 {
            return Err(io::Error::last_os_error());
        }
        let process = OwnedHandle::from_raw_handle(request.hProcess);
        WaitForSingleObject(process.as_raw_handle(), INFINITE);
        if GetExitCodeProcess(process.as_raw_handle(), &mut code) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(code as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// O Helper não está ao lado do executável dos testes: nada chega a pedir a elevação.
    #[test]
    fn without_the_helper_beside_the_app_nothing_is_asked() {
        for step in [install(), uninstall()] {
            let Err(AdminError::Failed(reason)) = step else { panic!("{step:?}") };
            assert!(reason.starts_with("Helper binary not found at ") && reason.ends_with("vpnconnect-helper.exe"), "{reason}");
        }
    }

    #[test]
    fn a_refused_elevation_is_told_apart_from_other_failures() {
        for code in [ERROR_CANCELLED, ERROR_ACCESS_DISABLED_BY_POLICY] {
            let refused = refusal(io::Error::from_raw_os_error(code as i32), "Installation");
            assert!(
                matches!(&refused, AdminError::ElevationDenied(m) if m.starts_with("Installation cancelled") && m.contains("administrator permission")),
                "{refused}"
            );
        }
        let failed = refusal(io::Error::other("boom"), "Uninstall");
        assert!(matches!(&failed, AdminError::Failed(m) if m == "Uninstall failed: boom"), "{failed}");
    }

    #[test]
    fn the_errors_the_helper_chooses_say_what_to_do() {
        assert!(matches!(failure(ERROR_ACTIVE_CONNECTIONS as i32, "Uninstall"), AdminError::SessionActive));
        for (code, advice) in [(ERROR_BAD_PATHNAME, "must be in Program Files"), (ERROR_INVALID_OWNER, "delete that folder")] {
            let failed = failure(code as i32, "Installation");
            assert!(matches!(&failed, AdminError::Failed(m) if m.starts_with("Installation failed: ") && m.contains(advice)), "{failed}");
        }
    }
}
