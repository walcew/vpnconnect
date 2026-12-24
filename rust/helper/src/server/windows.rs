//! O canal do Helper no Windows: um named pipe, com a identidade de quem conecta dada pelo sistema.

use std::fmt;
use std::io;
use std::mem;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::core::{w, BOOL, PCWSTR};
use windows_sys::Win32::Foundation::{LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, RevertToSelf, TokenSessionId, TokenUser, WinBuiltinAdministratorsSid,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSActive, WTSConnectState, WTSFreeMemory, WTSQuerySessionInformationW, WTSQueryUserToken, WTS_CONNECTSTATE_CLASS,
    WTS_CURRENT_SERVER_HANDLE,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

use super::{Authorizer, Connection, Listener};

pub const SOCKET_PATH: &str = r"\\.\pipe\vpnconnect-helper";

/// O SID do SYSTEM.
const SYSTEM: &str = "S-1-5-18";

/// Quem conectou, segundo o token de acesso com que abriu o pipe.
pub struct Peer {
    /// O SID do usuário.
    user: String,
    /// O número do logon do Windows em que o processo roda; os serviços ficam no 0.
    logon: u32,
    /// O grupo dos administradores vale neste token. Num administrador sem elevação, não vale.
    administrator: bool,
}

impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "user {} in Windows session {}", self.user, self.logon)
    }
}

/// O SYSTEM, um administrador elevado e o Usuário presente, lido a cada checagem porque muda com a troca rápida de
/// usuário e com a Área de Trabalho Remota. Só o SYSTEM pode lê-lo: um Helper aberto num terminal atende só os outros dois.
pub fn authorizer() -> Authorizer {
    policy(present_user)
}

/// A regra de `is_authorized` com a origem do Usuário presente de cada logon injetável.
fn policy(present_user: impl Fn(u32) -> Option<String> + Send + Sync + 'static) -> Authorizer {
    Arc::new(move |peer| is_authorized(peer, &present_user))
}

/// Um programa aberto como outra pessoa no logon de quem está presente (`runas`) não é dele, por isso não basta o logon.
fn is_authorized(peer: &Peer, present_user: impl Fn(u32) -> Option<String>) -> bool {
    peer.administrator || peer.user == SYSTEM || present_user(peer.logon).is_some_and(|user| user == peer.user)
}

/// O SID do usuário de `logon`, se ele está ativo, no console ou por Área de Trabalho Remota.
fn present_user(logon: u32) -> Option<String> {
    let (mut state, mut len) = (ptr::null_mut(), 0);
    // SAFETY: `state` recebe um bloco com o estado, deste processo até o `WTSFreeMemory`, e `token`, um handle de que o
    // OwnedHandle fica dono.
    unsafe {
        check(WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, logon, WTSConnectState, &mut state, &mut len)).ok()?;
        let active = *state.cast::<WTS_CONNECTSTATE_CLASS>() == WTSActive;
        WTSFreeMemory(state.cast());
        if !active {
            return None;
        }
        let mut token = ptr::null_mut();
        check(WTSQueryUserToken(logon, &mut token)).ok()?;
        user_of(OwnedHandle::from_raw_handle(token).as_raw_handle()).ok()
    }
}

/// O SID do usuário de `token`.
fn user_of(token: HANDLE) -> io::Result<String> {
    // O TOKEN_USER e o SID para o qual ele aponta.
    let mut user = [0usize; 16];
    let mut text = ptr::null_mut();
    // SAFETY: o SID fica dentro de `user`; `text` recebe um texto acabado em zero, deste processo até o `LocalFree`.
    unsafe {
        check(GetTokenInformation(token, TokenUser, user.as_mut_ptr().cast(), size_of_val(&user) as u32, &mut 0))?;
        check(ConvertSidToStringSidW((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text))?;
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Ok(sid)
    }
}

fn check(done: BOOL) -> io::Result<()> {
    if done == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// A permissão de um objeto do Helper: do SYSTEM, dos administradores elevados e do dono, que é quem roda o Helper; no
/// serviço, os próprios administradores.
pub struct Permission(PSECURITY_DESCRIPTOR);

impl Permission {
    /// Só eles: a do diretório de estado, que a passa ao que nasce nele.
    pub fn private() -> io::Result<Self> {
        // Sem herdar nada (P), acesso total (FA) ao SYSTEM (SY), aos administradores (BA) e ao dono (OW).
        Self::new(w!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"))
    }

    /// A do pipe: quem está num logon interativo (IU) também o abre, e o `Authorizer` decide. Só para ler e escrever,
    /// FILE_GENERIC_READ | FILE_WRITE_DATA: o GENERIC_WRITE deixaria criar outra instância e se passar pelo Helper.
    fn pipe() -> io::Result<Self> {
        Self::new(w!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;0x12008b;;;IU)"))
    }

    fn new(rules: PCWSTR) -> io::Result<Self> {
        let mut descriptor = ptr::null_mut();
        // SAFETY: `rules` é um texto estático, e `descriptor` recebe um bloco que fica deste valor até o `drop`.
        check(unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(rules, SDDL_REVISION_1, &mut descriptor, ptr::null_mut()) })?;
        Ok(Self(descriptor))
    }

    /// O descritor, válido enquanto `self` viver.
    pub fn descriptor(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    /// Para criar um objeto já com a permissão; vale enquanto `self` viver.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: self.0, bInheritHandle: 0 }
    }
}

impl Drop for Permission {
    fn drop(&mut self) {
        // SAFETY: o bloco veio do sistema em `new` e ninguém mais o usa.
        unsafe { LocalFree(self.0) };
    }
}

/// Uma instância do pipe, sem aceitar clientes de outra máquina.
fn instance(path: &Path, first: bool) -> io::Result<NamedPipeServer> {
    let permission = Permission::pipe()?;
    let mut attributes = permission.attributes();
    // SAFETY: os atributos e o descritor deles vivem até o fim da chamada, que só os lê.
    unsafe { ServerOptions::new().first_pipe_instance(first).create_with_security_attributes_raw(path, (&raw mut attributes).cast()) }
}

/// Abre o pipe. Falha se outro processo já tem um com este nome.
pub fn bind(path: &Path) -> io::Result<impl Listener> {
    Ok(Pipe { path: path.to_path_buf(), next: instance(path, true)? })
}

/// Nada a fazer: o pipe some com o processo.
pub fn unbind(_path: &Path) {}

struct Pipe {
    path: PathBuf,
    /// A instância à espera do próximo cliente. Há sempre uma: sem nenhuma, o nome deixaria de existir.
    next: NamedPipeServer,
}

impl Listener for Pipe {
    type Connection = NamedPipeServer;

    async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        self.next.connect().await?;
        let next = instance(&self.path, false)?;
        Ok(mem::replace(&mut self.next, next))
    }
}

impl Connection for NamedPipeServer {
    /// Lê o token do cliente, e não o processo dele: um número de processo pode já ser de outro.
    ///
    /// Um cliente aberto com SECURITY_CONTEXT_TRACKING é quem a thread dele era ao escrever, e não ao abrir. Isso não o
    /// deixa passar por outro: o Windows recusa a escrita com um token que ele só pode identificar, como o elevado de um
    /// administrador sem elevação.
    fn peer(&self) -> io::Result<Peer> {
        let (mut token, mut logon, mut administrator) = (ptr::null_mut(), 0u32, 0);
        let mut administrators = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
        // SAFETY: o handle do pipe fica aberto enquanto `self` viver, e o OwnedHandle fica dono de `token`. Os outros
        // ponteiros são de variáveis locais, com o tamanho informado.
        unsafe {
            check(ImpersonateNamedPipeClient(self.as_raw_handle()))?;
            let opened = check(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token));
            if RevertToSelf() == 0 {
                // A thread seguiria agindo em nome do cliente nas outras conexões.
                std::process::abort();
            }
            opened?;
            let token = OwnedHandle::from_raw_handle(token);
            let token = token.as_raw_handle();
            check(GetTokenInformation(token, TokenSessionId, (&raw mut logon).cast(), size_of_val(&logon) as u32, &mut 0))?;
            let sid = administrators.as_mut_ptr().cast();
            check(CreateWellKnownSid(WinBuiltinAdministratorsSid, ptr::null_mut(), sid, &mut { SECURITY_MAX_SID_SIZE }))?;
            check(CheckTokenMembership(token, sid, &mut administrator))?;
            Ok(Peer { user: user_of(token)?, logon, administrator: administrator != 0 })
        }
    }
}

/// A ACL do descritor como o Windows a escreve: `D:`, `P` se não herda nada, e um item por permissão. Libera
/// `descriptor`, que veio do sistema.
#[cfg(test)]
pub fn describe_acl(descriptor: PSECURITY_DESCRIPTOR) -> String {
    use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
    let (mut text, mut len) = (ptr::null_mut(), 0);
    // SAFETY: `descriptor` e `text`, com `len` caracteres, são deste processo até o `LocalFree`.
    unsafe {
        assert_ne!(ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut text, &mut len), 0);
        let acl = String::from_utf16_lossy(std::slice::from_raw_parts(text, len as usize)).trim_end_matches('\0').to_string();
        LocalFree(text.cast());
        LocalFree(descriptor);
        acl
    }
}

/// Um endereço livre para o teste `name`.
#[cfg(test)]
pub fn temp_address(name: &str) -> PathBuf {
    PathBuf::from(format!(r"\\.\pipe\{name}"))
}

/// O lado do cliente, para os testes do servidor. Tenta de novo enquanto o servidor não abre a próxima instância.
#[cfg(test)]
pub async fn connect(path: &Path) -> io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    loop {
        match tokio::net::windows::named_pipe::ClientOptions::new().open(path) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
            r => return r,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{allow_all, connect, start};
    use serde_json::json;
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

    /// O usuário e o logon deste processo, que nos testes também é o cliente.
    fn me() -> (String, u32) {
        let (mut token, mut logon) = (ptr::null_mut(), 0);
        // SAFETY: `token` recebe um handle de que o OwnedHandle fica dono, e `logon`, o resultado.
        unsafe {
            check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)).unwrap();
            check(ProcessIdToSessionId(std::process::id(), &mut logon)).unwrap();
            (user_of(OwnedHandle::from_raw_handle(token).as_raw_handle()).unwrap(), logon)
        }
    }

    /// Este processo é de um administrador elevado, como no CI e pelo ssh da VM.
    fn elevated() -> bool {
        // SAFETY: não recebe nada.
        unsafe { IsUserAnAdmin() != 0 }
    }

    #[tokio::test]
    async fn authorizer_receives_the_identity_of_the_client_token() {
        let seen = Arc::new(std::sync::Mutex::new(None));
        let s = seen.clone();
        let (path, _s) = start(Arc::new(move |peer: &Peer| {
            *s.lock().unwrap() = Some((peer.user.clone(), peer.logon, peer.administrator));
            true
        }))
        .await;
        let mut c = connect(&path).await;
        c.send(json!({"v": 2, "cmd": "status"})).await;
        c.recv().await.unwrap();
        let (user, logon) = me();
        assert_eq!(*seen.lock().unwrap(), Some((user, logon, elevated())));
    }

    #[tokio::test]
    async fn real_policy_through_the_pipe_follows_the_present_user() {
        if elevated() {
            return; // um administrador elevado é sempre aceito, então a regra não é exercitada
        }
        let (user, logon) = me();
        for (present, accepted) in [(None, false), (Some("S-1-5-21-1-1-1-1001".to_string()), false), (Some(user), true)] {
            let (path, _s) = start(policy(move |asked| present.clone().filter(|_| asked == logon))).await;
            let mut c = connect(&path).await;
            c.send(json!({"v": 2, "cmd": "status"})).await;
            // Aceito: o primeiro quadro é o evento de estado, sem `ok`.
            assert_eq!(c.recv().await.unwrap()["ok"] != false, accepted);
        }
    }

    #[test]
    fn policy_accepts_only_the_system_elevated_administrators_and_the_present_user() {
        const ANA: &str = "S-1-5-21-1-1-1-1001";
        const BIA: &str = "S-1-5-21-1-1-1-1002";
        let peer = |user: &str, logon, administrator| Peer { user: user.into(), logon, administrator };
        // A Ana está no logon 2; o 1 é o que a Bia deixou aberto, e o 0, o dos serviços.
        let present = |logon| (logon == 2).then(|| ANA.to_string());
        let nobody = |_| None;

        assert!(is_authorized(&peer(SYSTEM, 0, false), nobody));
        assert!(is_authorized(&peer(BIA, 0, true), nobody));
        assert!(is_authorized(&peer(BIA, 1, true), present));
        assert!(is_authorized(&peer(ANA, 2, false), present));

        assert!(!is_authorized(&peer(BIA, 1, false), present), "her logon is not the active one");
        assert!(!is_authorized(&peer(BIA, 2, false), present), "her program in someone else's logon");
        assert!(!is_authorized(&peer(ANA, 0, false), present), "no interactive logon");
        assert!(!is_authorized(&peer(ANA, 1, false), present), "another logon of hers, not active");
        assert!(!is_authorized(&peer(ANA, 2, false), nobody));
    }

    #[tokio::test]
    async fn who_is_logged_on_can_open_the_pipe_but_not_create_another() {
        use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
        use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
        let path = temp_address(&format!("ovg-pipe-acl-{}", std::process::id()));
        // A segunda instância é a que atende depois do primeiro cliente.
        for pipe in [instance(&path, true).unwrap(), instance(&path, false).unwrap()] {
            let mut current = ptr::null_mut();
            // SAFETY: o handle é o do pipe, aberto até o fim da chamada, e `current` recebe o descritor.
            let read = unsafe {
                GetSecurityInfo(
                    pipe.as_raw_handle(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut current,
                )
            };
            assert_eq!(read, 0);
            let acl = describe_acl(current);
            let mut rules: Vec<&str> = acl.split('(').skip(1).map(|rule| rule.trim_end_matches(')')).collect();
            rules.sort_unstable();
            // Sem o FILE_CREATE_PIPE_INSTANCE (0x4) para o IU.
            assert_eq!(rules, ["A;;0x12008b;;;IU", "A;;FA;;;BA", "A;;FA;;;OW", "A;;FA;;;SY"], "{acl}");
        }
    }

    #[tokio::test]
    async fn a_client_cannot_pass_for_someone_it_can_only_identify() {
        use std::io::Write;
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Foundation::ERROR_BAD_IMPERSONATION_LEVEL;
        use windows_sys::Win32::Security::{ImpersonateSelf, SecurityIdentification};
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_WRITE_DATA, SECURITY_CONTEXT_TRACKING, SECURITY_IDENTIFICATION};
        let path = temp_address(&format!("ovg-pipe-tracking-{}", std::process::id()));
        let mut listener = bind(&path).unwrap();
        let mut client = std::fs::OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | FILE_WRITE_DATA)
            .security_qos_flags(SECURITY_IDENTIFICATION | SECURITY_CONTEXT_TRACKING)
            .open(&path)
            .unwrap();
        client.write_all(b"{").unwrap();
        // SAFETY: não recebe ponteiro; a thread volta a ser ela mesma antes de qualquer `assert`.
        let (borrowed, written) = unsafe {
            let borrowed = check(ImpersonateSelf(SecurityIdentification));
            let written = client.write_all(b"}");
            assert_ne!(RevertToSelf(), 0);
            (borrowed, written)
        };
        borrowed.unwrap();
        assert_eq!(written.unwrap_err().raw_os_error(), Some(ERROR_BAD_IMPERSONATION_LEVEL as i32));
        let connection = listener.accept().await.unwrap();
        assert_eq!(connection.peer().unwrap().user, me().0);
    }

    #[tokio::test]
    async fn a_pipe_that_already_exists_is_not_shared() {
        let (path, _s) = start(allow_all()).await;
        assert!(bind(&path).is_err());
    }

    #[tokio::test]
    async fn a_client_that_leaves_at_once_does_not_stop_the_next_ones() {
        let (path, _s) = start(allow_all()).await;
        for _ in 0..3 {
            drop(connect(&path).await);
        }
        let mut c = connect(&path).await;
        c.send(json!({"v": 2, "cmd": "status"})).await;
        assert_eq!(c.recv().await.unwrap()["state"], "disconnected");
    }
}
