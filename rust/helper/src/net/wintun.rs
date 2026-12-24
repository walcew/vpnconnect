//! O adaptador do túnel no Windows, pela `wintun.dll` oficial (api/wintun.h, 0.14): cria o adaptador e
//! troca pacotes IP com ele por dois anéis de memória.

use std::ffi::{c_void, CStr};
use std::time::{Duration, Instant};
use std::{io, mem, ptr, thread};

use tokio::sync::Notify;
use windows_sys::core::{w, BOOL, GUID, PCWSTR};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, HANDLE, HMODULE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::Threading::{RegisterWaitForSingleObject, UnregisterWaitEx, INFINITE, WT_EXECUTEDEFAULT};

/// Tamanho de cada anel: potência de 2, entre 128 KiB e 64 MiB.
const RING_CAPACITY: u32 = 4 << 20;
const MAX_PACKET: usize = 0xffff;
/// Quanto o fim do adaptador espera o Windows terminar de tirá-lo.
const REMOVAL_TIMEOUT: Duration = Duration::from_secs(5);

/// As funções da `wintun.dll`, com os nomes e tipos do `wintun.h`.
struct Api {
    create_adapter: unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> *mut c_void,
    close_adapter: unsafe extern "system" fn(*mut c_void),
    get_adapter_luid: unsafe extern "system" fn(*mut c_void, *mut NET_LUID_LH),
    start_session: unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void,
    end_session: unsafe extern "system" fn(*mut c_void),
    get_read_wait_event: unsafe extern "system" fn(*mut c_void) -> HANDLE,
    receive_packet: unsafe extern "system" fn(*mut c_void, *mut u32) -> *mut u8,
    release_receive_packet: unsafe extern "system" fn(*mut c_void, *const u8),
    allocate_send_packet: unsafe extern "system" fn(*mut c_void, u32) -> *mut u8,
    send_packet: unsafe extern "system" fn(*mut c_void, *const u8),
}

impl Api {
    /// Só da pasta do executável: o Helper é privilegiado e não carrega DLL do PATH nem do diretório
    /// atual. O System32 entra para as dependências dela.
    fn load() -> Result<Self, String> {
        // SAFETY: nome terminado em NUL; cada símbolo recebe o tipo que o wintun.h declara. A DLL nunca é
        // descarregada, então os ponteiros valem até o processo sair.
        unsafe {
            let dll = LoadLibraryExW(w!("wintun.dll"), ptr::null_mut(), LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
            if dll.is_null() {
                return Err(last_error("wintun.dll could not be loaded"));
            }
            Ok(Self {
                create_adapter: symbol(dll, c"WintunCreateAdapter")?,
                close_adapter: symbol(dll, c"WintunCloseAdapter")?,
                get_adapter_luid: symbol(dll, c"WintunGetAdapterLUID")?,
                start_session: symbol(dll, c"WintunStartSession")?,
                end_session: symbol(dll, c"WintunEndSession")?,
                get_read_wait_event: symbol(dll, c"WintunGetReadWaitEvent")?,
                receive_packet: symbol(dll, c"WintunReceivePacket")?,
                release_receive_packet: symbol(dll, c"WintunReleaseReceivePacket")?,
                allocate_send_packet: symbol(dll, c"WintunAllocateSendPacket")?,
                send_packet: symbol(dll, c"WintunSendPacket")?,
            })
        }
    }
}

/// SAFETY: `T` tem que ser o ponteiro de função do símbolo `name`.
unsafe fn symbol<T: Copy>(dll: HMODULE, name: &CStr) -> Result<T, String> {
    let address = GetProcAddress(dll, name.as_ptr().cast()).ok_or_else(|| last_error(&format!("wintun.dll has no {}", name.to_string_lossy())))?;
    Ok(mem::transmute_copy(&address))
}

fn last_error(what: &str) -> String {
    format!("{}: {}", what, io::Error::last_os_error())
}

/// Um adaptador do Wintun com a troca de pacotes aberta. Sai da rede, com o endereço e as rotas dele, no
/// `Drop` ou quando o processo morre; neste caso o registro do dispositivo fica até o próximo adaptador.
pub struct Adapter {
    api: Api,
    handle: *mut c_void,
    session: *mut c_void,
    wait: HANDLE,
    /// Avisado a cada vez que o Wintun sinaliza pacote novo. No heap, porque a espera guarda o endereço dele.
    readable: Box<Notify>,
}

// SAFETY: o wintun.h diz que as funções de pacote são thread-safe; as outras só rodam no `create` e no `Drop`.
unsafe impl Send for Adapter {}
unsafe impl Sync for Adapter {}

impl Adapter {
    /// `name` e `kind` terminam em NUL. Com o `guid` fixo o Windows reconhece a mesma rede a cada conexão.
    pub fn create(name: PCWSTR, kind: PCWSTR, guid: &GUID) -> Result<Self, String> {
        let mut adapter =
            Self { api: Api::load()?, handle: ptr::null_mut(), session: ptr::null_mut(), wait: ptr::null_mut(), readable: Box::default() };
        // SAFETY: strings e GUID válidos; em erro no meio, o `Drop` desfaz só o que não está nulo. O contexto
        // da espera vive até o `Drop`, que espera o último aviso.
        unsafe {
            adapter.handle = (adapter.api.create_adapter)(name, kind, guid);
            if adapter.handle.is_null() {
                return Err(last_error("tunnel adapter not created"));
            }
            adapter.session = (adapter.api.start_session)(adapter.handle, RING_CAPACITY);
            if adapter.session.is_null() {
                return Err(last_error("tunnel adapter not started"));
            }
            // O evento volta sozinho a não sinalizado: um aviso por sinal.
            let event = (adapter.api.get_read_wait_event)(adapter.session);
            let context = ptr::from_ref::<Notify>(&adapter.readable).cast();
            if RegisterWaitForSingleObject(&mut adapter.wait, event, Some(packet_arrived), context, INFINITE, WT_EXECUTEDEFAULT) == 0 {
                adapter.wait = ptr::null_mut();
                return Err(last_error("tunnel adapter not watched"));
            }
        }
        Ok(adapter)
    }

    pub fn luid(&self) -> u64 {
        let mut luid = NET_LUID_LH::default();
        // SAFETY: adaptador aberto; toda combinação de bits do LUID é um u64 válido.
        unsafe {
            (self.api.get_adapter_luid)(self.handle, &mut luid);
            luid.Value
        }
    }

    /// O próximo pacote que o sistema mandou pelo túnel, ou None se não há; aí se espera o `readable`.
    pub fn receive(&self) -> io::Result<Option<Vec<u8>>> {
        let mut len = 0;
        // SAFETY: sessão aberta; o pacote devolvido tem `len` bytes e é nosso até o release.
        unsafe {
            let packet = (self.api.receive_packet)(self.session, &mut len);
            if packet.is_null() {
                return match GetLastError() {
                    ERROR_NO_MORE_ITEMS => Ok(None),
                    e => Err(io::Error::from_raw_os_error(e as i32)),
                };
            }
            let copy = std::slice::from_raw_parts(packet, len as usize).to_vec();
            (self.api.release_receive_packet)(self.session, packet);
            Ok(Some(copy))
        }
    }

    pub async fn readable(&self) {
        self.readable.notified().await
    }

    /// Entrega um pacote ao sistema. Com o anel cheio o pacote se perde, como em qualquer interface.
    pub fn send(&self, packet: &[u8]) -> io::Result<()> {
        // O tamanho vem do gateway, e um pacote fora do limite faz o driver encerrar o anel.
        if packet.is_empty() || packet.len() > MAX_PACKET {
            return Ok(());
        }
        // SAFETY: sessão aberta; o buffer devolvido tem o tamanho pedido e é nosso até o send.
        unsafe {
            let buffer = (self.api.allocate_send_packet)(self.session, packet.len() as u32);
            if buffer.is_null() {
                return match GetLastError() {
                    ERROR_BUFFER_OVERFLOW => Ok(()),
                    e => Err(io::Error::from_raw_os_error(e as i32)),
                };
            }
            ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
            (self.api.send_packet)(self.session, buffer);
        }
        Ok(())
    }
}

/// SAFETY: `context` é o `Notify` do adaptador, que só se vai depois da última chamada.
unsafe extern "system" fn packet_arrived(context: *mut c_void, _timed_out: bool) {
    (*context.cast::<Notify>()).notify_one();
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: cada handle não nulo é nosso e está aberto. A espera sai primeiro: o evento é da sessão, e o
        // INVALID_HANDLE_VALUE faz a chamada voltar só depois do último aviso.
        unsafe {
            if !self.wait.is_null() {
                let _: BOOL = UnregisterWaitEx(self.wait, INVALID_HANDLE_VALUE);
            }
            if !self.session.is_null() {
                (self.api.end_session)(self.session);
            }
            if !self.handle.is_null() {
                let luid = self.luid();
                (self.api.close_adapter)(self.handle);
                wait_removed(luid);
            }
        }
    }
}

/// Espera o Windows tirar a interface, o que ele termina dezenas de milissegundos depois do close: até lá, criar
/// outro adaptador com o mesmo GUID, como numa reconexão, pega o que está saindo.
fn wait_removed(luid: u64) {
    let deadline = Instant::now() + REMOVAL_TIMEOUT;
    let mut row = MIB_IF_ROW2 { InterfaceLuid: NET_LUID_LH { Value: luid }, ..Default::default() };
    // SAFETY: linha com a interface preenchida, como a chamada pede.
    while unsafe { GetIfEntry2(&mut row) } == 0 {
        if Instant::now() > deadline {
            return log::warn!("the tunnel adapter is still being removed");
        }
        thread::sleep(Duration::from_millis(5));
    }
}
