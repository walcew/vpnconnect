//! O navegador padrão do Windows, pelo manipulador do sistema para o endereço.

use std::io;
use std::ptr;

use windows_sys::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// Abre `url`, já conferida como http(s). `Err` só se não deu para pedir ao sistema.
pub fn open(url: &str) -> io::Result<()> {
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    // SAFETY: os textos vivem até o fim da chamada. O manipulador pode ser um objeto COM, que pede o COM iniciado
    // nesta thread; iniciá-lo de novo não é erro, e ele acaba com o processo.
    let result = unsafe {
        CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32);
        ShellExecuteW(ptr::null_mut(), wide("open").as_ptr(), wide(url).as_ptr(), ptr::null(), ptr::null(), SW_SHOWNORMAL)
    };
    // Um valor até 32 é erro; acima, sucesso.
    if result as usize <= 32 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
