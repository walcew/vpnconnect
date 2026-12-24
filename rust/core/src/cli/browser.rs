//! A abertura do navegador no login pelo IdP. O comando do sistema fica em `system`.

use crate::models::is_web_url;
use crate::paths;

#[cfg_attr(windows, path = "browser/windows.rs")]
mod system;

/// Abre a URL do login SAML no navegador padrão. No test home só a registra em `opened-urls`:
/// teste nunca abre navegador.
pub fn open(url: &str) {
    if !is_web_url(url) {
        eprintln!("warning: not opening a login URL that is not http(s)");
        return;
    }
    if let Some(home) = paths::test_home() {
        use std::io::Write;
        let file = std::fs::OpenOptions::new().create(true).append(true).open(home.join("opened-urls"));
        let _ = file.and_then(|mut f| writeln!(f, "{url}"));
        return;
    }
    if let Err(e) = system::open(url) {
        eprintln!("warning: could not open the browser: {e}");
    }
}
