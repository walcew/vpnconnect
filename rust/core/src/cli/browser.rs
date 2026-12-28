//! A abertura do navegador no login pelo IdP. O comando do sistema fica em `system`.

use std::process::{Command, Stdio};
use std::str::FromStr;

use crate::models::is_web_url;
use crate::paths;

#[cfg_attr(windows, path = "browser/windows.rs")]
mod system;

/// O comando do `--browser`: o programa e os argumentos dele. Espaços separam, e aspas simples ou duplas agrupam; a
/// barra invertida é um caractere comum, para um caminho do Windows passar inteiro.
#[derive(Clone)]
pub struct BrowserCommand(Vec<String>);

impl FromStr for BrowserCommand {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (mut words, mut word, mut quote) = (Vec::new(), None::<String>, None);
        for c in text.chars() {
            match quote {
                Some(q) if c == q => quote = None,
                None if c == '"' || c == '\'' => {
                    quote = Some(c);
                    word.get_or_insert_default();
                }
                None if c.is_whitespace() => words.extend(word.take()),
                _ => word.get_or_insert_default().push(c),
            }
        }
        words.extend(word);
        if quote.is_some() {
            return Err("a quote is not closed");
        }
        if words.first().is_none_or(String::is_empty) {
            return Err("the command is empty");
        }
        Ok(Self(words))
    }
}

/// Abre a URL do login SAML com o `command` do `--browser` ou, sem ele, no navegador padrão, que no test home só a
/// registra em `opened-urls`: teste nunca abre navegador.
pub fn open(url: &str, command: Option<&BrowserCommand>) {
    if !is_web_url(url) {
        eprintln!("warning: not opening a login URL that is not http(s)");
        return;
    }
    if let Some(BrowserCommand(words)) = command {
        run(words, url);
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

/// Roda o comando do `--browser` com a URL por último, sem shell. Não espera que ele acabe: há navegador que só volta
/// quando a janela fecha. As saídas são descartadas: ele pode viver mais que a CLI e seguraria aberta a stderr de quem
/// a lê até o fim.
fn run(words: &[String], url: &str) {
    system::keep_outputs();
    let browser = Command::new(&words[0]).args(&words[1..]).arg(url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    match browser {
        Ok(mut child) => {
            std::thread::spawn(move || {
                if let Some(status) = child.wait().ok().filter(|s| !s.success()) {
                    eprintln!("warning: the browser command failed ({status})");
                }
            });
        }
        Err(e) => eprintln!("warning: could not open the browser: {}: {e}", words[0]),
    }
}
