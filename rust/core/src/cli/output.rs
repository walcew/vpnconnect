//! O contrato de saída, o das CLIs `nuvemteam`/`nuvemworks` sem `--dry-run` nem i18n:
//!
//! | saída | quando | `code` no `--json` |
//! |---|---|---|
//! | 0 | sucesso | — |
//! | 1 | recusa do Helper, do gateway ou da checagem antes de conectar; pedido de administrador recusado, sem quem o responda ou falho no `helper install`/`uninstall` | `HELPER_REFUSED`, `PROFILE_NOT_FOUND`, `PROFILE_AMBIGUOUS`, `PROFILE_NAME_TAKEN`, `INVALID_DNS_DOMAIN`, `INVALID_ROUTE`, `INVALID_CERT_DIGEST`, `OTP_REQUIRED`, `CREDENTIALS_MISSING`, `SESSION_ACTIVE`, `CERT_UNTRUSTED`, `NO_OTP_PENDING`, `LOGIN_FAILED`, `CONNECT_FAILED`, `CONNECT_CANCELLED`, `TIMEOUT`, `HELPER_INSTALL_CANCELLED`, `ELEVATION_DENIED`, `HELPER_INSTALL_FAILED` |
//! | 255 | falha da CLI: argumento, falha interna (IO, saída fechada), Helper inacessível | `INVALID_ARGUMENT`, `CLI_ERROR`, `HELPER_UNAVAILABLE`, `HELPER_UNAUTHORIZED`, `HELPER_NOT_INSTALLED`, `HELPER_OUTDATED` |
//! | 130 | Ctrl-C | — |
//!
//! Com `--json`, a stdout leva só o JSON do resultado, numa linha, e o erro sai na stderr como
//! `{"error":{"code","message"}}`, mais `cert_digest` no `CERT_UNTRUSTED`. Sem ele, a stderr
//! leva só a mensagem.

use serde_json::{json, Value};

use super::console;
use crate::helper_client::HelperError;

pub const EXIT_REFUSED: u8 = 1;
pub const EXIT_FAILURE: u8 = 255;
pub const EXIT_INTERRUPTED: i32 = 130;

/// Uma falha do comando, com o código estável e a saída da tabela.
#[derive(Debug)]
pub struct CliError {
    pub exit: u8,
    pub code: &'static str,
    pub message: String,
    /// sha256 do certificado recusado, só no `CERT_UNTRUSTED`.
    pub cert_digest: Option<String>,
}

impl CliError {
    pub fn failure(code: &'static str, message: impl Into<String>) -> Self {
        Self { exit: EXIT_FAILURE, code, message: message.into(), cert_digest: None }
    }

    /// Falha interna da CLI (IO, saída fechada), não de argumento nem do Helper.
    pub fn cli(message: impl Into<String>) -> Self {
        Self::failure("CLI_ERROR", message)
    }

    pub fn refused(code: &'static str, message: impl Into<String>) -> Self {
        Self { exit: EXIT_REFUSED, code, message: message.into(), cert_digest: None }
    }
}

impl From<HelperError> for CliError {
    fn from(e: HelperError) -> Self {
        match e {
            HelperError::Unavailable(m) => Self::failure("HELPER_UNAVAILABLE", format!("Helper unavailable: {m}")),
            HelperError::Unauthorized => Self::failure("HELPER_UNAUTHORIZED", e.to_string()),
            HelperError::Refused(m) => Self::refused("HELPER_REFUSED", m),
        }
    }
}

/// Um valor JSON como a saída humana o mostra: lista separada por vírgula, `None` se não há
/// nada a mostrar (null ou vazio).
pub fn text(value: &Value) -> Option<String> {
    let text = match value {
        Value::Null => return None,
        Value::String(s) => s.clone(),
        Value::Array(items) => items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    };
    Some(text).filter(|t| !t.is_empty())
}

/// O formato da saída: o único ponto que decide entre JSON e texto.
pub struct Out {
    pub json: bool,
}

impl Out {
    /// O resultado: `value` em uma linha com `--json`, senão o texto de `human`, com as quebras de linha dele.
    pub fn emit(&self, value: &Value, human: impl FnOnce() -> String) {
        if self.json {
            println!("{}", console::json(value.to_string()));
        } else {
            let text = human();
            print!("{}{text}", console::stdout_mark(&text));
        }
    }

    /// Escreve o erro na stderr e devolve o código de saída dele.
    pub fn fail(&self, e: CliError) -> u8 {
        if self.json {
            let mut error = json!({"code": e.code, "message": e.message});
            if let Some(digest) = e.cert_digest {
                error["cert_digest"] = json!(digest);
            }
            eprintln!("{}", console::json(json!({ "error": error }).to_string()));
        } else {
            eprintln!("{}{}", console::stderr_mark(&e.message), e.message);
        }
        e.exit
    }
}

/// A linha de comando não fechou: `--help` e `--version` saem com 0; o resto é 255, com o
/// envelope se a linha pedia `--json`.
pub fn usage_error(e: clap::Error) -> u8 {
    if e.exit_code() == 0 {
        let _ = e.print();
        return 0;
    }
    if std::env::args_os().any(|a| a == "--json") {
        let error = json!({"error": {"code": "INVALID_ARGUMENT", "message": e.render().to_string().trim()}});
        eprintln!("{}", console::json(error.to_string()));
    } else {
        let _ = e.print();
    }
    EXIT_FAILURE
}
