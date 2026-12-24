//! A saída no Windows. No console o Rust escreve em Unicode, e num arquivo (o `>` do Prompt de Comando) o UTF-8 fica
//! como está. Num pipe, o Windows PowerShell lê a saída de um programa na página de código do console, a não ser que
//! ela comece com a marca de UTF-8.

use std::fmt::Write;
use std::os::windows::io::{AsRawHandle, RawHandle};

use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
use windows_sys::Win32::System::Console::GetConsoleOutputCP;

const UTF8_CODE_PAGE: u32 = 65001;

/// A linha de JSON só em ASCII, que todo programa lê igual em qualquer página de código, e sem a marca, que um leitor
/// de JSON recusa. No JSON, o que não é ASCII só aparece dentro de um texto, onde `\u` vale.
pub fn json(line: String) -> String {
    if line.is_ascii() {
        return line;
    }
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
}

/// O que vai antes de um texto na stdout.
pub fn stdout_mark(text: &str) -> &'static str {
    mark(std::io::stdout().as_raw_handle(), text)
}

/// O que vai antes de um texto na stderr.
pub fn stderr_mark(text: &str) -> &'static str {
    mark(std::io::stderr().as_raw_handle(), text)
}

fn mark(handle: RawHandle, text: &str) -> &'static str {
    // SAFETY: as duas só leem o estado do handle e o do console.
    let (kind, code_page) = unsafe { (GetFileType(handle), GetConsoleOutputCP()) };
    if needs_mark(kind == FILE_TYPE_PIPE, code_page, text) {
        "\u{feff}"
    } else {
        ""
    }
}

/// Sem console (`code_page` 0) quem lê o pipe não é um console, e o UTF-8 basta.
fn needs_mark(pipe: bool, code_page: u32, text: &str) -> bool {
    pipe && code_page != 0 && code_page != UTF8_CODE_PAGE && !text.is_ascii()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_text_with_accents_in_a_pipe_of_a_non_utf8_console_is_marked() {
        assert!(needs_mark(true, 437, "Conexão"));
        assert!(!needs_mark(true, 437, "Connection"));
        assert!(!needs_mark(false, 437, "Conexão"));
        assert!(!needs_mark(true, UTF8_CODE_PAGE, "Conexão"));
        assert!(!needs_mark(true, 0, "Conexão"));
    }

    #[test]
    fn json_keeps_its_value_in_ascii() {
        let value = serde_json::json!({"name": "São Paulo… 😀 \"x\""});
        let line = json(value.to_string());
        assert!(line.is_ascii(), "{line}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&line).unwrap(), value);
    }
}
