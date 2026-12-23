//! O log do Helper: só em memória, com um limite de linhas. Vai à casca à parte do snapshot, e o aviso
//! não leva linhas: quem desenha lê as que lhe faltam, no seu ritmo.

use std::collections::VecDeque;

use chrono::{DateTime, FixedOffset};

pub(super) const MAX_LINES: usize = 5_000;
pub(super) const MAX_CHARS: usize = 2_000;

/// Os textos da janela de Log.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct LogTexts {
    /// O título da janela, e o nome do botão que a abre.
    pub title: String,
    pub follow: String,
    pub copy: String,
    pub clear: String,
    /// Sem linha nenhuma.
    pub empty: String,
}

#[uniffi::export]
pub fn log_texts() -> LogTexts {
    LogTexts {
        title: "Log".into(),
        follow: "Scroll to newest".into(),
        copy: "Copy".into(),
        clear: "Clear".into(),
        empty: "No log lines yet".into(),
    }
}

/// Uma linha como se mostra e se copia: `stamp` seguido de `text`.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct LogLine {
    /// A hora em que chegou, com o espaço que a separa do texto.
    pub stamp: String,
    pub text: String,
}

/// O que falta a quem já leu até `after`. As linhas são numeradas e o número nunca volta: quem desenha
/// apaga as de número menor que `first`, que o limite ou o Clear levaram, e acrescenta `lines`.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct LogPage {
    /// O número da linha mais antiga guardada.
    pub first: u64,
    /// O número da próxima linha: o `after` da leitura seguinte.
    pub next: u64,
    /// As de `after` em diante que ainda existem.
    pub lines: Vec<LogLine>,
    /// Não há linha guardada: a página sem linhas novas não é um log vazio.
    pub empty: bool,
}

/// O texto vem do gateway: fica numa linha só, sem controle nem marca de direção, e com tamanho
/// limitado.
pub(super) fn plain(line: &str) -> String {
    // Os separadores de linha e de parágrafo e as marcas de direção, que `is_control` não cobre.
    let hidden = |c: char| {
        c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let mut chars = line.chars().map(|c| if hidden(c) { ' ' } else { c });
    let mut text: String = chars.by_ref().take(MAX_CHARS).collect();
    if chars.next().is_some() {
        text.push('…');
    }
    text
}

#[derive(Default)]
pub(super) struct Log {
    lines: VecDeque<LogLine>,
    first: u64,
    /// O aviso saiu e ninguém leu: outro não sai, e uma rajada não enfileira trabalho na casca.
    announced: bool,
}

impl Log {
    /// Guarda a linha; `true` pede o aviso.
    pub fn push(&mut self, at: DateTime<FixedOffset>, text: &str) -> bool {
        if self.lines.len() == MAX_LINES {
            self.lines.pop_front();
            self.first += 1;
        }
        self.lines.push_back(LogLine { stamp: at.format("%H:%M:%S  ").to_string(), text: plain(text) });
        self.announce()
    }

    /// `true` pede o aviso.
    pub fn clear(&mut self) -> bool {
        self.first += self.lines.len() as u64;
        self.lines.clear();
        self.announce()
    }

    fn announce(&mut self) -> bool {
        !std::mem::replace(&mut self.announced, true)
    }

    pub fn since(&mut self, after: u64) -> LogPage {
        self.announced = false;
        let skip = after.saturating_sub(self.first).min(self.lines.len() as u64) as usize;
        let lines = self.lines.iter().skip(skip).cloned().collect();
        LogPage { first: self.first, next: self.first + self.lines.len() as u64, lines, empty: self.lines.is_empty() }
    }

    pub fn text(&self) -> String {
        self.lines.iter().map(|l| format!("{}{}", l.stamp, l.text)).collect::<Vec<_>>().join("\n")
    }
}
