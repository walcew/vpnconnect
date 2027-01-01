//! O log do Helper: só em memória, com um limite de linhas. Vai à casca à parte do snapshot, e o aviso
//! não leva linhas: quem desenha lê as que lhe faltam, no seu ritmo.

use std::collections::VecDeque;

use chrono::{DateTime, FixedOffset, SecondsFormat};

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

/// Uma linha como se mostra: `stamp` seguido de `text`.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct LogLine {
    /// A hora em que chegou, com o espaço que a separa do texto.
    pub stamp: String,
    pub text: String,
    /// Um aviso do app, que o texto também diz ser.
    pub warning: bool,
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
    /// Quantas linhas há guardadas; vazio sem nenhuma.
    pub count: String,
}

/// Um caractere que muda como o resto aparece sem aparecer ele mesmo.
pub(crate) fn hidden(c: char) -> bool {
    // Os separadores de linha e de parágrafo e as marcas de direção, que `is_control` não cobre.
    c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// O texto vem do gateway: fica numa linha só, sem controle nem marca de direção, e com tamanho
/// limitado.
pub(super) fn plain(line: &str) -> String {
    let mut chars = line.chars().map(|c| if hidden(c) { ' ' } else { c });
    let mut text: String = chars.by_ref().take(MAX_CHARS).collect();
    if chars.next().is_some() {
        text.push('…');
    }
    text
}

#[derive(Default)]
pub(super) struct Log {
    /// Cada linha com o instante em que chegou, que o Copy leva inteiro.
    lines: VecDeque<(DateTime<FixedOffset>, LogLine)>,
    first: u64,
    /// O aviso saiu e ninguém leu: outro não sai, e uma rajada não enfileira trabalho na casca.
    announced: bool,
}

impl Log {
    /// Guarda uma linha do Helper; `true` pede o aviso.
    pub fn push(&mut self, at: DateTime<FixedOffset>, text: &str) -> bool {
        self.keep(at, plain(text), false)
    }

    /// Como [`Self::push`], de um aviso do próprio app.
    pub fn warn(&mut self, at: DateTime<FixedOffset>, text: &str) -> bool {
        self.keep(at, plain(&format!("Warning: {text}")), true)
    }

    fn keep(&mut self, at: DateTime<FixedOffset>, text: String, warning: bool) -> bool {
        if self.lines.len() == MAX_LINES {
            self.lines.pop_front();
            self.first += 1;
        }
        self.lines.push_back((at, LogLine { stamp: at.format("%H:%M:%S  ").to_string(), text, warning }));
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
        let lines = self.lines.iter().skip(skip).map(|(_, line)| line.clone()).collect();
        let count = match self.lines.len() {
            0 => String::new(),
            1 => "1 line".into(),
            n => format!("{n} lines"),
        };
        LogPage { first: self.first, next: self.first + self.lines.len() as u64, lines, empty: self.lines.is_empty(), count }
    }

    /// Copiada, a linha leva a data e o fuso, que a janela não mostra.
    pub fn text(&self) -> String {
        self.lines.iter().map(|(at, l)| format!("[{}] {}", at.to_rfc3339_opts(SecondsFormat::Secs, false), l.text)).collect::<Vec<_>>().join("\n")
    }
}
