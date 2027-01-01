//! Texto que vem de fora (o gateway, um Arquivo de Profile) e que a janela, o log ou o terminal vão mostrar.

/// Uma linha mais comprida que isto é cortada.
pub const MAX_CHARS: usize = 2_000;

/// Um caractere que não aparece, ou que muda como o resto aparece.
pub fn hidden(c: char) -> bool {
    // O que `is_control` não cobre: hífen opcional, preenchimentos do coreano, largura zero, marcas de direção,
    // separadores de linha e de parágrafo, BOM e as tags do Unicode. Os que unem emojis e letras (U+200C, U+200D e
    // U+FE0F) ficam de fora, porque nomes comuns os usam.
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{feff}' | '\u{ffa0}' | '\u{e0000}'..='\u{e007f}')
}

/// Numa linha só, sem o que [`hidden`] aponta, e com tamanho limitado.
pub fn plain(line: &str) -> String {
    let mut chars = line.chars().map(|c| if hidden(c) { ' ' } else { c });
    let mut text: String = chars.by_ref().take(MAX_CHARS).collect();
    if chars.next().is_some() {
        text.push('…');
    }
    text
}
