//! O navegador no macOS: o padrão, pelo comando `open`.

/// Abre `url`, já conferida como http(s). `Err` só se não deu para pedir ao sistema.
pub fn open(url: &str) -> std::io::Result<()> {
    std::process::Command::new("open").arg(url).status().map(drop)
}

/// Tira da herança as saídas da CLI. No macOS não há o que tirar: o filho só recebe as que lhe damos.
pub fn keep_outputs() {}
