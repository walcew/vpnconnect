//! `vpnconnect skill` e `skill install`: a skill de orientação do agente de IA, embutida no
//! binário. A cópia canônica fica em `~/.agents/skills`, que os agentes "universais" já leem;
//! os demais, quando instalados (a pasta deles existe), ganham um link para ela. Mesma lógica
//! do `nuvemteam skill install`.

use std::path::{Path, PathBuf};

use serde_json::json;

use super::{CliError, Out};

#[cfg_attr(windows, path = "skill/windows.rs")]
mod system;

/// A skill da versão instalada da CLI, com os blocos de todos os sistemas.
const SKILL: &str = include_str!("skill/SKILL.md");
const NAME: &str = "vpnconnect";

/// A skill deste sistema: um bloco entre `<!-- macos -->` ou `<!-- windows -->` e a marca seguinte só vale no dele, e o
/// `<!-- end -->` volta ao que é de todos.
fn skill() -> String {
    let mut keep = true;
    SKILL
        .split_inclusive('\n')
        .filter(|line| match line.trim_end() {
            "<!-- end -->" => {
                keep = true;
                false
            }
            mark @ ("<!-- macos -->" | "<!-- windows -->") => {
                keep = mark == system::MARK;
                false
            }
            _ => keep,
        })
        .collect()
}

/// O Markdown cru; com `--json`, `{"name","content"}` para o agente não ter de separar nada.
pub fn print(out: &Out) {
    let skill = skill();
    out.emit(&json!({ "name": NAME, "content": skill }), || skill.clone());
}

pub fn install(out: &Out) -> Result<(), CliError> {
    let home = system::home().map_err(CliError::cli)?;
    let canonical = home.join(".agents").join("skills").join(NAME);
    let mut installed = vec![("universal", canonical.clone())];
    write_skill(&canonical).map_err(|e| io_error(&canonical, e))?;
    for (agent, present, skills) in linked_agents(&home) {
        if !present.is_dir() {
            continue;
        }
        let dest = skills.join(NAME);
        link(&canonical, &dest).map_err(|e| io_error(&dest, e))?;
        installed.push((agent, dest));
    }
    let list: Vec<_> = installed.iter().map(|(agent, path)| json!({"agent": agent, "path": path})).collect();
    out.emit(&json!({ "installed": list }), || {
        let paths: String = installed.iter().map(|(agent, path)| format!("{agent}: {}\n", path.display())).collect();
        paths + "Run `vpnconnect skill install` again after updating the app.\n"
    });
    Ok(())
}

/// Os agentes que não leem `~/.agents/skills`: o nome, a pasta cuja existência diz que ele está
/// instalado e a pasta de skills dele.
fn linked_agents(home: &Path) -> [(&'static str, PathBuf, PathBuf); 4] {
    let env_dir = |var: &str, default: PathBuf| {
        std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or(default)
    };
    let claude = env_dir("CLAUDE_CONFIG_DIR", home.join(".claude"));
    let goose = env_dir("XDG_CONFIG_HOME", home.join(".config")).join("goose");
    let windsurf = home.join(".codeium").join("windsurf");
    let kiro = home.join(".kiro");
    [
        ("Claude Code", claude.clone(), claude.join("skills")),
        ("Windsurf", windsurf.clone(), windsurf.join("skills")),
        ("Goose", goose.clone(), goose.join("skills")),
        ("Kiro", kiro.clone(), kiro.join("skills")),
    ]
}

/// Liga `dest` à cópia canônica. Uma pasta de verdade já no lugar (instalação manual antiga) é
/// atualizada por cópia.
fn link(canonical: &Path, dest: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dest.parent().unwrap_or(dest))?;
    if dest.is_symlink() {
        system::unlink(dest)?;
    }
    if dest.exists() {
        return write_skill(dest);
    }
    system::link(canonical, dest)
}

fn write_skill(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("SKILL.md"), skill())
}

fn io_error(path: &Path, e: std::io::Error) -> CliError {
    CliError::cli(format!("{}: {e}", path.display()))
}
