//! A CLI `vpnconnect`: um modo do executável do app (ADR 0003). Com argumentos, o ponto
//! de entrada roda [`main`] e a GUI nem inicializa; sem argumentos, abre a GUI. No Windows a CLI é um executável
//! próprio (ADR 0008), que chama [`main`] sempre.
//!
//! Comando novo: a variante em [`args::Cmd`] e um módulo aqui que recebe o [`Out`], fala com o
//! Helper por `helper_client` e imprime por [`Out::emit`]. Erros voltam como [`CliError`], que
//! leva o código de saída da tabela em [`output`].

mod args;
mod browser;
mod connect;
mod console;
mod disconnect;
mod helper;
mod interrupt;
mod otp;
mod output;
mod profile;
mod settings;
mod skill;
mod status;
mod target;
mod watch;

use clap::Parser;

use args::{Cli, Cmd, SkillCmd};
pub use output::{CliError, Out};

/// O executável foi chamado como CLI: há argumentos além do nome. O `-psn_…` que o macOS antigo
/// passava ao abrir um app pelo Finder não conta.
pub fn wants_cli() -> bool {
    std::env::args_os().nth(1).is_some_and(|a| !a.to_string_lossy().starts_with("-psn_"))
}

/// Roda o comando e devolve o código de saída, que quem chama entrega ao sistema.
pub fn main() -> u8 {
    interrupt::exits_130();
    // Sem argumentos só chega aqui a CLI que é um executável próprio, como no Windows (ADR 0008): mostra a ajuda.
    let args = std::env::args_os().chain((std::env::args_os().len() < 2).then(|| "--help".into()));
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => return output::usage_error(e),
    };
    let out = Out { json: cli.json };
    let result = match cli.cmd {
        Cmd::Status => status::run(&out),
        Cmd::Connect { profile, otp, timeout, no_browser, browser } => connect::run(&out, &profile, otp.as_deref(), timeout, no_browser, browser.as_ref()),
        Cmd::Disconnect => disconnect::run(&out),
        Cmd::Otp { otp } => otp::run(&out, &otp),
        Cmd::Watch => watch::run(),
        Cmd::Profile(cmd) => profile::run(&out, cmd),
        Cmd::Settings(cmd) => settings::run(&out, cmd),
        Cmd::Helper(cmd) => helper::run(&out, cmd),
        Cmd::Skill { cmd: None } => Ok(skill::print(&out)),
        Cmd::Skill { cmd: Some(SkillCmd::Install) } => skill::install(&out),
    };
    match result {
        Ok(()) => 0,
        Err(e) => out.fail(e),
    }
}
