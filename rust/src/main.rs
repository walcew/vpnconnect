// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    // Com argumentos é a CLI, decidida antes de qualquer inicialização do Tauri (ADR 0003).
    if vpnconnect_core::cli::wants_cli() {
        return vpnconnect_core::cli::main().into();
    }
    app_lib::run();
    std::process::ExitCode::SUCCESS
}
