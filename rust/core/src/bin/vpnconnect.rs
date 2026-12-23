//! A CLI sem a casca, para os testes de ponta a ponta: a mesma entrada que o executável do app chama
//! (ADR 0003). Não vai no bundle.

fn main() {
    vpnconnect_core::facade::run_cli();
}
