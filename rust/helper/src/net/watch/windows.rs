//! A observação da rede no Windows, que ainda não existe (#131): a Sessão não fica sabendo da troca.

pub async fn run(_changed: impl Fn()) {
    std::future::pending().await
}
