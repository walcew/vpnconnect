//! A observação da rede no Windows, que ainda não existe: nada a avisar enquanto não há túnel.

pub async fn run(_changed: impl Fn()) {
    std::future::pending().await
}
