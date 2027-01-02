//! A fronteira entre a sessão e os Engines (ADR 0004): login, abrir o túnel e logout.
//! O que o login produz (cookie, chave de sessão) fica dentro do Engine.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::net::{Packets, TunnelConfig};

/// Espera pelo OTP que o gateway pede no meio do login: o código por e-mail pode demorar a chegar.
pub const OTP_TIMEOUT: Duration = Duration::from_secs(300);
/// Teto de um texto do gateway que chega ao usuário.
const MAX_GATEWAY_TEXT: usize = 200;

/// Texto do gateway que chega ao usuário: sem caracteres de controle e cortado em `MAX_GATEWAY_TEXT`.
pub fn clean(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(MAX_GATEWAY_TEXT).collect::<String>().trim().to_string()
}

/// Credenciais do `connect`, repassadas ao Engine sem a sessão olhar dentro.
#[derive(Default)]
pub struct Credentials {
    /// Vazia no login pelo navegador e no que é só por certificado.
    pub password: String,
    pub otp: Option<String>,
    /// OpenVPN: a chave privada do certificado do Profile, em DER, em base64.
    pub private_key: Option<String>,
    /// OpenVPN: a chave do canal de controle, em base64.
    pub control_key: Option<String>,
}

/// Espera do login por uma ação do usuário, que a sessão anuncia como estado.
pub enum Waiting {
    /// Listener local de pé; o usuário faz o login no navegador, nesta URL.
    Browser(String),
    /// O gateway mandou a notificação; o usuário aprova no celular.
    Push,
    /// O gateway pediu um OTP no meio do login (o código por e-mail do Check Point por senha, o CRV1 do OpenVPN):
    /// `prompt` é o texto do gateway e o OTP que o usuário mandar chega por `answer`. Com `hidden`, o gateway pede que
    /// o código não apareça enquanto se digita.
    Otp { prompt: String, hidden: bool, answer: tokio::sync::oneshot::Sender<String> },
}

/// Pede ao usuário o OTP do gateway e espera, até `timeout`, que um cliente o mande.
pub async fn ask_otp(prompt: &str, hidden: bool, timeout: Duration, waiting: &(dyn Fn(Waiting) + Sync)) -> Result<String, LoginError> {
    let prompt = Some(clean(prompt)).filter(|p| !p.is_empty()).unwrap_or_else(|| "Enter the one-time code the gateway sent you".into());
    let (answer, otp) = tokio::sync::oneshot::channel();
    waiting(Waiting::Otp { prompt, hidden, answer });
    tokio::time::timeout(timeout, otp)
        .await
        .map_err(|_| LoginError::Failed(format!("No OTP was entered within {} s", timeout.as_secs_f32())))?
        .map_err(|_| LoginError::Failed("The OTP wait ended without an answer".into()))
}

/// Uma forma de login que o gateway oferece: o `id` que o Profile guarda e o nome que a pessoa reconhece.
#[derive(Debug, Clone, Serialize)]
pub struct LoginOption {
    pub id: String,
    pub name: String,
}

/// Por que o login falhou.
pub enum LoginError {
    /// O gateway recusou o login; a sessão marca o `disconnected` com `cause: login-failed`. No
    /// Fortinet: usuário ou senha, OTP, push negado ou expirado, desafio de token incompleto e
    /// SAML sem cookie de sessão. No OpenVPN: `AUTH_FAILED`.
    Refused(String),
    /// O login se perdeu depois de a senha sair, e pode ter sido a recusa dela (OpenVPN): o gateway fechou a conexão sem
    /// dizer nada. A Reconexão automática desiste, para não a repetir.
    MaybeRefused(String),
    /// Outra falha, mas depois de a senha sair (OpenVPN). A Reconexão automática tenta de novo, dentro do teto de logins.
    Spent(String),
    /// O gateway não quer este cliente de volta (`HALT` do OpenVPN). A Reconexão automática desiste.
    Unwanted(String),
    /// Qualquer outra falha. No Fortinet: rede, TLS e o resto do SAML (porta local ocupada, prazo
    /// do navegador).
    Failed(String),
    /// O gateway exige um OTP que as credenciais não trazem e não oferece push (Fortinet), ou o pede de um jeito que o
    /// Engine não entende (OpenVPN): só o usuário resolve, e a Reconexão automática desiste em vez de tentar de novo.
    NeedsOtp(String),
    /// O gateway exige um passo que o Engine não faz, como o login pelo navegador do OpenVPN. A Reconexão automática
    /// também desiste.
    Unsupported(String),
    /// O gateway oferece várias opções de login e o Profile não diz qual (Check Point): só o usuário
    /// escolhe. Nenhuma credencial saiu.
    NeedsOption(String, Vec<LoginOption>),
}

impl LoginError {
    pub fn reason(self) -> String {
        match self {
            Self::Refused(reason) | Self::MaybeRefused(reason) | Self::Spent(reason) | Self::Unwanted(reason) | Self::Failed(reason) => reason,
            Self::NeedsOtp(reason) | Self::Unsupported(reason) | Self::NeedsOption(reason, _) => reason,
        }
    }
}

/// Por que a abertura do túnel falhou.
pub enum TunnelError {
    /// O gateway recusou a autenticação do login, que precisa ser refeito. No Fortinet: a
    /// configuração do túnel respondida com redirect, 401 ou 403. No Check Point: `disconnect` em
    /// resposta ao `client_hello`. No OpenVPN: o token do gateway ou o certificado recusado, ou nenhum
    /// dos dois para abrir outra conexão.
    Refused(String),
    /// O gateway não quer este cliente de volta (`HALT` do OpenVPN): nem um login novo serve.
    Unwanted(String),
    /// Qualquer outra falha: rede, TLS, prazo, PPP ou resposta inesperada.
    Failed(String),
}

/// Intervalos e prazos que os testes encurtam; `None` usa o padrão do Engine.
#[derive(Clone, Copy, Default)]
pub struct Tuning {
    /// Sondagem periódica do túnel de pé.
    pub keepalive: Option<Duration>,
    /// Espera pela aprovação no celular.
    pub push_timeout: Option<Duration>,
    /// Porta do listener do login pelo IdP do Check Point (7779 na produção).
    pub login_port: Option<u16>,
    /// Espera pelo usuário no login do Check Point: navegador (120 s na produção) ou OTP (300 s). No
    /// OpenVPN, o prazo de cada etapa do login e o da espera pelo OTP; na renovação das chaves, o de cada tentativa e
    /// o da espera pelo gateway usar a chave nova.
    pub login_timeout: Option<Duration>,
    /// OpenVPN: depois de quantos pacotes com a mesma chave o Engine a renova antes do prazo.
    pub max_packets: Option<u32>,
    /// OpenVPN: age como se o endereço local mudasse a cada troca de rede, o que em loopback nunca acontece.
    pub roams: bool,
    /// OpenVPN: os endereços do nome de um gateway, no lugar dos que o sistema devolve: em loopback, é um só.
    pub addresses: Option<&'static [SocketAddr]>,
}

/// Por que outra conexão com a mesma autenticação não traria o túnel de volta. Só no `Token` a Reconexão automática ainda age.
#[derive(Clone, Copy, PartialEq)]
pub enum Hopeless {
    /// Ela cairia do mesmo jeito, ou o gateway não a quer: a Reconexão automática não insiste.
    Tunnel,
    /// O gateway recusou, com o túnel no ar, a senha: repetir pode bloquear a conta, e ela também não insiste.
    Login,
    /// Ele recusou o que deu no lugar da senha: a autenticação acabou, e só outro login serve.
    Token,
}

/// Um protocolo de VPN, conduzido pela sessão numa ordem fixa: `login`, `open_tunnel` e,
/// no fim pedido pelo usuário, `logout`. A sessão cancela qualquer passo soltando o future.
pub trait Engine: Send + Sync {
    /// Autentica no gateway e guarda a sessão dele, no lugar da de um login anterior. `waiting`
    /// anuncia cada espera pelo usuário.
    fn login(&mut self, credentials: &Credentials, waiting: &(dyn Fn(Waiting) + Sync)) -> impl Future<Output = Result<(), LoginError>> + Send;

    /// Abre o túnel da sessão do login. `login_started` é o início do login, de onde conta o
    /// prazo de autenticação que vira o `expires_at`. Pode ser chamado de novo depois da queda do
    /// túnel, com a mesma autenticação ou com a de um novo `login`.
    fn open_tunnel(&self, login_started: DateTime<Utc>) -> impl Future<Output = Result<(TunnelConfig, Packets, Tunnel), TunnelError>> + Send;

    /// Encerra a sessão no gateway; o prazo é da sessão.
    fn logout(&self) -> impl Future<Output = Result<(), String>> + Send;
}

/// A task do túnel; abortá-la (ou soltá-la) fecha a conexão com o gateway.
pub struct Tunnel {
    task: JoinHandle<String>,
    /// Pede ao Engine uma sondagem fora do intervalo.
    probe: Arc<Notify>,
    /// Pede à task que se despeça do gateway pelo túnel e termine.
    stop: Option<Arc<Notify>>,
    hopeless: Arc<OnceLock<Hopeless>>,
    pauses: bool,
}

impl Tunnel {
    /// `task` conduz o túnel e devolve o motivo da queda; `probe` dispara uma sondagem imediata.
    pub fn new(task: JoinHandle<String>, probe: Arc<Notify>) -> Self {
        Self { task, probe, stop: None, hopeless: Arc::default(), pauses: false }
    }

    /// Para o Engine cujo túnel tem despedida (o `disconnect` do Check Point): `close` notifica
    /// `stop` antes de abortar.
    pub fn with_stop(mut self, stop: Arc<Notify>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// Para o Engine que descobre, com o túnel no ar, que ele não volta com a mesma autenticação: a task preenche
    /// `hopeless` antes de terminar.
    pub fn with_hopeless(mut self, hopeless: Arc<OnceLock<Hopeless>>) -> Self {
        self.hopeless = hopeless;
        self
    }

    pub fn hopeless(&self) -> Option<Hopeless> {
        self.hopeless.get().copied()
    }

    /// Para o Engine em que reabrir o túnel é outro login no gateway (OpenVPN), fora do teto dos que levam a senha: se este
    /// logo cair, a Reconexão automática espera antes de tentar de novo.
    pub fn with_pause(mut self) -> Self {
        self.pauses = true;
        self
    }

    pub fn pauses(&self) -> bool {
        self.pauses
    }

    /// Fecha o túnel. Com `stop`, a task tem até `deadline` para se despedir do gateway; depois
    /// (ou sem `stop`) é abortada.
    pub async fn close(mut self, deadline: Duration) {
        // Um JoinHandle já concluído não pode ser esperado de novo.
        if let (Some(stop), false) = (&self.stop, self.task.is_finished()) {
            stop.notify_one();
            let _ = tokio::time::timeout(deadline, &mut self.task).await;
        }
    }

    /// Espera o túnel cair e devolve o motivo.
    pub async fn closed(&mut self) -> String {
        (&mut self.task).await.unwrap_or_else(|e| format!("Tunnel task failed: {}", e))
    }

    /// Sonda o gateway agora, sem esperar o próximo intervalo; sem resposta, o túnel cai como
    /// em qualquer sondagem perdida.
    pub fn probe(&self) {
        self.probe.notify_one();
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.task.abort();
    }
}
