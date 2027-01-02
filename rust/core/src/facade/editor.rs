//! A sheet de Profile: os campos que ela mostra, o rascunho que a casca guarda e o que sai dele para
//! o arquivo.

use crate::keychain::Item;
use crate::models::{AuthType, Engine, VpnProfile};
use crate::ovpn::Import;
use crate::profile_store::{normalize_cert_digest, normalize_dns_domains, normalize_tunnel_routes, ProfileStore};
use crate::wording::the_vault;

use super::from_file::FromFile;
use super::snapshot::{browser_label, button, engine_label, fingerprint, Command, PanelButton, CERTIFICATE_SIGN_IN};

/// O que a pessoa digita, do jeito que está nos campos. Fica na casca até o Save. A senha vai à parte,
/// em `Facade::save_profile`, para nunca passar por um snapshot.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct ProfileDraft {
    /// O [`ProfileEditor::fills`] de onde ele saiu: o Save de um rascunho que outro arquivo já substituiu não vale.
    pub fills: u64,
    pub engine: Engine,
    pub name: String,
    pub host: String,
    pub port: String,
    pub auth_type: AuthType,
    pub username: String,
    pub otp_required: bool,
    pub login_option: String,
    /// Separados por vírgula ou espaço.
    pub dns_domains: String,
    /// Separadas por vírgula ou espaço.
    pub networks: String,
    /// Os digests confiados que a pessoa tirou.
    pub removed_certs: Vec<String>,
    /// Os digests que a pessoa adicionou, já normalizados.
    pub added_certs: Vec<String>,
    /// O que está no campo de um certificado novo.
    pub certificate: String,
    pub auto_trust: bool,
}

impl ProfileDraft {
    /// A senha digitada só vale no login por senha: a de antes de trocar para o navegador não.
    pub(super) fn keeps_password(&self, password: &str) -> bool {
        !password.is_empty() && self.auth_type == AuthType::Password
    }

    fn of(p: &VpnProfile) -> Self {
        Self {
            fills: 0,
            engine: p.engine,
            name: p.name.clone(),
            host: p.host.clone(),
            port: p.port.to_string(),
            auth_type: p.auth_type.clone(),
            username: p.username.clone().unwrap_or_default(),
            otp_required: p.otp_required,
            login_option: p.realm.clone().unwrap_or_default(),
            dns_domains: p.dns_match_domains.join(", "),
            networks: p.tunnel_routes.join(", "),
            removed_certs: Vec::new(),
            added_certs: Vec::new(),
            certificate: String::new(),
            auto_trust: p.ignore_cert_errors,
        }
    }
}

/// O rascunho com outro Engine: a porta acompanha o padrão dele, a não ser que a pessoa tenha digitado
/// outra, e o Check Point começa pelo navegador.
#[uniffi::export]
pub fn change_engine(draft: ProfileDraft, engine: Engine) -> ProfileDraft {
    if draft.engine == engine {
        return draft;
    }
    let port = draft.port.trim();
    let untouched = port.is_empty() || port == draft.engine.default_port().to_string();
    ProfileDraft {
        engine,
        port: if untouched { engine.default_port().to_string() } else { draft.port },
        auth_type: engine.default_auth_type(),
        ..draft
    }
}

/// O rascunho depois de tentar adicionar o que está no campo.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct CertificateEntry {
    pub draft: ProfileDraft,
    /// Por que o que está no campo não entrou.
    pub error: Option<String>,
}

/// Passa o que está no campo para os certificados do rascunho. Nada vai ao arquivo antes do Save.
#[uniffi::export]
pub fn add_certificate(mut draft: ProfileDraft) -> CertificateEntry {
    if draft.certificate.trim().is_empty() {
        return CertificateEntry { draft, error: None };
    }
    match normalize_cert_digest(&draft.certificate) {
        Err(error) => CertificateEntry { draft, error: Some(error) },
        Ok(digest) => {
            draft.certificate.clear();
            draft.removed_certs.retain(|d| *d != digest);
            if !draft.added_certs.contains(&digest) {
                draft.added_certs.push(digest);
            }
            CertificateEntry { draft, error: None }
        }
    }
}

/// Os certificados que a sheet lista: os confiados no Profile (`saved`) e os adicionados, menos os
/// tirados.
#[uniffi::export]
pub fn draft_certificates(draft: ProfileDraft, saved: Vec<TrustedCertificate>) -> Vec<TrustedCertificate> {
    let new = draft.added_certs.iter().filter(|d| saved.iter().all(|c| c.digest != **d));
    let new: Vec<_> = new.map(|d| TrustedCertificate::of(d)).collect();
    saved.into_iter().filter(|c| !draft.removed_certs.contains(&c.digest)).chain(new).collect()
}

/// Tira um certificado da lista. Só um já confiado no Profile (`saved`) entra no que o Save apaga: um
/// apenas adicionado pode ser confiado pela CLI com a sheet aberta, e continua lá.
#[uniffi::export]
pub fn remove_certificate(mut draft: ProfileDraft, saved: Vec<TrustedCertificate>, digest: String) -> ProfileDraft {
    draft.added_certs.retain(|d| *d != digest);
    if saved.iter().any(|c| c.digest == digest) {
        draft.removed_certs.push(digest);
    }
    draft
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FormField {
    pub label: String,
    pub placeholder: String,
    pub help: Option<String>,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct EngineOption {
    pub engine: Engine,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct SignInOption {
    pub auth_type: AuthType,
    pub label: String,
}

/// O Engine só é escolhido na criação.
#[derive(Debug, Clone, PartialEq, uniffi::Enum)]
pub enum EngineField {
    Choice { options: Vec<EngineOption> },
    Fixed { text: String },
}

/// O que um Engine que só nasce de um arquivo mostra no lugar dos campos, enquanto não há um.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FilePrompt {
    pub title: String,
    pub text: String,
    pub button: PanelButton,
}

/// Os campos da sheet, com os textos. Os que são `None` não valem para o Engine e a forma de login. Com um
/// [`ProfileEditor::from_file`], o que ele traz vai no lugar do gateway, do sign-in, da login option e dos certificados.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct ProfileForm {
    pub engine_label: String,
    pub engine: EngineField,
    /// No lugar de todos os campos, menos o Engine: sem o arquivo não há o que salvar, e o Save fica desligado.
    pub file_prompt: Option<FilePrompt>,
    pub name: FormField,
    pub host: FormField,
    pub port: FormField,
    pub sign_in_label: String,
    pub sign_ins: Vec<SignInOption>,
    pub sign_in_help: Option<String>,
    pub username: Option<FormField>,
    pub password: Option<FormField>,
    pub otp: Option<String>,
    pub advanced: String,
    pub login_option: FormField,
    pub dns_domains: FormField,
    pub networks: FormField,
    pub certificates_label: String,
    pub no_certificates: String,
    pub remove_certificate: String,
    /// O campo de um certificado novo.
    pub certificate: FormField,
    pub add_certificate: String,
    pub auto_trust: FormField,
}

/// A casca chama a cada desenho da sheet: é uma conta barata, sem estado. `draft` é o que está digitado em `editor`.
#[uniffi::export]
pub fn profile_form(editor: ProfileEditor, draft: ProfileDraft) -> ProfileForm {
    let ProfileEditor { saved_auth_type, from_file, .. } = editor;
    let ProfileDraft { engine, auth_type, username, .. } = draft;
    let field = |label: &str, placeholder: &str, help: Option<&str>| FormField {
        label: label.into(),
        placeholder: placeholder.into(),
        help: help.map(Into::into),
    };
    let by_password = auth_type == AuthType::Password;
    let option = |engine| EngineOption { engine, label: engine_label(engine).into() };
    // A senha do arquivo é do usuário dele.
    let in_file = from_file.as_ref().is_some_and(|f| f.has_password) && username.trim() == editor.draft.username.trim();
    let password_hint = match saved_auth_type {
        None if in_file => "Leave empty to use the one in the file",
        Some(AuthType::Password) => "Leave empty to keep the current one",
        Some(AuthType::Saml | AuthType::Certificate) | None => concat!("Stored in ", the_vault!()),
    };
    ProfileForm {
        engine_label: "Engine".into(),
        engine: match saved_auth_type {
            None if from_file.is_some() => EngineField::Fixed { text: engine_label(engine).into() },
            None => EngineField::Choice { options: vec![option(Engine::Fortinet), option(Engine::Checkpoint), option(Engine::Openvpn)] },
            Some(_) => EngineField::Fixed { text: format!("{} · fixed after creation", engine_label(engine)) },
        },
        file_prompt: (engine == Engine::Openvpn && from_file.is_none() && saved_auth_type.is_none()).then(|| FilePrompt {
            title: "An OpenVPN Profile comes from a file".into(),
            text: "Choose the .ovpn file your VPN administrator gave you. It brings the gateway, the certificates and the keys.".into(),
            button: PanelButton { prominent: true, ..button("Choose File…", Command::ImportProfile) },
        }),
        name: field("Name", "My VPN", None),
        host: field("Gateway", "vpn.example.com", None),
        port: field("Port", &engine.default_port().to_string(), None),
        sign_in_label: "Sign-in".into(),
        sign_ins: match (engine, &auth_type) {
            // A do Arquivo .ovpn, que não se troca.
            (Engine::Openvpn, AuthType::Certificate) => vec![SignInOption { auth_type: AuthType::Certificate, label: CERTIFICATE_SIGN_IN.into() }],
            (Engine::Openvpn, _) => vec![SignInOption { auth_type: AuthType::Password, label: "Password".into() }],
            _ => vec![
                SignInOption { auth_type: AuthType::Password, label: "Password".into() },
                SignInOption { auth_type: AuthType::Saml, label: browser_label(engine).into() },
            ],
        },
        sign_in_help: match (engine, &auth_type) {
            (Engine::Fortinet | Engine::Openvpn, _) | (_, AuthType::Certificate) => None,
            (Engine::Checkpoint, AuthType::Saml) => Some("Signs in through your identity provider, in the browser.".into()),
            (Engine::Checkpoint, AuthType::Password) => {
                Some("If the gateway asks for a code (for example, sent by e-mail), the app asks for it while connecting.".into())
            }
        },
        username: by_password.then(|| field("User name", "john.doe", None)),
        password: by_password.then(|| field("Password", password_hint, None)),
        otp: (by_password && engine == Engine::Fortinet).then(|| "Ask for a one-time password (OTP) on connect".into()),
        advanced: if from_file.is_some() { "Advanced: DNS, networks" } else { "Advanced: DNS, networks, certificates" }.into(),
        login_option: match engine {
            Engine::Fortinet | Engine::Openvpn => field("Realm", "Optional", Some("Enter the gateway’s realm name. For a gateway URL ending in /example, enter example.")),
            Engine::Checkpoint => field("Login option", "Optional", Some("Leave empty: the app asks if the gateway offers several.")),
        },
        dns_domains: field(
            "DNS domains",
            "corp.example.com, intranet.local",
            Some(
                "Only these domains use the VPN DNS; everything else keeps your normal DNS. Leave empty to use the \
                 gateway’s DNS suffixes. In full tunnel the VPN DNS resolves every name.",
            ),
        ),
        networks: field(
            "Networks",
            "10.0.0.0/8, 172.16.0.0/12",
            Some(
                "Only these networks go through the VPN, even if the gateway asks for all traffic (full tunnel). \
                 Leave empty to use the gateway’s routes.",
            ),
        ),
        certificates_label: "Certificates".into(),
        no_certificates: "No trusted certificates".into(),
        remove_certificate: "Remove".into(),
        certificate: field("SHA-256 digest", "SHA-256 digest (64 hex characters)", None),
        add_certificate: "Add".into(),
        auto_trust: field(
            "Auto-trust",
            "",
            Some("Trusts whatever certificate the gateway presents. Only use on gateways you control."),
        ),
    }
}

/// O último Save, ou a última exclusão, recusados.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Refusal {
    pub reason: String,
    /// Sobe a cada recusa: o mesmo motivo de novo também é anunciado.
    pub attempt: u64,
}

/// A sheet aberta.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct ProfileEditor {
    /// Volta em cada resposta: a de uma sheet que já fechou é ignorada.
    pub id: u64,
    pub title: String,
    /// A forma de login do Profile quando a sheet abriu; `None` na criação.
    pub saved_auth_type: Option<AuthType>,
    /// Como a sheet abre. O que a pessoa digita depois fica na casca.
    pub draft: ProfileDraft,
    /// O que veio do Arquivo .ovpn, num Profile OpenVPN ou no que está sendo importado.
    pub from_file: Option<FromFile>,
    /// Sobe a cada arquivo importado: a casca joga fora o que está digitado, a senha inclusive, e recomeça do `draft`.
    pub fills: u64,
    /// O Import, só na criação.
    pub import: Option<PanelButton>,
    /// O Advanced já vem aberto: há nele algo a conferir, ou as redes a escolher.
    pub advanced: bool,
    /// Os confiados no Profile agora, inclusive os que entraram com a sheet aberta.
    pub certificates: Vec<TrustedCertificate>,
    /// Aberta para escolher as redes: o foco vai para elas.
    pub focus_networks: bool,
    pub notice: Option<String>,
    /// Por que o último Save ou a última exclusão não foram feitos.
    pub error: Option<Refusal>,
    /// Um Save ou uma exclusão em curso: nada na sheet muda.
    pub busy: bool,
    /// O Cancel ainda vale: deixa de valer quando a senha começa a ser apagada.
    pub can_cancel: bool,
    /// `None` na criação.
    pub delete: Option<DeleteButton>,
    /// A confirmação da exclusão, enquanto ela está aberta.
    pub delete_confirmation: Option<Confirmation>,
    pub cancel: String,
    pub save: String,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct DeleteButton {
    pub label: String,
    pub enabled: bool,
    /// Por que está desligado, para mostrar ao lado.
    pub hint: Option<String>,
}

/// Uma pergunta antes de algo sem volta. O padrão é sempre o `cancel`.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Confirmation {
    pub title: String,
    pub message: String,
    pub cancel: String,
    /// O que apaga.
    pub confirm: String,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct TrustedCertificate {
    pub digest: String,
    /// O começo e o fim da impressão digital, que cabem numa linha.
    pub short: String,
    pub fingerprint: String,
}

impl TrustedCertificate {
    fn of(digest: &str) -> Self {
        let pairs = fingerprint(digest).replace('\n', "");
        let short = match (pairs.get(..23), pairs.get(pairs.len().saturating_sub(11)..)) {
            (Some(start), Some(end)) if pairs.len() > 34 => format!("{start} … {end}"),
            _ => pairs,
        };
        Self { digest: digest.into(), short, fingerprint: fingerprint(digest) }
    }
}

/// A pergunta antes de sair com a sheet aberta, ou `None` se não há o que perder: o Save não gravaria
/// nada de novo. `editor` é o da sheet agora; `draft` e `password`, o que está digitado nela.
#[uniffi::export]
pub fn quit_confirmation(editor: ProfileEditor, draft: ProfileDraft, password: String) -> Option<Confirmation> {
    // Um Save ou uma exclusão em curso: o Quit já espera o fim, com o que a pessoa decidiu.
    if editor.busy {
        return None;
    }
    let saved: Vec<String> = editor.certificates.iter().map(|c| c.digest.clone()).collect();
    // Na criação nada está gravado, nem o que um arquivo preencheu.
    let before = if editor.saved_auth_type.is_none() { ProfileDraft::of(&VpnProfile::default()) } else { editor.draft };
    let changed = match (written(&before, &saved), written(&draft, &saved)) {
        (Ok(before), Ok(after)) => before != after,
        _ => draft != before,
    };
    (changed || draft.keeps_password(&password)).then(|| Confirmation {
        title: "Quit without saving this Profile?".into(),
        message: "Your changes to it are lost. You can’t undo this.".into(),
        cancel: "Keep Editing".into(),
        confirm: "Discard and Quit".into(),
    })
}

/// O que o Save gravaria destes campos sobre os certificados de `saved`, com a mesma normalização dele.
/// Dá erro em porta, domínio, rede ou digest que ele recusaria. Nome e host vazios passam, e contam como
/// alteração se antes havia texto.
fn written(draft: &ProfileDraft, saved: &[String]) -> Result<VpnProfile, String> {
    // Sem `..`: um campo novo no rascunho tem que entrar aqui, ou o Quit o descartaria sem perguntar.
    // Os três dos certificados entram pelo `trusted`.
    let ProfileDraft {
        fills: _,
        engine,
        name,
        host,
        port: typed_port,
        auth_type,
        username,
        otp_required,
        login_option,
        dns_domains,
        networks,
        removed_certs: _,
        added_certs: _,
        certificate: _,
        auto_trust,
    } = draft;
    let mut p = VpnProfile {
        engine: *engine,
        name: name.trim().into(),
        host: host.trim().into(),
        port: port(typed_port, *engine)?,
        auth_type: auth_type.clone(),
        username: optional(username),
        otp_required: *otp_required,
        realm: optional(login_option),
        dns_match_domains: normalize_dns_domains(&items(dns_domains))?,
        tunnel_routes: normalize_tunnel_routes(&items(networks))?,
        trusted_certs: trusted(saved.to_vec(), draft)?,
        ignore_cert_errors: *auto_trust,
        ..VpnProfile::default()
    };
    // Um tirado e digitado de novo volta em outra posição, e continua o mesmo conjunto.
    p.trusted_certs.sort();
    p.normalize_for_engine();
    Ok(p)
}

/// A sheet do lado do Rust: o que ela mostrou ao abrir e o que está fazendo.
pub(super) struct Editor {
    pub id: u64,
    /// Na criação, o id que o Profile terá: a senha é gravada antes dele.
    pub profile_id: String,
    pub is_new: bool,
    focus_networks: bool,
    /// O que a sheet mostrou ao abrir: só o que ficou diferente disso é gravado.
    base: ProfileDraft,
    /// O do Profile que se edita.
    from_file: Option<FromFile>,
    /// O último arquivo importado.
    filled: Option<Filled>,
    /// Quantos arquivos já foram importados.
    pub fills: u64,
    pub phase: Phase,
    pub error: Option<Refusal>,
    /// Quantas recusas já houve.
    refusals: u64,
}

/// O que um arquivo importado pôs no lugar do que estava na sheet. Sem `Debug`, porque o `import` leva as chaves.
struct Filled {
    import: Import,
    draft: ProfileDraft,
    from_file: Option<FromFile>,
    /// O que conferir.
    notice: String,
}

/// O que a sheet está fazendo.
pub(super) enum Phase {
    Idle,
    /// O Save espera o Keychain, com o que vai ser gravado e se há uma senha digitada.
    Saving(ProfileDraft, bool),
    /// A confirmação da exclusão está aberta. `cancel_closes`: a sheet abriu já nela, e o Cancel a fecha.
    Confirming { cancel_closes: bool },
    /// Exclusão confirmada, à espera do Helper e do Keychain. `erasing`: a senha já está saindo.
    Deleting { erasing: bool },
}

impl Editor {
    pub fn create(id: u64) -> Self {
        let profile_id = uuid::Uuid::new_v4().to_string();
        Self { id, profile_id, is_new: true, focus_networks: false, base: ProfileDraft::of(&VpnProfile::default()), from_file: None, filled: None, fills: 0, phase: Phase::Idle, error: None, refusals: 0 }
    }

    pub fn edit(id: u64, profile: &VpnProfile, focus_networks: bool) -> Self {
        Self { id, profile_id: profile.id.clone(), is_new: false, focus_networks, base: ProfileDraft::of(profile), from_file: FromFile::of(profile, None), filled: None, fills: 0, phase: Phase::Idle, error: None, refusals: 0 }
    }

    pub fn deleting(id: u64, profile: &VpnProfile) -> Self {
        Self { phase: Phase::Confirming { cancel_closes: true }, ..Self::edit(id, profile, false) }
    }

    pub fn engine(&self) -> Engine {
        self.base.engine
    }

    /// A exclusão deste Profile foi confirmada e está em curso: ele já não conecta.
    pub fn deletes(&self, profile_id: &str) -> bool {
        matches!(self.phase, Phase::Deleting { .. }) && self.profile_id == profile_id
    }

    pub fn busy(&self) -> bool {
        matches!(self.phase, Phase::Saving(..) | Phase::Deleting { .. })
    }

    /// Uma sheet de criação à espera da pessoa.
    pub fn imports(&self) -> bool {
        self.is_new && matches!(self.phase, Phase::Idle)
    }

    /// Mostra o Profile de um arquivo no lugar do que estava na sheet.
    pub fn fill(&mut self, file: &str, import: Import) {
        let profile = &import.profile;
        let from_file = FromFile::of(profile, Some(&import));
        let notice = match profile.trusted_certs.len() {
            _ if from_file.is_some() => format!("Filled in from {file}. Check the gateway and the certificate authority before you save."),
            0 => format!("Filled in from {file}. Check the gateway before you save."),
            1 => format!("Filled in from {file}, which trusts 1 certificate. Check the gateway and the certificate before you save."),
            n => format!("Filled in from {file}, which trusts {n} certificates. Check the gateway and the certificates before you save."),
        };
        self.fills += 1;
        let draft = ProfileDraft { fills: self.fills, added_certs: profile.trusted_certs.clone(), ..ProfileDraft::of(profile) };
        self.filled = Some(Filled { import, draft, from_file, notice });
        self.error = None;
    }

    /// Mostra o motivo e volta a esperar a pessoa.
    pub fn refuse(&mut self, reason: String) {
        self.phase = Phase::Idle;
        self.refusals += 1;
        self.error = Some(Refusal { reason, attempt: self.refusals });
    }

    /// O Arquivo .ovpn de que o rascunho nasce, se é de um.
    fn source(&self, draft: &ProfileDraft) -> Option<&Import> {
        self.filled.as_ref().map(|f| &f.import).filter(|i| i.profile.openvpn.is_some() && i.profile.engine == draft.engine)
    }

    /// O que o Save põe no cofre: as chaves do arquivo e a senha, a digitada ou a que ele traz.
    pub fn secrets(&self, draft: &ProfileDraft, password: &str) -> Vec<(Item, Vec<u8>)> {
        let typed = draft.keeps_password(password);
        let mut secrets = self.source(draft).map(|i| i.secrets_for(optional(&draft.username).as_deref())).unwrap_or_default();
        if typed {
            secrets.retain(|(item, _)| *item != Item::Password);
            secrets.push((Item::Password, password.into()));
        }
        secrets
    }

    /// O Profile a gravar, ou o que o impede. Na edição, parte do que está no arquivo agora: a CLI pode
    /// tê-lo mudado com a sheet aberta, e só o que a pessoa mudou nela passa por cima.
    ///
    /// `with_password`: há uma senha digitada para o login por senha do rascunho. Ela só serve com ele,
    /// que então volta com o que mostrava, ainda que a CLI o tenha trocado pelo navegador.
    pub fn merge(&self, draft: &ProfileDraft, with_password: bool, store: &ProfileStore) -> Result<VpnProfile, String> {
        let base = &self.base;
        let changed = |new: &str, old: &str| self.is_new || new != old;
        let mut p = if self.is_new {
            // Sem o nome, que o do rascunho substitui: assim ele é conferido contra os que existem.
            let from_file = self.source(draft).map(|i| VpnProfile { name: String::new(), ..i.profile.clone() });
            VpnProfile { id: self.profile_id.clone(), engine: draft.engine, ..from_file.unwrap_or_default() }
        } else {
            store.get_by_id(&self.profile_id)?.ok_or("This Profile was removed while you were editing it.")?
        };
        let old_name = p.name.clone();
        let restores = with_password && p.auth_type != AuthType::Password;
        if changed(&draft.name, &base.name) {
            p.name = optional(&draft.name).ok_or("Enter a name for this Profile.")?;
        }
        if changed(&draft.host, &base.host) {
            p.host = optional(&draft.host).ok_or("Enter the gateway address.")?;
        }
        if changed(&draft.port, &base.port) {
            p.port = port(&draft.port, p.engine)?;
        }
        if restores || changed(&draft.username, &base.username) {
            p.username = optional(&draft.username);
        }
        if changed(&draft.login_option, &base.login_option) {
            p.realm = optional(&draft.login_option);
        }
        if changed(&draft.dns_domains, &base.dns_domains) {
            p.dns_match_domains = items(&draft.dns_domains);
        }
        if changed(&draft.networks, &base.networks) {
            p.tunnel_routes = items(&draft.networks);
        }
        if restores || draft.otp_required != base.otp_required {
            p.otp_required = draft.otp_required;
        }
        if draft.auto_trust != base.auto_trust {
            p.ignore_cert_errors = draft.auto_trust;
        }
        if restores || draft.auth_type != base.auth_type {
            p.auth_type = draft.auth_type.clone();
        }
        p.trusted_certs = trusted(std::mem::take(&mut p.trusted_certs), draft)?;
        // Um nome repetido de antes não impede de mudar o resto.
        if p.name != old_name && store.name_taken(&p)? {
            return Err(format!("Another Profile is already named “{}”.", p.name));
        }
        store.validated(p)
    }

    pub fn view(&self, profile: Option<&VpnProfile>, in_use: bool) -> ProfileEditor {
        let deleting = matches!(self.phase, Phase::Deleting { .. });
        let delete = (!self.is_new).then(|| DeleteButton {
            label: if deleting { "Deleting…" } else { "Delete Profile…" }.into(),
            enabled: !in_use && !self.busy(),
            hint: in_use.then(|| "Disconnect to delete".into()),
        });
        let delete_confirmation = matches!(self.phase, Phase::Confirming { .. }).then(|| Confirmation {
            // O nome gravado agora, que a CLI pode ter mudado.
            title: format!("Delete “{}”?", shortened(profile.map_or(&self.base.name, |p| &p.name))),
            message: match self.base.engine {
                Engine::Openvpn => concat!("Its saved password and keys are removed from ", the_vault!(), " too. You can’t undo this."),
                Engine::Fortinet | Engine::Checkpoint => concat!("Its saved password is removed from ", the_vault!(), " too. You can’t undo this."),
            }
            .into(),
            cancel: "Cancel".into(),
            confirm: "Delete".into(),
        });
        let filled = self.filled.as_ref();
        let (draft, from_file) = filled.map_or((&self.base, &self.from_file), |f| (&f.draft, &f.from_file));
        let to_check = [&draft.login_option, &draft.dns_domains, &draft.networks].iter().any(|t| !t.is_empty()) || !draft.added_certs.is_empty();
        ProfileEditor {
            id: self.id,
            title: if self.is_new { "New Profile" } else { "Edit Profile" }.into(),
            saved_auth_type: (!self.is_new).then(|| self.base.auth_type.clone()),
            draft: draft.clone(),
            from_file: from_file.clone(),
            fills: self.fills,
            import: self.is_new.then(|| PanelButton { enabled: self.imports(), ..button("Import…", Command::ImportProfile) }),
            advanced: self.focus_networks || (filled.is_some() && to_check),
            certificates: profile.map(|p| p.trusted_certs.iter().map(|d| TrustedCertificate::of(d)).collect()).unwrap_or_default(),
            focus_networks: self.focus_networks,
            notice: in_use.then(|| "This Profile is in use. Changes apply the next time you connect.".into()).or(filled.map(|f| f.notice.clone())),
            error: self.error.clone(),
            busy: self.busy(),
            can_cancel: !matches!(self.phase, Phase::Deleting { erasing: true }),
            delete,
            delete_confirmation,
            cancel: "Cancel".into(),
            save: if matches!(self.phase, Phase::Saving(..)) { "Saving…" } else { "Save" }.into(),
        }
    }
}

/// Um nome ou um erro enorme empurraria os botões para fora da tela. O corte é no meio: o fim costuma ser o
/// que distingue um Profile do outro e o que diz onde olhar.
pub(super) fn shortened(name: &str) -> String {
    cut(name, 120, 80, 30)
}

/// Acima de `limit` caracteres, só os `head` primeiros e os `tail` últimos.
pub(super) fn cut(text: &str, limit: usize, head: usize, tail: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= limit {
        return text.into();
    }
    let (head, tail) = (&chars[..head], &chars[chars.len() - tail..]);
    head.iter().chain(&['…']).chain(tail).collect()
}

/// Os digests que o Profile terá, partindo dos de `certs`.
fn trusted(mut certs: Vec<String>, draft: &ProfileDraft) -> Result<Vec<String>, String> {
    certs.retain(|digest| !draft.removed_certs.contains(digest));
    // O que ficou no campo sem Add também vale, como o que está nos outros campos.
    let left = Some(&draft.certificate).filter(|c| !c.trim().is_empty());
    for input in draft.added_certs.iter().chain(left) {
        let digest = normalize_cert_digest(input)?;
        if !certs.contains(&digest) {
            certs.push(digest);
        }
    }
    Ok(certs)
}

fn optional(text: &str) -> Option<String> {
    Some(text.trim().to_string()).filter(|t| !t.is_empty())
}

/// Sem porta, vale a do Engine.
fn port(text: &str, engine: Engine) -> Result<u16, String> {
    match text.trim() {
        "" => Ok(engine.default_port()),
        port => port.parse().ok().filter(|p| *p != 0).ok_or_else(|| "Enter a port from 1 to 65535.".into()),
    }
}

fn items(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c.is_whitespace()).filter(|item| !item.is_empty()).map(Into::into).collect()
}
