use std::fs;
use std::path::{Path, PathBuf};

use crate::keychain::{self, Item};
use crate::models::{AuthType, Engine, VpnProfile};
use crate::wording::the_vault;

/// Apaga do cofre, por `delete`, a senha e as chaves do Profile. Recusada a senha, nada foi apagado; recusada uma chave,
/// o erro diz o que já saiu.
pub fn delete_secrets(profile_id: &str, delete: impl Fn(&str, Item) -> Result<(), String>) -> Result<(), String> {
    for item in Item::ALL {
        let gone = match item {
            Item::Password => None,
            Item::PrivateKey => Some("Any saved password was"),
            Item::ControlKey => Some("Any saved password and private key were"),
        };
        delete(profile_id, item).map_err(|e| match gone {
            Some(gone) => format!("{e}. {gone} already removed from {}. Delete the Profile again.", the_vault!()),
            None => e,
        })?;
    }
    Ok(())
}

/// O que dizer quando o Profile fica depois de os segredos dele saírem do cofre.
pub fn secrets_gone(engine: Engine) -> &'static str {
    match engine {
        Engine::Openvpn => concat!("Any saved password and keys were already removed from ", the_vault!(), ". Delete it again, or import its .ovpn file again."),
        Engine::Fortinet | Engine::Checkpoint => concat!("Its saved password was already removed from ", the_vault!(), "."),
    }
}

/// O que não se edita num Profile OpenVPN, e o que fazer (ADR 0011).
pub const OPENVPN_FIXED: &str = "The gateway and the sign-in come from its .ovpn file, and only the certificate authority in it is trusted. \
    If you get a new file, import it as a new Profile.";

pub struct ProfileStore {
    profiles_path: PathBuf,
}

impl ProfileStore {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            profiles_path: crate::paths::app_dir()?.join("profiles.json"),
        })
    }

    #[cfg(test)]
    pub fn with_path(path: PathBuf) -> Self {
        Self {
            profiles_path: path,
        }
    }

    pub fn get_all(&self) -> Result<Vec<VpnProfile>, String> {
        if !self.profiles_path.exists() {
            return Ok(Vec::new());
        }
        let data = fs::read_to_string(&self.profiles_path)
            .map_err(|e| format!("Failed to read profiles: {}", e))?;
        let profiles: Vec<VpnProfile> =
            serde_json::from_str(&data).map_err(|e| format!("Failed to parse profiles: {}", e))?;
        Ok(profiles)
    }

    pub fn get_by_id(&self, id: &str) -> Result<Option<VpnProfile>, String> {
        let profiles = self.get_all()?;
        Ok(profiles.into_iter().find(|p| p.id == id))
    }

    /// Outro Profile já tem exatamente este nome, o que deixaria ambígua a mira por nome da CLI.
    pub fn name_taken(&self, profile: &VpnProfile) -> Result<bool, String> {
        Ok(self.get_all()?.iter().any(|o| o.id != profile.id && o.name == profile.name))
    }

    /// O Profile como ele seria gravado, ou o que o impede. Para quem precisa saber antes de gravar a senha.
    pub fn validated(&self, profile: VpnProfile) -> Result<VpnProfile, String> {
        let mut profile = VpnProfile {
            dns_match_domains: normalize_dns_domains(&profile.dns_match_domains)?,
            tunnel_routes: normalize_tunnel_routes(&profile.tunnel_routes)?,
            ..profile
        };
        let existing = if profile.id.is_empty() { None } else { self.get_by_id(&profile.id)? };
        if let Some(existing) = existing.as_ref().filter(|e| e.engine != profile.engine) {
            return Err(format!(
                "The engine of profile '{}' cannot be changed after it is created",
                existing.name
            ));
        }
        profile.normalize_for_engine();
        if profile.engine == Engine::Openvpn {
            check_openvpn(&profile, existing.as_ref())?;
        }
        Ok(profile)
    }

    /// Único ponto de gravação de Profile, da GUI e da CLI: o Engine é fixo depois da criação e
    /// as regras do Engine valem aqui, não só nos clientes.
    pub fn save_profile(
        &self,
        profile: VpnProfile,
        password: Option<String>,
    ) -> Result<VpnProfile, String> {
        let saved = self.upsert(self.validated(profile)?)?;
        if let Some(pwd) = password {
            // O Check Point SAML não tem senha.
            if !pwd.is_empty() && (saved.engine == Engine::Fortinet || saved.auth_type == AuthType::Password) {
                keychain::set_password(&saved.id, &pwd)?;
            }
        }
        Ok(saved)
    }

    /// Grava um Profile novo, sem id, com os segredos dele no cofre. Eles entram antes: o Profile nunca fica sem as
    /// chaves, e uma falha desfaz o que entrou.
    pub fn create_with_secrets(&self, profile: VpnProfile, secrets: &[(Item, Vec<u8>)]) -> Result<VpnProfile, String> {
        let profile = VpnProfile { id: uuid::Uuid::new_v4().to_string(), ..self.validated(profile)? };
        let id = profile.id.clone();
        let kept = secrets.iter().try_for_each(|(item, secret)| keychain::set(&id, *item, secret));
        kept.and_then(|()| self.save_profile(profile, None)).inspect_err(|_| {
            for (item, _) in secrets {
                // Se o cofre recusar também isto, não há mais o que fazer.
                let _ = keychain::delete(&id, *item);
            }
        })
    }

    /// Recusa o Profile da Sessão, que ficaria viva sem Profile. A senha e as chaves saem primeiro:
    /// recusadas pelo cofre, o Profile fica, e elas não sobram guardadas sem ninguém saber.
    pub fn delete_profile(&self, profile: &VpnProfile) -> Result<(), DeleteProfileError> {
        let in_session = || has_session(&crate::helper_client::socket_path(), &profile.id);
        if in_session() {
            return Err(DeleteProfileError::SessionActive);
        }
        self.probe_write().map_err(DeleteProfileError::Failed)?;
        delete_secrets(&profile.id, keychain::delete).map_err(DeleteProfileError::Failed)?;
        // O Keychain pode ter esperado a pessoa num diálogo, e outro cliente pode ter conectado.
        let deleted = if in_session() { Err(DeleteProfileError::SessionActive.into()) } else { self.delete(&profile.id).map_err(|e| format!("{e}.")) };
        deleted.map_err(|e| DeleteProfileError::Failed(format!("{e} {}", secrets_gone(profile.engine))))
    }

    fn upsert(&self, mut profile: VpnProfile) -> Result<VpnProfile, String> {
        if profile.id.is_empty() {
            profile.id = uuid::Uuid::new_v4().to_string();
        }
        let mut profiles = self.get_all()?;
        if let Some(existing) = profiles.iter_mut().find(|p| p.id == profile.id) {
            *existing = profile.clone();
        } else {
            profiles.push(profile.clone());
        }
        self.save(&profiles)?;
        Ok(profile)
    }

    /// Só apaga do arquivo: não confere a Sessão. Quem confere é quem chama, [`Self::delete_profile`] e a
    /// fachada.
    pub(crate) fn delete(&self, id: &str) -> Result<(), String> {
        let mut profiles = self.get_all()?;
        profiles.retain(|p| p.id != id);
        self.save(&profiles)
    }

    /// Se os Profiles aceitam uma gravação deste tamanho, no arquivo e no diretório, para quem vai apagar
    /// algo sem volta. Não muda o arquivo, que a CLI pode estar regravando.
    pub(crate) fn probe_write(&self) -> Result<(), String> {
        let data = serde_json::to_string_pretty(&self.get_all()?)
            .map_err(|e| format!("Failed to serialize profiles: {}", e))?;
        if self.profiles_path.exists() {
            // Bloqueado no Finder, ele recusa a troca mesmo com o diretório livre.
            fs::OpenOptions::new().append(true).open(&self.profiles_path).map_err(|e| format!("Failed to write profiles: {}", e))?;
        }
        let probe = self.profiles_path.with_extension(format!("{}.probe", std::process::id()));
        let written = fs::write(&probe, data);
        let _ = fs::remove_file(&probe);
        written.map_err(|e| format!("Failed to write profiles: {}", e))
    }

    fn save(&self, profiles: &[VpnProfile]) -> Result<(), String> {
        let data = serde_json::to_string_pretty(profiles)
            .map_err(|e| format!("Failed to serialize profiles: {}", e))?;
        crate::paths::write_atomic(&self.profiles_path, &data)
            .map_err(|e| format!("Failed to write profiles: {}", e))
    }
}

/// Um Profile OpenVPN nasce do Arquivo .ovpn e guarda o que veio dele como veio (ADR 0011).
fn check_openvpn(profile: &VpnProfile, existing: Option<&VpnProfile>) -> Result<(), String> {
    let Some(openvpn) = &profile.openvpn else {
        return Err("An OpenVPN Profile comes only from an .ovpn file: import the file to create one.".into());
    };
    let as_it_came = match existing {
        Some(e) => {
            (&profile.host, profile.port, &profile.auth_type, profile.otp_required, &profile.openvpn) == (&e.host, e.port, &e.auth_type, e.otp_required, &e.openvpn)
        }
        None => openvpn.remotes.first().is_some_and(|gateway| (&profile.host, profile.port) == (&gateway.host, gateway.port)),
    };
    let foreign = profile.realm.is_some() || profile.ignore_cert_errors || !profile.trusted_certs.is_empty();
    if as_it_came && !foreign { Ok(()) } else { Err(OPENVPN_FIXED.into()) }
}

/// Se o Helper diz que o Profile tem a Sessão, conectada ou em login. Sem resposta dele não há Sessão
/// conhecida, e a exclusão segue.
pub(crate) fn has_session(socket: &Path, profile_id: &str) -> bool {
    crate::helper_client::status_frame(socket).is_ok_and(|s| s["state"] != "disconnected" && s["profile_id"] == profile_id)
}

#[derive(Debug)]
pub enum DeleteProfileError {
    /// O Profile tem a Sessão, conectada, em login ou em reconexão.
    SessionActive,
    Failed(String),
}

/// A mensagem que a GUI mostra; a CLI escreve a dela.
impl From<DeleteProfileError> for String {
    fn from(e: DeleteProfileError) -> Self {
        match e {
            DeleteProfileError::SessionActive => "This Profile has an active session or a login in progress. Disconnect before deleting it.".into(),
            DeleteProfileError::Failed(m) => m,
        }
    }
}

/// O sha256 de um certificado confiado como o Profile o guarda, para a CLI e a sheet: sem `:` e em
/// minúsculas. As quebras de linha saem porque a impressão digital é mostrada em várias linhas, e o BOM
/// vem junto em textos colados.
pub fn normalize_cert_digest(input: &str) -> Result<String, String> {
    let digest = input.replace([':', '\r', '\n'], "").trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}').to_lowercase();
    if digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(digest);
    }
    Err("The digest must be a sha256: 64 hex characters (':' separators allowed)".into())
}

/// A mesma regra do `is_valid_hostname` do Helper.
pub fn is_valid_hostname(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') && !s.starts_with(['-', '.'])
}

/// Limpa os domínios de split DNS digitados: apara, põe em minúsculas e tira o `*.` ou `.`
/// inicial (o domínio do scutil é o sufixo puro), depois descarta vazios e duplicados.
/// Rejeita o que a validação de hostname do Helper recusaria.
pub fn normalize_dns_domains(domains: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for d in domains {
        let d = d.trim().to_lowercase();
        let d = d.trim_start_matches("*.").trim_start_matches('.').to_string();
        if d.is_empty() || out.contains(&d) {
            continue;
        }
        if !is_valid_hostname(&d) {
            return Err(format!("Invalid DNS domain: {}", d));
        }
        out.push(d);
    }
    Ok(out)
}

/// Limpa as redes pela VPN digitadas: apara, lê como CIDR IPv4 (um endereço sozinho vira /32),
/// zera os bits de host e descarta vazios e duplicados. Rejeita o que o `Route::parse_cidr` do
/// Helper recusaria, inclusive a /0: full tunnel não é algo que o Profile peça.
pub fn normalize_tunnel_routes(routes: &[String]) -> Result<Vec<String>, String> {
    /// O mesmo limite do Helper (`MAX_TUNNEL_ROUTES`).
    const MAX: usize = 256;
    let mut out: Vec<String> = Vec::new();
    for r in routes {
        let r = r.trim();
        if r.is_empty() {
            continue;
        }
        let invalid = || format!("Invalid network: {} (use CIDR, like 10.0.0.0/8)", r);
        let (addr, len) = match r.split_once('/') {
            Some((addr, len)) if !len.is_empty() && len.bytes().all(|b| b.is_ascii_digit()) => {
                (addr, len.parse::<u32>().map_err(|_| invalid())?)
            }
            Some(_) => return Err(invalid()),
            None => (r, 32),
        };
        let addr: std::net::Ipv4Addr = addr.parse().map_err(|_| invalid())?;
        if !(1..=32).contains(&len) {
            return Err(invalid());
        }
        let network = std::net::Ipv4Addr::from(u32::from(addr) & (u32::MAX << (32 - len)));
        let cidr = format!("{}/{}", network, len);
        if !out.contains(&cidr) {
            out.push(cidr);
        }
    }
    if out.len() > MAX {
        return Err(format!("Too many networks: {} (at most {})", out.len(), MAX));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn test_crud_operations() {
        let dir = env::temp_dir().join(format!("vpnconnect-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let store = ProfileStore::with_path(dir.join("profiles.json"));

        // Initially empty
        assert!(store.get_all().unwrap().is_empty());

        // Create
        let profile = VpnProfile {
            name: "Test VPN".into(),
            host: "vpn.example.com".into(),
            port: 8443,
            auth_type: AuthType::Saml,
            ..Default::default()
        };
        let saved = store.upsert(profile).unwrap();
        assert!(!saved.id.is_empty());

        // Read
        let all = store.get_all().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, "Test VPN");

        // Update
        let mut updated = saved.clone();
        updated.name = "Updated VPN".into();
        store.upsert(updated).unwrap();
        let found = store.get_by_id(&saved.id).unwrap().unwrap();
        assert_eq!(found.name, "Updated VPN");

        // Delete
        store.delete(&saved.id).unwrap();
        assert!(store.get_all().unwrap().is_empty());

        // Cleanup
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_profiles_without_otp_required_default_to_false() {
        let dir = env::temp_dir().join(format!("vpnconnect-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let profiles_path = dir.join("profiles.json");
        fs::write(
            &profiles_path,
            r#"[
              {
                "id": "legacy-profile",
                "name": "Legacy VPN",
                "host": "vpn.example.com",
                "port": 8443,
                "auth_type": "Password",
                "username": "user",
                "realm": null,
                "trusted_certs": [],
                "extra_args": []
              }
            ]"#,
        )
        .unwrap();

        let store = ProfileStore::with_path(profiles_path);
        let profiles = store.get_all().unwrap();

        assert_eq!(profiles.len(), 1);
        assert!(!profiles[0].otp_required);

        fs::remove_dir_all(&dir).ok();
    }

    fn store_in_temp_dir() -> (ProfileStore, PathBuf) {
        let dir = env::temp_dir().join(format!("vpnconnect-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        (ProfileStore::with_path(dir.join("profiles.json")), dir)
    }

    #[test]
    fn test_normalize_dns_domains() {
        let input = vec![
            " Corp.Example.com ".to_string(),
            "*.corp.example.com".to_string(),
            ".corp.local".to_string(),
            "".to_string(),
            "   ".to_string(),
        ];
        assert_eq!(
            normalize_dns_domains(&input),
            Ok(vec!["corp.example.com".to_string(), "corp.local".to_string()])
        );
        assert_eq!(normalize_dns_domains(&[]), Ok(vec![]));
        for bad in ["corp_example.com", "-corp.com", "a;b.com"] {
            assert!(normalize_dns_domains(&[bad.to_string()]).is_err());
        }
    }

    #[test]
    fn tunnel_routes_are_normalized_to_cidr_networks() {
        let input: Vec<String> = [" 10.1.2.3/8 ", "10.0.0.0/8", "172.16.0.0/12", "192.0.2.7", "", "  "].map(String::from).to_vec();
        assert_eq!(
            normalize_tunnel_routes(&input),
            Ok(["10.0.0.0/8", "172.16.0.0/12", "192.0.2.7/32"].map(String::from).to_vec())
        );
        assert_eq!(normalize_tunnel_routes(&[]), Ok(vec![]));
        for bad in ["0.0.0.0/0", "10.0.0.0/33", "10.0.0.0/", "10.0.0/8", "corp.example.com", "::1/128"] {
            let err = normalize_tunnel_routes(&[bad.to_string()]).unwrap_err();
            assert!(err.starts_with("Invalid network"), "{bad}: {err}");
        }
        let many: Vec<String> = (0..257).map(|i| format!("10.{}.{}.0/24", i / 256, i % 256)).collect();
        assert!(normalize_tunnel_routes(&many).unwrap_err().starts_with("Too many networks"));
    }

    #[test]
    fn test_save_profile_refuses_changing_the_engine() {
        let (store, dir) = store_in_temp_dir();
        let saved = store.save_profile(VpnProfile { name: "Corp".into(), ..VpnProfile::default() }, None).unwrap();

        let err = store.save_profile(VpnProfile { engine: Engine::Checkpoint, ..saved.clone() }, None).unwrap_err();

        assert!(err.contains("engine") && err.contains("Corp"), "{err}");
        assert_eq!(store.get_all().unwrap()[0].engine, Engine::Fortinet);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_save_profile_checkpoint_saml_drops_the_username_otp_and_password() {
        let (store, dir) = store_in_temp_dir();
        let profile = VpnProfile {
            name: "Cp".into(),
            engine: Engine::Checkpoint,
            auth_type: AuthType::Saml,
            username: Some("alice".into()),
            otp_required: true,
            ..VpnProfile::default()
        };
        let saved = store.save_profile(profile, Some("s3cret".into())).unwrap();
        assert_eq!((saved.auth_type.clone(), saved.username.clone(), saved.otp_required), (AuthType::Saml, None, false));
        // Nunca chegou ao Keychain.
        assert_eq!(keychain::get_password(&saved.id).unwrap(), None);
        let _ = keychain::delete(&saved.id, Item::Password);
        std::fs::remove_dir_all(&dir).ok();
    }
}
