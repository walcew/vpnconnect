//! O que a CLI e a GUI conferem e leem antes de pedir o `connect` ao Helper.

use crate::helper_client::Credentials;
use crate::keychain::Item;
use crate::models::{AuthType, VpnProfile};

/// Busca o usuário e a senha (em `get_password`) de um Profile com senha. Os dois são
/// obrigatórios: sem eles o login não começa.
fn resolve_password_creds(profile: &VpnProfile, get_password: impl Fn(&str) -> Result<Option<String>, String>) -> Result<(String, String), String> {
    let username = profile
        .username
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .ok_or_else(|| {
            format!(
                "Profile '{}' uses password authentication but has no username. \
                 Edit the profile and fill in the username.",
                profile.name
            )
        })?;

    let password = get_password(&profile.id)?
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            format!(
                "No password stored for profile '{}'. \
                 Edit the profile and set the password.",
                profile.name
            )
        })?;

    Ok((username.to_string(), password))
}

/// Recusa o Profile que o Helper ainda não conecta, antes de a pessoa buscar e digitar um código à toa.
pub fn check_supported(profile: &VpnProfile) -> Result<(), String> {
    if profile.openvpn.as_ref().is_some_and(|o| o.static_challenge.is_some()) {
        return Err("This gateway asks for a code along with the password, which is not supported yet".into());
    }
    Ok(())
}

/// As credenciais do `connect`: o usuário e a senha, as chaves do OpenVPN, ou nenhuma no SAML. Fora dos
/// testes, `get_password` é o `keychain::get_password` e `get_key`, o `keychain::get`.
pub fn resolve_credentials(
    profile: &VpnProfile,
    get_password: impl Fn(&str) -> Result<Option<String>, String>,
    get_key: impl Fn(&str, Item) -> Result<Option<Vec<u8>>, String>,
) -> Result<Credentials, String> {
    check_supported(profile)?;
    let login = match profile.auth_type {
        AuthType::Password => Some(resolve_password_creds(profile, get_password)?),
        AuthType::Saml | AuthType::Certificate => None,
    };
    if let Some(openvpn) = &profile.openvpn {
        let key = |item: Item, needed: bool| match needed.then(|| get_key(&profile.id, item)).transpose()?.flatten() {
            None if needed => Err(format!("No {} stored for profile '{}'. Import its .ovpn file again.", item.name(), profile.name)),
            key => Ok(key),
        };
        return Ok(Credentials::OpenVpn {
            login,
            private_key: key(Item::PrivateKey, !openvpn.cert.is_empty())?,
            control_key: key(Item::ControlKey, openvpn.control_key.is_some())?,
        });
    }
    Ok(login.map_or(Credentials::Saml, |(username, password)| Credentials::Password { username, password }))
}

/// O DNS do sistema para o fallback, lido antes de a VPN mexer na rede; vazio com ele desligado.
pub fn fallback_dns_servers(enabled: bool) -> Vec<String> {
    if enabled { crate::dns_manager::get_current_dns_servers() } else { Vec::new() }
}

/// Aviso de uma linha para o Profile salvo com `extra_args`, que o Engine próprio não lê.
pub fn extra_args_notice(profile: &VpnProfile) -> Option<String> {
    (!profile.extra_args.is_empty()).then(|| {
        format!("Ignoring extra_args of profile '{}': extra options no longer apply since 0.4.0", profile.name)
    })
}

pub fn check_otp_provided(profile: &VpnProfile, otp: Option<&str>) -> Result<(), String> {
    if profile.needs_otp() && profile.otp_to_send(otp).is_none() {
        return Err("OTP is required for this profile".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Engine;

    fn password_profile(username: Option<&str>) -> VpnProfile {
        VpnProfile {
            name: "Corp".to_string(),
            auth_type: AuthType::Password,
            username: username.map(str::to_string),
            ..VpnProfile::default()
        }
    }

    fn no_password(_: &str) -> Result<Option<String>, String> {
        Ok(None)
    }

    fn no_key(_: &str, _: Item) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }

    #[test]
    fn test_password_creds_require_username() {
        for profile in [password_profile(None), password_profile(Some("   "))] {
            let err = resolve_password_creds(&profile, no_password).unwrap_err();
            assert!(err.contains("no username"), "unexpected error: {}", err);
        }
    }

    #[test]
    fn test_password_creds_require_stored_password() {
        let profile = password_profile(Some("john.doe"));
        let err = resolve_password_creds(&profile, no_password).unwrap_err();
        assert!(err.contains("No password stored"), "unexpected error: {}", err);
    }

    #[test]
    fn extra_args_warn_only_when_present() {
        let mut profile = password_profile(Some("john"));
        assert_eq!(extra_args_notice(&profile), None);
        profile.extra_args = vec!["--foo".to_string()];
        let notice = extra_args_notice(&profile).unwrap();
        assert!(notice.contains("extra_args") && notice.contains("Corp"), "{}", notice);
    }

    #[test]
    fn test_checkpoint_profile_follows_its_auth_type() {
        let saml = VpnProfile { engine: Engine::Checkpoint, auth_type: AuthType::Saml, ..password_profile(None) };
        assert!(matches!(resolve_credentials(&saml, no_password, no_key), Ok(Credentials::Saml)));
        // Por senha, o usuário é obrigatório como no Fortinet.
        let password = VpnProfile { engine: Engine::Checkpoint, ..password_profile(None) };
        assert!(resolve_credentials(&password, no_password, no_key).err().unwrap().contains("no username"));
    }

    #[test]
    fn test_check_otp_provided() {
        let mut profile = password_profile(Some("john"));
        profile.otp_required = true;
        for otp in [None, Some(""), Some("   ")] {
            let err = check_otp_provided(&profile, otp).unwrap_err();
            assert_eq!(err, "OTP is required for this profile");
        }
        assert!(check_otp_provided(&profile, Some(" 123456 ")).is_ok());
        // Sem otp_required, a ausência de OTP é aceita.
        profile.otp_required = false;
        assert!(check_otp_provided(&profile, None).is_ok());
    }
}
