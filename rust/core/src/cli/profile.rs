//! `vpnconnect profile`: os Profiles e o que a GUI faz com eles. Grava pelo `ProfileStore` e pelo
//! Keychain, os mesmos da GUI, então a validação e o formato em disco são os dela.

use std::fs::File;
use std::io::{IsTerminal, Read};
use std::path::Path;

use serde_json::{json, Value};

use super::args::{self, Auth, Fields, ProfileCmd};
use super::{console, output, target, CliError, Out};

/// Por que o Check Point recusa o OTP antecipado; nas mensagens de `INVALID_ARGUMENT`.
pub(super) const CHECKPOINT_OTP: &str = "its gateway asks for the OTP during the login: send it with `vpnconnect otp <code>`";
use crate::keychain;
use crate::models::{AuthType, Engine, VpnProfile};
use crate::profile_file;
use crate::profile_store::{normalize_cert_digest, normalize_dns_domains, normalize_tunnel_routes, DeleteProfileError, ProfileStore};

pub fn run(out: &Out, cmd: ProfileCmd) -> Result<(), CliError> {
    let store = ProfileStore::new().map_err(CliError::cli)?;
    match cmd {
        ProfileCmd::Ls => {
            let views = store.get_all().map_err(CliError::cli)?.iter().map(view).collect::<Result<Vec<_>, _>>()?;
            out.emit(&Value::Array(views.clone()), || table(&views));
        }
        ProfileCmd::Show { profile } => print(out, &target::resolve(&profile)?)?,
        ProfileCmd::Add { name, host, engine, fields } => {
            let engine = match engine {
                args::Engine::Fortinet => Engine::Fortinet,
                args::Engine::Checkpoint => Engine::Checkpoint,
            };
            let mut p = VpnProfile { engine, port: engine.default_port(), auth_type: engine.default_auth_type(), ..VpnProfile::default() };
            apply(&mut p, Some(name), Some(host), &fields)?;
            ensure_name_free(&store, &p)?;
            save(out, &store, p)?;
        }
        ProfileCmd::Edit { profile, name, host, fields } => {
            let mut p = target::resolve(&profile)?;
            let renamed = name.as_ref().is_some_and(|n| n.trim() != p.name);
            apply(&mut p, name, host, &fields)?;
            if renamed {
                ensure_name_free(&store, &p)?;
            }
            save(out, &store, p)?;
        }
        ProfileCmd::Export { profile } => {
            let p = target::resolve(&profile)?;
            let file = profile_file::content(&p)
                .map_err(|m| CliError::refused("INVALID_PROFILE_FILE", format!("Cannot export '{}': {m}", p.name)))?;
            out.emit(&file, || format!("{}\n", console::json(format!("{file:#}"))));
        }
        ProfileCmd::Import { file, name, trust_certs } => {
            let mut p = profile_file::parse(&read_file(&file)?)
                .map_err(|m| CliError::refused("INVALID_PROFILE_FILE", format!("Cannot import '{}': {m}", file.display())))?;
            if let Some(name) = name {
                p.name = required("name", name)?;
            }
            ensure_name_free(&store, &p)?;
            let skipped = if trust_certs { Vec::new() } else { std::mem::take(&mut p.trusted_certs) };
            let mut created = view(&store.save_profile(p, None).map_err(CliError::cli)?)?;
            created["skipped_certs"] = json!(skipped);
            print_view(out, &created);
        }
        ProfileCmd::Rm { profile } => {
            let p = target::resolve(&profile)?;
            store.delete_profile(&p.id).map_err(|e| match e {
                DeleteProfileError::SessionActive => CliError::refused(
                    "SESSION_ACTIVE",
                    format!("Profile '{}' has an active session or a login in progress: run `vpnconnect disconnect` first", p.name),
                ),
                DeleteProfileError::Failed(m) => CliError::cli(m),
            })?;
            let removed = json!({"id": p.id, "name": p.name, "removed": true});
            out.emit(&removed, || format!("Removed Profile '{}' ({})\n", p.name, p.id));
        }
        ProfileCmd::SetPassword { profile, .. } => {
            let p = target::resolve(&profile)?;
            if p.engine == Engine::Checkpoint && p.auth_type == AuthType::Saml {
                return Err(CliError::failure(
                    "INVALID_ARGUMENT",
                    "A Check Point SAML Profile has no password: it signs in through the identity provider, in the browser",
                ));
            }
            keychain::set_password(&p.id, &read_password()?).map_err(CliError::cli)?;
            print(out, &p)?;
        }
        ProfileCmd::ClearPassword { profile } => {
            let p = target::resolve(&profile)?;
            keychain::delete_password(&p.id).map_err(CliError::cli)?;
            print(out, &p)?;
        }
        ProfileCmd::Trust { profile, digest } => {
            let (mut p, digest) = (target::resolve(&profile)?, digest_of(&digest)?);
            if !p.trusted_certs.contains(&digest) {
                p.trusted_certs.push(digest);
            }
            save(out, &store, p)?;
        }
        ProfileCmd::Untrust { profile, digest } => {
            let (mut p, digest) = (target::resolve(&profile)?, digest_of(&digest)?);
            p.trusted_certs.retain(|d| *d != digest);
            save(out, &store, p)?;
        }
    }
    Ok(())
}

fn required(flag: &str, value: String) -> Result<String, CliError> {
    match value.trim() {
        "" => Err(CliError::failure("INVALID_ARGUMENT", format!("--{flag} cannot be empty"))),
        v => Ok(v.to_string()),
    }
}

/// Aplica as flags passadas, e só elas, ao Profile.
fn apply(p: &mut VpnProfile, name: Option<String>, host: Option<String>, f: &Fields) -> Result<(), CliError> {
    if p.engine == Engine::Checkpoint && f.otp_required {
        return Err(CliError::failure("INVALID_ARGUMENT", format!("--otp-required does not apply to a Check Point Profile: {CHECKPOINT_OTP}")));
    }
    if let Some(name) = name {
        p.name = required("name", name)?;
    }
    if let Some(host) = host {
        p.host = required("host", host)?;
    }
    if let Some(port) = f.port {
        if port == 0 {
            return Err(CliError::failure("INVALID_ARGUMENT", "--port must be between 1 and 65535"));
        }
        p.port = port;
    }
    if let Some(auth) = f.auth {
        p.auth_type = match auth {
            Auth::Password => AuthType::Password,
            Auth::Saml => AuthType::Saml,
        };
    }
    // Vazio limpa o campo, como o editor da GUI.
    let optional = |v: &String| Some(v.trim().to_string()).filter(|v| !v.is_empty());
    if let Some(u) = &f.username {
        p.username = optional(u);
    }
    if let Some(r) = &f.realm {
        p.realm = optional(r);
    }
    if f.otp_required || f.no_otp_required {
        p.otp_required = f.otp_required;
    }
    if f.auto_trust || f.no_auto_trust {
        p.ignore_cert_errors = f.auto_trust;
    }
    if f.clear_dns_domains {
        p.dns_match_domains.clear();
    } else if !f.dns_domains.is_empty() {
        p.dns_match_domains = f.dns_domains.clone();
    }
    if f.clear_routes {
        p.tunnel_routes.clear();
    } else if !f.routes.is_empty() {
        p.tunnel_routes = f.routes.clone();
    }
    Ok(())
}

fn ensure_name_free(store: &ProfileStore, p: &VpnProfile) -> Result<(), CliError> {
    if store.name_taken(p).map_err(CliError::cli)? {
        return Err(CliError::refused("PROFILE_NAME_TAKEN", format!("Another Profile is already named '{}'", p.name)));
    }
    Ok(())
}

/// Valida os domínios de DNS e as redes como a GUI e grava o Profile pelo mesmo caminho dela.
fn save(out: &Out, store: &ProfileStore, mut p: VpnProfile) -> Result<(), CliError> {
    p.dns_match_domains =
        normalize_dns_domains(&p.dns_match_domains).map_err(|m| CliError::refused("INVALID_DNS_DOMAIN", m))?;
    p.tunnel_routes =
        normalize_tunnel_routes(&p.tunnel_routes).map_err(|m| CliError::refused("INVALID_ROUTE", m))?;
    print(out, &store.save_profile(p, None).map_err(CliError::cli)?)
}

fn digest_of(input: &str) -> Result<String, CliError> {
    normalize_cert_digest(input).map_err(|m| CliError::refused("INVALID_CERT_DIGEST", m))
}

/// A senha da stdin, sem a quebra de linha final (o PowerShell manda `\r\n`). Nunca pergunta: com um terminal na stdin, falha.
fn read_password() -> Result<String, CliError> {
    let usage = |m: &str| CliError::failure("INVALID_ARGUMENT", m);
    if std::io::stdin().is_terminal() {
        return Err(usage("stdin is a terminal: pipe the password in, this command never prompts"));
    }
    let mut password = String::new();
    std::io::stdin().read_to_string(&mut password).map_err(|e| usage(&format!("Cannot read the password from stdin: {e}")))?;
    // O Windows PowerShell põe a marca de UTF-8 antes quando o `$OutputEncoding` é o `[Text.Encoding]::UTF8`.
    let password = password.strip_prefix('\u{feff}').unwrap_or(&password);
    let password = password.strip_suffix("\r\n").or(password.strip_suffix('\n')).unwrap_or(password);
    if password.is_empty() {
        return Err(usage("The password on stdin is empty"));
    }
    Ok(password.to_string())
}

/// O conteúdo do arquivo, ou da stdin com `-`. Nunca espera alguém digitar: com um terminal na stdin, falha.
fn read_file(path: &Path) -> Result<Vec<u8>, CliError> {
    let bytes = if path != Path::new("-") {
        File::open(path).and_then(profile_file::read)
    } else if std::io::stdin().is_terminal() {
        return Err(CliError::failure("INVALID_ARGUMENT", "stdin is a terminal: pipe the file in, this command never prompts"));
    } else {
        profile_file::read(std::io::stdin())
    };
    bytes.map_err(|e| CliError::failure("INVALID_ARGUMENT", format!("Cannot read '{}': {e}", path.display())))
}

/// O Profile como a CLI o mostra: sem `extra_args`, nunca com a senha, só se ela existe.
fn view(p: &VpnProfile) -> Result<Value, CliError> {
    let has_password = keychain::get_password(&p.id).map_err(CliError::cli)?.is_some_and(|s| !s.is_empty());
    Ok(json!({
        "id": p.id, "name": p.name, "engine": p.engine, "host": p.host, "port": p.port,
        "auth": if p.auth_type == AuthType::Saml { "saml" } else { "password" },
        "username": p.username, "realm": p.realm, "otp_required": p.otp_required,
        "auto_trust": p.ignore_cert_errors, "trusted_certs": p.trusted_certs,
        "dns_domains": p.dns_match_domains, "routes": p.tunnel_routes, "has_password": has_password,
    }))
}

fn print(out: &Out, p: &VpnProfile) -> Result<(), CliError> {
    print_view(out, &view(p)?);
    Ok(())
}

fn print_view(out: &Out, v: &Value) {
    out.emit(v, || {
        ["id", "name", "engine", "host", "port", "auth", "username", "realm", "otp_required", "auto_trust", "trusted_certs", "skipped_certs", "dns_domains", "routes", "has_password"]
            .into_iter()
            .filter_map(|key| output::text(&v[key]).map(|text| format!("{:<14} {text}\n", format!("{key}:"))))
            .collect()
    });
}

fn table(views: &[Value]) -> String {
    let width = views.iter().map(|v| v["name"].as_str().unwrap_or_default().len()).max().unwrap_or(0).max(4);
    let mut table = format!("{:<36}  {:<width$}  {:<10}  {:<8}  HOST\n", "ID", "NAME", "ENGINE", "AUTH");
    for v in views {
        let field = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        table += &format!("{:<36}  {:<width$}  {:<10}  {:<8}  {}:{}\n", field("id"), field("name"), field("engine"), field("auth"), field("host"), v["port"]);
    }
    table
}
