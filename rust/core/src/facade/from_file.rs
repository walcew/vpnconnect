//! O que um Profile OpenVPN traz do Arquivo .ovpn (ADR 0011), em texto: a sheet e o painel o mostram, e ninguém o edita.

use chrono::Utc;

use super::editor::{cut, shortened};
use super::snapshot::CERTIFICATE_SIGN_IN;
use crate::keychain::Item;
use crate::models::{AuthType, OpenVpn, Proto, VpnProfile};
use crate::ovpn::{self, Authority, Import};

/// No lugar dos campos de gateway, sign-in, login option, certificados e Auto-trust da sheet.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FromFile {
    /// Um por linha.
    pub gateway: FixedField,
    /// Uma por linha.
    pub authority: FixedField,
    pub sign_in: FixedField,
    /// O arquivo pede scripts, que nunca rodam. Só na importação, como o `unused`.
    pub scripts: Option<ScriptNotice>,
    /// As diretivas sem efeito.
    pub unused: Option<String>,
    /// O arquivo traz a senha, que fica no Rust até o Save. Ela é do usuário dele: com outro, não vale.
    pub has_password: bool,
}

/// Um dado que se lê e não se edita.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FixedField {
    pub label: String,
    pub value: String,
    pub help: Option<String>,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct ScriptNotice {
    pub title: String,
    pub text: String,
}

impl FromFile {
    /// `None` nos outros Engines. `import` é o arquivo de onde o Profile está nascendo; sem ele, o Profile já existe.
    pub(super) fn of(p: &VpnProfile, import: Option<&Import>) -> Option<Self> {
        let openvpn = p.openvpn.as_ref()?;
        let order = match (openvpn.remotes.len(), openvpn.remote_random) {
            (0 | 1, _) => None,
            (_, true) => Some("Tried in random order."),
            (_, false) => Some("Tried in this order."),
        };
        let keeps = "The gateway and the keys come from the .ovpn file. If you get a new file, import it as a new Profile.";
        let gateway_help: Vec<_> = order.into_iter().chain(import.is_none().then_some(keeps)).collect();
        let listed = |names: &[String]| names.join(", ");
        Some(Self {
            gateway: FixedField {
                label: if openvpn.remotes.len() > 1 { "Gateways" } else { "Gateway" }.into(),
                value: gateways(openvpn).join("\n"),
                help: (!gateway_help.is_empty()).then(|| gateway_help.join(" ")),
            },
            authority: authority(&authorities(openvpn), import.is_some()),
            sign_in: FixedField { label: "Sign-in".into(), value: sign_in_method(p), help: None },
            scripts: import.filter(|i| !i.skipped_scripts.is_empty()).map(|i| ScriptNotice {
                title: "This file asks to run scripts, and VPN Connect never runs them".into(),
                text: format!("Skipped: {}. If this VPN depends on them, something may not work after you connect.", listed(&i.skipped_scripts)),
            }),
            unused: import.filter(|i| !i.ignored_options.is_empty()).map(|i| {
                // O próprio arquivo pode marcar como opcionais quantas quiser.
                format!("Not used from this file, with no effect on the connection: {}.", cut(&listed(&i.ignored_options), 600, 500, 80))
            }),
            has_password: import.is_some_and(|i| i.secrets.iter().any(|(item, _)| *item == Item::Password)),
        })
    }
}

/// As autoridades, sempre com um nome: o certificado pode não ter um, ou não dar para ler.
fn authorities(openvpn: &OpenVpn) -> Vec<Authority> {
    let unnamed = || "Authority from the .ovpn file".to_string();
    let mut all = ovpn::authorities(openvpn);
    if all.is_empty() {
        all.push(Authority { name: unnamed(), expires_at: None });
    }
    for a in all.iter_mut().filter(|a| a.name.trim().is_empty()) {
        a.name = unnamed();
    }
    all
}

fn authority(authorities: &[Authority], importing: bool) -> FixedField {
    if let [only] = authorities {
        let help = [validity(only, "Valid until", "Expired on"), importing.then(|| "Only a gateway with a certificate from it is accepted".into())];
        let help = help.into_iter().flatten().collect::<Vec<_>>();
        // Uma frase só vai sem ponto, como nos outros textos curtos.
        let help = if help.len() > 1 { format!("{}.", help.join(". ")) } else { help.concat() };
        return FixedField { label: "Authority".into(), value: only.name.clone(), help: Some(help).filter(|h| !h.is_empty()) };
    }
    FixedField {
        label: "Authorities".into(),
        value: authorities.iter().map(dated).collect::<Vec<_>>().join("\n"),
        help: importing.then(|| "Only a gateway with a certificate from one of them is accepted.".into()),
    }
}

/// O nome e a validade, numa linha.
fn dated(a: &Authority) -> String {
    match validity(a, "until", "expired on") {
        Some(validity) => format!("{}, {validity}", a.name),
        None => a.name.clone(),
    }
}

fn validity(a: &Authority, until: &str, expired: &str) -> Option<String> {
    a.expires_at.map(|at| format!("{} {}", if at < Utc::now() { expired } else { until }, at.format("%b %-d, %Y")))
}

/// "vpn.example.com:1194 · TCP", na ordem do arquivo.
fn gateways(openvpn: &OpenVpn) -> Vec<String> {
    let proto = |proto| match proto {
        Proto::Udp => "UDP",
        Proto::Tcp => "TCP",
    };
    openvpn.remotes.iter().map(|r| format!("{}:{} · {}", r.host, r.port, proto(r.proto))).collect()
}

/// A forma de login por senha ou certificado, com o OTP que vai junto.
pub(super) fn sign_in_method(p: &VpnProfile) -> String {
    let client_cert = p.openvpn.as_ref().is_some_and(|o| !o.cert.is_empty());
    let method = match (&p.auth_type, client_cert) {
        (AuthType::Certificate, _) => CERTIFICATE_SIGN_IN,
        (_, true) => "Client certificate and password",
        (_, false) => "Password",
    };
    if p.needs_otp() { format!("{method} + OTP") } else { method.into() }
}

/// O gateway e a autoridade no painel, onde uma lista comprida esconderia o resto: o que passa de três fica contado.
pub(super) fn panel_texts(openvpn: &OpenVpn) -> (String, String) {
    let brief = |lines: Vec<String>| match lines.len() {
        0..=4 => lines.join("\n"),
        n => format!("{}\nand {} more", lines[..3].join("\n"), n - 3),
    };
    let authorities = authorities(openvpn).into_iter().map(|a| dated(&Authority { name: shortened(&a.name), ..a }));
    (brief(gateways(openvpn)), brief(authorities.collect()))
}
