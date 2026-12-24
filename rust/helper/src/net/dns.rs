//! O DNS da VPN no Windows: as regras da NRPT, a tabela que diz a quem o sistema pergunta por cada nome, e os
//! servidores e domínios de busca do adaptador do túnel.

use std::net::Ipv4Addr;
use std::{io, ptr};

use windows_sys::core::{w, GUID, PCWSTR};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    SetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER, DNS_SETTING_SEARCHLIST,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegEnumKeyExW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, REG_DWORD,
    REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE, REG_SZ,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_CONTROL_PARAMCHANGE, SERVICE_PAUSE_CONTINUE,
    SERVICE_STATUS,
};

use super::check;
use crate::validation::is_valid_hostname;

const RULES: PCWSTR = w!(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig");
/// As regras das políticas de grupo. Se a chave existe, o Windows ignora as outras, mesmo que ela esteja vazia.
const POLICY_RULES: PCWSTR = w!(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig");
/// O começo do nome das nossas regras: é por ele que a limpeza as acha, também as de um Helper que morreu.
const RULE_PREFIX: &str = "VPNConnect-";
/// Limite não documentado que o Tailscale encontrou e respeita. No Windows 11 da VM, 60 nomes numa regra funcionaram.
const DOMAINS_PER_RULE: usize = 50;
/// `ConfigOptions` de uma regra que só diz os servidores (`GenericDNSServers`).
const GENERIC_DNS_SERVERS: u32 = 8;

/// Aplica o DNS com a semântica do `Os::set_dns`. Em erro, não deixa nada para trás.
pub fn set(adapter: &GUID, servers: &[Ipv4Addr], suffixes: &[String], global: bool) -> Result<(), String> {
    if let Some(s) = suffixes.iter().find(|s| !is_valid_hostname(s)) {
        return Err(format!("Invalid DNS suffix: {}", s));
    }
    let everything = global || suffixes.is_empty();
    let managed = match Key::open(POLICY_RULES) {
        Err(e) if is_missing(&e) => false,
        Err(e) => return Err(format!("group policy DNS rules not read: {}", e)),
        Ok(_) => true,
    };
    // shortcut: com regras de política de grupo, a Sessão que só leva os sufixos sobe sem o DNS da VPN; evoluir para gravar
    // junto delas quando houver um PC de domínio para testar: fora de um, o Windows também não aplica o que se grava ali.
    if managed && !everything {
        return Err("the DNS rules of this PC are managed by group policy".into());
    }
    log::info!("Setting up DNS with servers: {:?} suffixes: {:?} global: {}", servers, suffixes, global);
    let names = match (managed, everything) {
        (true, _) => {
            log::warn!("the DNS rules of this PC are managed by group policy: a name the VPN does not know may be resolved outside it");
            Vec::new()
        }
        // Só com os servidores no adaptador, o Windows usa a resposta das outras interfaces para o nome que a VPN diz não
        // existir; a regra de todos os nomes o impede.
        (false, true) => vec![".".to_string()],
        (false, false) => suffixes.iter().map(|s| format!(".{}", s.trim_end_matches('.'))).collect(),
    };
    let applied = write(adapter, servers, suffixes, everything, &names);
    if applied.is_err() {
        remove(adapter);
    }
    applied
}

/// `everything`: os servidores vão também para o adaptador. `names`: os nomes das regras.
fn write(adapter: &GUID, servers: &[Ipv4Addr], suffixes: &[String], everything: bool, names: &[String]) -> Result<(), String> {
    delete_rules()?;
    let servers: Vec<String> = servers.iter().map(Ipv4Addr::to_string).collect();
    set_adapter(adapter, &if everything { servers.join(",") } else { String::new() }, &suffixes.join(","))
        .map_err(|e| format!("DNS of the tunnel adapter not set: {}", e))?;
    Key::create(HKEY_LOCAL_MACHINE, RULES, REG_OPTION_NON_VOLATILE)
        .and_then(|rules| names.chunks(DOMAINS_PER_RULE).enumerate().try_for_each(|(i, names)| write_rule(&rules, i, names, &servers.join(";"))))
        .map_err(|e| format!("DNS rules not written: {}", e))?;
    reload().map_err(|e| format!("DNS rules not loaded: {}", e))
}

/// Tira as nossas regras e o que o adaptador guarda. Vale também sem o adaptador: as configurações dele ficam no
/// registro, e o adaptador da próxima Sessão, com o mesmo GUID, as herdaria.
pub fn remove(adapter: &GUID) {
    log::info!("Tearing down DNS configuration");
    if let Err(e) = delete_rules() {
        log::warn!("{}", e);
    }
    if let Err(e) = set_adapter(adapter, "", "") {
        log::warn!("DNS of the tunnel adapter not removed: {}", e);
    }
    if let Err(e) = reload() {
        log::warn!("DNS rules not unloaded: {}", e);
    }
}

/// Os servidores e os domínios de busca do adaptador, separados por vírgula; vazio tira os que havia.
fn set_adapter(adapter: &GUID, servers: &str, search: &str) -> io::Result<()> {
    let (mut servers, mut search) = (wide(servers), wide(search));
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: (DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST).into(),
        NameServer: servers.as_mut_ptr(),
        SearchList: search.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: os textos vivem até o fim da chamada.
    check(unsafe { SetInterfaceDnsSettings(*adapter, &settings) })
}

/// Uma regra: os nomes que terminam em `names` vão para os `servers`. A chave é volátil: some ao desligar o Windows,
/// mesmo sem o Helper para tirá-la.
fn write_rule(rules: &Key, index: usize, names: &[String], servers: &str) -> io::Result<()> {
    let rule = Key::create(rules.0, wide(&format!("{}{}", RULE_PREFIX, index)).as_ptr(), REG_OPTION_VOLATILE)?;
    // Lista de textos do registro: cada um com o seu zero, e outro no fim.
    rule.set(w!("Name"), REG_MULTI_SZ, &bytes(&names.iter().flat_map(|n| wide(n)).chain([0]).collect::<Vec<_>>()))?;
    rule.set(w!("GenericDNSServers"), REG_SZ, &bytes(&wide(servers)))?;
    rule.set(w!("ConfigOptions"), REG_DWORD, &GENERIC_DNS_SERVERS.to_ne_bytes())?;
    rule.set(w!("Version"), REG_DWORD, &2u32.to_ne_bytes())
}

/// Apaga as nossas regras, e só elas.
fn delete_rules() -> Result<(), String> {
    let delete = |rules: Key| {
        // SAFETY: a chave está aberta e o nome vive até o fim da chamada.
        rules.ours()?.iter().try_for_each(|name| check(unsafe { RegDeleteKeyW(rules.0, wide(name).as_ptr()) }))
    };
    match Key::open(RULES).and_then(delete) {
        Err(e) if !is_missing(&e) => Err(format!("DNS rules not removed: {}", e)),
        _ => Ok(()),
    }
}

/// As nossas regras que estão no registro.
#[cfg(test)]
pub fn our_rules() -> Vec<String> {
    Key::open(RULES).and_then(|rules| rules.ours()).unwrap_or_default()
}

/// Pede ao serviço de DNS do Windows que releia as regras, o que também esvazia o cache dele.
fn reload() -> io::Result<()> {
    // SAFETY: os handles são desta função, e `status` recebe a resposta.
    unsafe {
        let manager = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err(io::Error::last_os_error());
        }
        let service = OpenServiceW(manager, w!("Dnscache"), SERVICE_PAUSE_CONTINUE);
        let mut status = SERVICE_STATUS::default();
        let done = !service.is_null() && ControlService(service, SERVICE_CONTROL_PARAMCHANGE, &mut status) != 0;
        let result = if done { Ok(()) } else { Err(io::Error::last_os_error()) };
        if !service.is_null() {
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
        result
    }
}

/// Uma chave aberta do registro.
struct Key(HKEY);

impl Key {
    fn open(path: PCWSTR) -> io::Result<Self> {
        let mut key = ptr::null_mut();
        // SAFETY: `path` é um texto com zero no fim, e `key` recebe o handle.
        check(unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_ALL_ACCESS, &mut key) }).map(|()| Self(key))
    }

    /// Abre a chave, ou a cria se não existe.
    fn create(parent: HKEY, path: PCWSTR, options: u32) -> io::Result<Self> {
        let mut key = ptr::null_mut();
        // SAFETY: como em `open`.
        check(unsafe { RegCreateKeyExW(parent, path, 0, ptr::null(), options, KEY_ALL_ACCESS, ptr::null(), &mut key, ptr::null_mut()) }).map(|()| Self(key))
    }

    fn set(&self, name: PCWSTR, kind: u32, data: &[u8]) -> io::Result<()> {
        // SAFETY: os dados vivem até o fim da chamada, com o tamanho deles.
        check(unsafe { RegSetValueExW(self.0, name, 0, kind, data.as_ptr(), data.len() as u32) })
    }

    /// Os nomes das subchaves que são regras nossas.
    fn ours(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for index in 0.. {
            // O maior nome de chave tem 255 caracteres.
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            // SAFETY: `len` diz o tamanho do buffer e recebe o do nome.
            let read = unsafe {
                RegEnumKeyExW(self.0, index, name.as_mut_ptr(), &mut len, ptr::null(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut())
            };
            if read == ERROR_NO_MORE_ITEMS {
                break;
            }
            check(read)?;
            let name = String::from_utf16_lossy(&name[..len as usize]);
            if name.starts_with(RULE_PREFIX) {
                names.push(name);
            }
        }
        Ok(names)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: o handle é desta chave, aberta até aqui.
        unsafe { RegCloseKey(self.0) };
    }
}

fn is_missing(e: &io::Error) -> bool {
    super::is(e, ERROR_FILE_NOT_FOUND)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn bytes(wide: &[u16]) -> Vec<u8> {
    wide.iter().flat_map(|c| c.to_ne_bytes()).collect()
}
