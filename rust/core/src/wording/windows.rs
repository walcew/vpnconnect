//! As expressões do Windows.

macro_rules! this_computer {
    () => {
        "this PC"
    };
}

/// O cofre de senhas, pelo nome.
macro_rules! vault {
    () => {
        "Windows Credential Manager"
    };
}

/// O cofre de senhas, no meio de uma frase.
macro_rules! the_vault {
    () => {
        "Windows Credential Manager"
    };
}

/// Onde o ícone do app fica.
macro_rules! tray {
    () => {
        "the notification area"
    };
}

/// O que instalar ou remover o Helper pede.
macro_rules! admin {
    () => {
        "administrator permission"
    };
}

/// O que fazer enquanto o sistema pede.
macro_rules! admin_prompt {
    () => {
        "Answer the Windows prompt for administrator permission."
    };
}

macro_rules! helper_kind {
    () => {
        "the Windows service"
    };
}

/// No help de `helper`: o que `install` e `uninstall` pedem à pessoa.
macro_rules! helper_admin_help {
    () => {
        "`install` and `uninstall` open the administrator permission prompt, or run directly in an elevated \
         terminal; a refused prompt, or nobody there to answer it, exits 1 with ELEVATION_DENIED and changes \
         nothing."
    };
}

/// No help de `helper install`: a conferência que só este sistema faz.
macro_rules! helper_install_check {
    () => {
        ""
    };
}

/// No help de `skill`: como a skill chega à pasta de cada agente, no imperativo e na terceira pessoa.
macro_rules! share_skill {
    () => {
        "copy"
    };
}

macro_rules! shares_skill {
    () => {
        "copies it to"
    };
}

/// No help de `set-password`: o exemplo no shell do sistema, com o que o Windows PowerShell pede.
macro_rules! password_example {
    () => {
        "In Windows PowerShell run `$OutputEncoding = [Text.UTF8Encoding]::new($false)` first, or accented characters \
         are lost.\n\nExample: $env:PASSWORD | vpnconnect profile set-password Corp --password-stdin"
    };
}

/// No help de `profile import`: onde o OpenVPN Connect, que é outro app, guarda os arquivos dele.
macro_rules! openvpn_connect_profiles {
    () => {
        "%APPDATA%\\OpenVPN Connect\\profiles"
    };
}

pub(crate) use {
    admin, admin_prompt, helper_admin_help, helper_install_check, helper_kind, openvpn_connect_profiles, password_example, share_skill, shares_skill,
    the_vault, this_computer, tray, vault,
};

/// Quem o Helper atende, no help: a mesma regra do erro de quem é recusado.
pub fn helper_access() -> String {
    format!("Access to the Helper is restricted: {}.", crate::helper_client::system::WHO_CAN_USE)
}
