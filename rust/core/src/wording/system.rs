//! As expressões do macOS.

macro_rules! this_computer {
    () => {
        "this Mac"
    };
}

/// O cofre de senhas, pelo nome.
macro_rules! vault {
    () => {
        "Keychain"
    };
}

/// O cofre de senhas, no meio de uma frase.
macro_rules! the_vault {
    () => {
        "the Keychain"
    };
}

/// Onde o ícone do app fica.
macro_rules! tray {
    () => {
        "the menu bar"
    };
}

/// O que instalar ou remover o Helper pede.
macro_rules! admin {
    () => {
        "an administrator password"
    };
}

/// O que fazer enquanto o sistema pede.
macro_rules! admin_prompt {
    () => {
        "Type your administrator password in the system dialog."
    };
}

macro_rules! helper_kind {
    () => {
        "the root daemon"
    };
}

/// No help de `helper`: o que `install` e `uninstall` pedem à pessoa.
macro_rules! helper_admin_help {
    () => {
        "On macOS, `install` and `uninstall` open the administrator dialog: the password is typed there, never \
         in the terminal, and cancelling it exits 1 with HELPER_INSTALL_CANCELLED. On Windows they open the \
         administrator permission prompt, or run directly in an elevated terminal; a refused prompt, or nobody \
         there to answer it, exits 1 with ELEVATION_DENIED and changes nothing."
    };
}

/// No help de `helper install`: a conferência que só este sistema faz.
macro_rules! helper_install_check {
    () => {
        "On macOS a Helper other than the one the app was built with is refused, and the installed one stays. "
    };
}

/// No help de `skill`: como a skill chega à pasta de cada agente, no imperativo e na terceira pessoa.
macro_rules! share_skill {
    () => {
        "link"
    };
}

macro_rules! shares_skill {
    () => {
        "links it from"
    };
}

/// No help de `set-password`: o exemplo no shell do sistema.
macro_rules! password_example {
    () => {
        "Example: printf '%s' \"$PASSWORD\" | vpnconnect profile set-password Corp --password-stdin"
    };
}

/// No help de `profile import`: onde o OpenVPN Connect, que é outro app, guarda os arquivos dele.
macro_rules! openvpn_connect_profiles {
    () => {
        "~/Library/Application Support/OpenVPN Connect/profiles"
    };
}

pub(crate) use {
    admin, admin_prompt, helper_admin_help, helper_install_check, helper_kind, openvpn_connect_profiles, password_example, share_skill, shares_skill,
    the_vault, this_computer, tray, vault,
};

/// Quem o Helper atende, no help.
pub fn helper_access() -> String {
    "Only root and the user logged in at the console can talk to the Helper.".into()
}
