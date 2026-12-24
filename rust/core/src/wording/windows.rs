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

pub(crate) use {admin, admin_prompt, helper_admin_help, helper_install_check, helper_kind, the_vault, this_computer, tray, vault};

/// Quem o Helper atende, no help: a mesma regra do erro de quem é recusado.
pub fn helper_access() -> String {
    format!("Access to the Helper is restricted: {}.", crate::helper_client::system::WHO_CAN_USE)
}
