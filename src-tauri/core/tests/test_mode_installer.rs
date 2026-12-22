//! No modo de teste o instalador do sistema não é alcançável: nada roda como administrador.
//! Um teste só, num processo só dele, porque mexe nas variáveis de ambiente.
// No release o test home é ignorado, e o instalador seria o de verdade.
#![cfg(debug_assertions)]

use std::os::unix::fs::PermissionsExt;

use vpnconnect_core::helper_installer::{self, Installer};

#[test]
fn in_test_mode_nothing_reaches_the_system_installer() {
    let home = std::env::temp_dir().join(format!("vpni-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    // Se uma trava falhar, quem roda é este `osascript` de mentira, e não o do sistema.
    let ran = home.join("osascript-ran");
    let shim = home.join("osascript");
    std::fs::write(&shim, format!("#!/bin/sh\ntouch '{}'\nexit 1\n", ran.display())).unwrap();
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::env::set_var("PATH", &home);
    std::env::set_var("VPNCONNECT_TEST_HOME", &home);

    for refused in [helper_installer::install(), helper_installer::uninstall()] {
        assert!(refused.unwrap_err().to_string().contains("test mode"));
    }

    // Com ou sem um Helper em /Library nesta máquina, o estado é o do diretório de teste.
    let installer = Installer::current();
    assert!(!(installer.status)().installed);
    (installer.install)().unwrap();
    assert!((installer.status)().installed && helper_installer::check_status().installed);
    (installer.uninstall)().unwrap();
    assert!(!(installer.status)().installed);

    std::fs::write(home.join("helper-answer"), "cancel").unwrap();
    assert_eq!((installer.install)().unwrap_err().to_string(), "Installation cancelled by user");
    std::fs::write(home.join("helper-answer"), "boom").unwrap();
    assert_eq!((installer.uninstall)().unwrap_err().to_string(), "boom");
    assert!(!(installer.status)().installed);

    assert!(!ran.exists(), "osascript ran");
    std::fs::remove_dir_all(&home).unwrap();
}
