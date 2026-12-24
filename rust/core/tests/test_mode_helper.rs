//! No modo de teste o instalador do sistema não é alcançável: nada roda como administrador.
//! Um teste só, num processo só dele, porque mexe nas variáveis de ambiente. O nome do arquivo não fala em
//! "installer": o Windows pede administrador para rodar um executável com esse nome.
// No release o test home é ignorado, e o instalador seria o de verdade.
#![cfg(debug_assertions)]

use vpnconnect_core::helper_installer::{self, AdminError, Installer};
use vpnconnect_fake_helper::host;

#[test]
fn in_test_mode_nothing_reaches_the_system_installer() {
    let home = std::env::temp_dir().join(format!("vpni-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    // Se uma trava falhar, quem roda é este pedido de mentira, e não o do sistema.
    let asked = host::fake_admin_prompt(&home);
    std::env::set_var("PATH", &home);
    std::env::set_var("VPNCONNECT_TEST_HOME", &home);

    for refused in [helper_installer::install(), helper_installer::uninstall()] {
        assert!(refused.unwrap_err().to_string().contains("test mode"));
    }

    // Com ou sem um Helper instalado nesta máquina, o estado é o do diretório de teste.
    let installer = Installer::current();
    assert!(!(installer.status)().installed);
    (installer.install)().unwrap();
    assert!((installer.status)().installed && helper_installer::check_status().installed);
    (installer.uninstall)().unwrap();
    assert!(!(installer.status)().installed);

    std::fs::write(home.join("helper-answer"), "cancel").unwrap();
    assert_eq!((installer.install)().unwrap_err().to_string(), "Installation cancelled by user");
    std::fs::write(home.join("helper-answer"), "denied").unwrap();
    assert!(matches!((installer.install)().unwrap_err(), AdminError::ElevationDenied(_)));
    std::fs::write(home.join("helper-answer"), "boom").unwrap();
    assert_eq!((installer.uninstall)().unwrap_err().to_string(), "boom");
    assert!(!(installer.status)().installed);

    assert!(!asked.exists(), "the administrator prompt ran");
    std::fs::remove_dir_all(&home).unwrap();
}
