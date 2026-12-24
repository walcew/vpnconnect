//! A observação da rede no Windows, pelas notificações do sistema: as de rota, de endereço e de interface da IP
//! Helper API e a de retomada do repouso. O repouso não se deduz do relógio monotônico, que aqui anda durante ele.

use std::ffi::c_void;
use std::io;
use std::ptr;
use std::time::Duration;

use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    MibParameterNotification, NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::System::Power::{PowerRegisterSuspendResumeNotification, DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS};
use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTimePrecise;
use windows_sys::Win32::UI::WindowsAndMessaging::{DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC};

use crate::net::system::{is_route, luid_of, routes, DEFAULT};

/// O que uma notificação conta.
#[derive(Debug, PartialEq)]
enum Change {
    /// Uma rota default entrou, saiu ou mudou.
    DefaultRoute,
    /// A interface deste LUID mudou, ou ganhou ou perdeu um endereço. Sem o cabo, a rota default fica na tabela, e só
    /// a interface avisa.
    Interface(u64),
    Resumed,
}

pub async fn run(changed: impl Fn()) {
    let (tx, mut changes) = unbounded_channel();
    for refused in register(tx) {
        log::error!("{}", refused);
    }
    while let Some(change) = changes.recv().await {
        if matters(&change) {
            changed();
        }
    }
}

/// O tempo em que a máquina esteve acordada desde que ligou. Na forma precisa: a outra anda aos saltos de até 16 ms.
pub fn awake() -> Duration {
    let mut time = 0;
    // SAFETY: a chamada só escreve em `time`.
    unsafe { QueryUnbiasedInterruptTimePrecise(&mut time) };
    // Em unidades de 100 ns.
    Duration::from_micros(time / 10)
}

/// Uma interface só conta com uma rota default nela. O adaptador do túnel nunca tem uma, e assim o que o próprio
/// Helper faz na rede não passa por troca.
fn matters(change: &Change) -> bool {
    match change {
        Change::DefaultRoute | Change::Resumed => true,
        Change::Interface(luid) => match routes() {
            Ok(all) => all.iter().any(|r| is_route(r, DEFAULT) && luid_of(r) == *luid),
            Err(e) => {
                log::warn!("{}", e);
                true
            }
        },
    }
}

/// Pede as notificações, que valem até o processo acabar: o canal nunca é liberado, para uma atrasada ainda
/// ter onde escrever. Devolve as que o sistema recusou; as outras seguem.
fn register(changes: UnboundedSender<Change>) -> Vec<String> {
    let changes: *const UnboundedSender<Change> = Box::leak(Box::new(changes));
    let context: *const c_void = changes.cast();
    // A documentação não diz se o sistema copia os parâmetros: eles ficam, como o canal.
    let resume: *mut _ = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(on_power), Context: context.cast_mut() }));
    let (mut handle, mut power) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: as funções têm a assinatura que cada chamada pede, e `context` e `resume` vivem até o fim do processo.
    let codes = unsafe {
        [
            ("route", NotifyRouteChange2(AF_INET, Some(on_route), context, false, &mut handle)),
            ("address", NotifyUnicastIpAddressChange(AF_INET, Some(on_address), context, false, &mut handle)),
            ("interface", NotifyIpInterfaceChange(AF_INET, Some(on_interface), context, false, &mut handle)),
            ("resume", PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, resume.cast(), &mut power)),
        ]
    };
    codes
        .into_iter()
        .filter(|(_, code)| *code != 0)
        .map(|(what, code)| format!("{} watch disabled: {}", what, io::Error::from_raw_os_error(code as i32)))
        .collect()
}

/// SAFETY: `context` é o canal que `register` deixou para as notificações.
unsafe fn send(context: *const c_void, change: Change) {
    let _ = (*context.cast::<UnboundedSender<Change>>()).send(change);
}

unsafe extern "system" fn on_route(context: *const c_void, row: *const MIB_IPFORWARD_ROW2, _kind: MIB_NOTIFICATION_TYPE) {
    if is_route(&*row, DEFAULT) {
        send(context, Change::DefaultRoute);
    }
}

unsafe extern "system" fn on_address(context: *const c_void, row: *const MIB_UNICASTIPADDRESS_ROW, kind: MIB_NOTIFICATION_TYPE) {
    if kind != MibParameterNotification {
        send(context, Change::Interface((*row).InterfaceLuid.Value));
    }
}

unsafe extern "system" fn on_interface(context: *const c_void, row: *const MIB_IPINTERFACE_ROW, _kind: MIB_NOTIFICATION_TYPE) {
    send(context, Change::Interface((*row).InterfaceLuid.Value));
}

/// O Windows manda o PBT_APMRESUMEAUTOMATIC em toda retomada; o PBT_APMRESUMESUSPEND, só com alguém na máquina, e depois dele.
unsafe extern "system" fn on_power(context: *const c_void, event: u32, _setting: *const c_void) -> u32 {
    if event == PBT_APMRESUMEAUTOMATIC {
        log::info!("woke up");
        send(context, Change::Resumed);
    }
    0
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use windows_sys::Win32::UI::WindowsAndMessaging::{PBT_APMRESUMESUSPEND, PBT_APMSUSPEND};

    use super::*;
    use crate::net::Route;

    #[tokio::test]
    async fn windows_accepts_every_registration() {
        assert_eq!(register(unbounded_channel().0), [] as [String; 0]);
    }

    #[tokio::test]
    async fn waking_up_is_a_change_and_falling_asleep_is_not() {
        let (tx, mut changes) = unbounded_channel();
        // A ordem de um repouso que acaba com alguém na máquina.
        for event in [PBT_APMSUSPEND, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND] {
            unsafe { on_power((&raw const tx).cast(), event, ptr::null()) };
        }
        let change = changes.try_recv().unwrap();
        assert_eq!(change, Change::Resumed);
        assert!(matters(&change));
        assert!(changes.try_recv().is_err(), "one wake counted twice");
    }

    #[test]
    fn interface_without_a_default_route_does_not_matter() {
        let all = routes().unwrap();
        let loopback = all.iter().find(|r| is_route(r, Route { addr: Ipv4Addr::LOCALHOST, mask: Ipv4Addr::BROADCAST })).unwrap();
        assert!(!matters(&Change::Interface(luid_of(loopback))));
        let default = all.iter().find(|r| is_route(r, DEFAULT)).expect("this machine has no network");
        assert!(matters(&Change::Interface(luid_of(default))));
    }

    #[test]
    fn awake_clock_advances() {
        let start = awake();
        std::thread::sleep(Duration::from_millis(100));
        let passed = awake() - start;
        assert!(passed >= Duration::from_millis(80) && passed < Duration::from_secs(5), "{passed:?}");
    }
}
