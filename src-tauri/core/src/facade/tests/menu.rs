//! O menu da barra de menus, e o que a janela mostra ao abrir a partir dele.

use super::settings::{missing, open_on, outdated, until_helper, Mac};
use super::*;
use crate::models::FULL_TUNNEL_NOTICE;

/// A linha de estado, o tom do ícone, os Profiles marcados e se o Disconnect vale.
fn menu(s: &Snapshot) -> (&str, MenuIcon, Vec<&str>, bool) {
    let marked = s.menu.profiles.iter().filter(|p| p.checked).map(|p| p.id.as_str()).collect();
    (s.menu.state.as_str(), s.menu.icon, marked, s.menu.disconnect.enabled)
}

/// O comando do item deste Profile, como a casca o devolve ao clicar.
fn click(shell: &Shell, id: &str) {
    let shown = shell.shown.borrow().clone().expect("nothing shown yet");
    let item = shown.menu.profiles.iter().find(|p| p.id == id && p.enabled);
    shell.facade.perform(item.unwrap_or_else(|| panic!("no enabled {id}")).command.clone());
}

#[test]
fn the_menu_without_a_session_lists_the_profiles_and_the_actions() {
    let shell = Shell::open(&[browser("alpha"), browser("mike")]);
    let s = shell.next();
    assert_eq!(menu(&s), ("Not connected", MenuIcon::Off, vec![], false));
    assert_eq!(s.menu.spoken_label, "VPN Connect, Not connected");
    let items: Vec<_> = s.menu.profiles.iter().map(|p| (p.label.as_str(), p.enabled)).collect();
    assert_eq!((s.menu.profiles_title.as_str(), items, &s.menu.empty), ("Profiles", vec![("alpha (SAML)", true), ("mike (SAML)", true)], &None));
    assert_eq!((s.menu.disconnect.label.as_str(), s.menu.disconnect.command.clone()), ("Disconnect", Command::Disconnect));
    assert_eq!([&s.menu.open, &s.menu.settings, &s.menu.quit], ["Open VPN Connect", "Settings…", "Quit VPN Connect"]);
}

/// Como na GUI anterior: navegador é SAML nos dois Engines, e a senha, com ou sem OTP, é Pass.
#[test]
fn the_menu_says_how_each_profile_signs_in() {
    let shell = Shell::open(&[
        browser("alpha"),
        profile("mike"),
        VpnProfile { otp_required: true, ..profile("romeo") },
        VpnProfile { engine: Engine::Checkpoint, ..browser("zulu") },
    ]);
    let labels: Vec<_> = shell.next().menu.profiles.into_iter().map(|p| p.label).collect();
    assert_eq!(labels, ["alpha (SAML)", "mike (Pass)", "romeo (Pass)", "zulu (SAML)"]);
}

#[test]
fn the_menu_says_each_state_in_words_and_marks_the_owner() {
    let full = json!({"state": "connected", "profile_id": "alpha", "ip": "10.0.0.2", "since": "2026-03-04T08:00:00Z", "full_tunnel": true});
    let cases = [
        (connecting("alpha"), "Connecting to alpha…", MenuIcon::Busy),
        (waiting_saml("alpha", "https://idp.example"), "Waiting for sign-in to alpha…", MenuIcon::Busy),
        (waiting_push("alpha"), "Waiting for approval on your phone…", MenuIcon::Busy),
        (waiting_otp("alpha", "Code"), "Waiting for a code for alpha…", MenuIcon::Busy),
        (connected("alpha"), "Connected to alpha", MenuIcon::Connected),
        (full, "Connected to alpha (full tunnel)", MenuIcon::FullTunnel),
        (resuming("alpha"), "Reconnecting to alpha…", MenuIcon::Busy),
        (connected("gone"), "Connected to another Profile", MenuIcon::Connected),
    ];
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], idle());
    shell.next();
    helper.wait_for("status");
    for (state, line, tone) in cases {
        let marked = if state["profile_id"] == "alpha" { vec!["alpha"] } else { vec![] };
        helper.emit(state);
        let s = shell.until(line, |s| s.menu.state == line);
        assert_eq!(menu(&s), (line, tone, marked, true));
    }
}

/// Na barra de menus, o ícone próprio e o rótulo do leitor de tela dizem o full tunnel com o menu fechado.
#[test]
fn the_icon_says_the_full_tunnel_while_the_traffic_goes_through_it() {
    let mut full = connected("alpha");
    full["full_tunnel"] = json!(true);
    let icon = |s: &Snapshot| (s.menu.icon, s.menu.spoken_label.clone());
    let (shell, helper) = with_otp_profile(full);
    let s = shell.until_title("Connected");
    assert_eq!(icon(&s), (MenuIcon::FullTunnel, "VPN Connect, Connected to alpha (full tunnel)".into()));
    // Enquanto a troca espera o OTP, a Sessão segue no ar e o tráfego, na VPN.
    click(&shell, "mike");
    let s = shell.until("the request", |s| s.request.is_some());
    assert_eq!(icon(&s), (MenuIcon::FullTunnel, "VPN Connect, full tunnel, Connecting to mike…".into()));
    // Na Reconexão automática a rede está desfeita.
    helper.emit(resuming("alpha"));
    assert_eq!(shell.until_title("Reconnecting…").menu.icon, MenuIcon::Busy);
    helper.emit(connected("alpha"));
    let s = shell.until_title("Connected");
    assert!(!s.menu.spoken_label.contains("full tunnel"), "{}", s.menu.spoken_label);
}

/// Sem full tunnel, uma troca à espera é o que o ícone mostra.
#[test]
fn the_icon_is_busy_while_a_switch_waits_on_a_split_tunnel_session() {
    let (shell, _helper) = with_otp_profile(connected("alpha"));
    assert_eq!(shell.until_title("Connected").menu.icon, MenuIcon::Connected);
    click(&shell, "mike");
    assert_eq!(shell.until("the request", |s| s.request.is_some()).menu.icon, MenuIcon::Busy);
}

/// O rótulo sai do estado, e não da linha: um nome que termina como ela não o confunde.
#[test]
fn a_profile_named_like_the_full_tunnel_line_does_not_hide_the_full_tunnel() {
    let mut full = connected("alpha");
    full["full_tunnel"] = json!(true);
    let dir = home(&[VpnProfile { name: "Office (full tunnel)".into(), ..browser("alpha") }]);
    let _helper = FakeHelper::start(&dir.join("helper.sock"), full, |r| match r["cmd"].as_str() {
        Some("disconnect") => vec![refusal("Not now")],
        _ => vec![current_state()],
    });
    let shell = Shell::open_in(dir);
    let s = shell.until_title("Connected");
    assert_eq!(s.menu.spoken_label, "VPN Connect, Connected to Office (full tunnel) (full tunnel)");
    shell.press("Disconnect");
    let s = shell.until("the refusal", |s| s.menu.state.starts_with("Couldn’t disconnect"));
    assert_eq!(s.menu.spoken_label, "VPN Connect, full tunnel, Couldn’t disconnect Office (full tunnel)");
}

#[test]
fn the_menu_keeps_how_the_last_session_ended_without_a_mark() {
    for (cause, line) in [("tunnel-dropped", "The tunnel to alpha dropped · 14:32"), ("expired", "The session with alpha expired · 14:32")] {
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
        shell.until_title("Connected");
        helper.emit(lost(cause));
        let s = shell.until_title("Not connected");
        assert_eq!(menu(&s), (line, MenuIcon::Off, vec![], false));
    }
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connecting("alpha"));
    shell.until_title("Connecting…");
    helper.emit(failed("Wrong password"));
    assert_eq!(menu(&shell.until_title("Couldn’t connect")), ("Couldn’t connect to alpha", MenuIcon::Off, vec![], false));

    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    helper.emit(json!({"state": "disconnected", "reason": "Something else"}));
    assert_eq!(menu(&shell.until_title("Not connected")), ("The session with alpha ended", MenuIcon::Off, vec![], false));
}

#[test]
fn the_menu_says_the_ip_only_while_the_session_is_up() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    assert_eq!(shell.until_title("Connected").menu.details, ["IP address: 10.0.0.2"]);
    helper.emit(resuming("alpha"));
    assert_eq!(shell.until_title("Reconnecting…").menu.details, [""; 0]);
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    helper.emit(idle());
    assert_eq!(shell.until_title("Not connected").menu.details, [""; 0]);
}

/// Com a Sessão no ar, uma recusa ou uma troca à espera não escondem o IP nem o full tunnel.
#[test]
fn the_menu_keeps_the_ip_and_the_full_tunnel_while_the_session_is_up() {
    let mut full = connected("alpha");
    full["full_tunnel"] = json!(true);
    let (shell, _helper) = with_otp_profile(full.clone());
    assert_eq!(shell.until_title("Connected").menu.details, ["IP address: 10.0.0.2"]);
    click(&shell, "mike");
    let s = shell.until("the request", |s| s.request.is_some());
    assert_eq!(s.menu.details, ["IP address: 10.0.0.2", FULL_TUNNEL_NOTICE]);

    let dir = home(&[browser("alpha")]);
    let _helper = FakeHelper::start(&dir.join("helper.sock"), full, |r| match r["cmd"].as_str() {
        Some("disconnect") => vec![refusal("Not now")],
        _ => vec![current_state()],
    });
    let shell = Shell::open_in(dir);
    shell.until_title("Connected");
    shell.press("Disconnect");
    let s = shell.until("the refusal", |s| s.menu.state == "Couldn’t disconnect alpha");
    assert_eq!(s.menu.details, ["Not now", "IP address: 10.0.0.2", FULL_TUNNEL_NOTICE]);
}

/// A falha que já existia quando o app abriu não é de Profile nenhum, e o menu a diz mesmo assim.
#[test]
fn the_menu_says_a_failure_from_before_the_app_opened_until_the_next_attempt() {
    let (shell, helper) = with_otp_profile(failed("Tunnel setup failed"));
    let s = shell.until("the reason", |s| !s.menu.details.is_empty());
    assert_eq!((s.menu.state.as_str(), s.menu.details.clone()), ("Not connected", vec!["Tunnel setup failed".to_string()]));
    assert_eq!(header(&s).subtitle, "Ready to connect.");

    // Desistir no OTP não o traz de volta, nem o canal que reabre e repete o estado.
    click(&shell, "mike");
    let s = shell.until("the request", |s| s.request.is_some());
    shell.facade.cancel_request(s.request.unwrap().id);
    assert_eq!(shell.until("no request", |s| s.request.is_none()).menu.details, [""; 0]);
    write(&shell.dir, &[browser("alpha")]);
    helper.drop_connections();
    assert_eq!(shell.until("the reread", |s| s.profiles.len() == 1).menu.details, [""; 0]);
}

#[test]
fn the_menu_says_why_a_connection_failed_on_one_short_line() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connecting("alpha"));
    shell.until_title("Connecting…");
    helper.emit(failed("Wrong password"));
    assert_eq!(shell.until_title("Couldn’t connect").menu.details, ["Wrong password"]);

    // Longo e em várias linhas, o motivo do gateway vai encurtado; o painel o guarda inteiro.
    let long = "The gateway refused the sign-in:\r\n\taccount locked after too many attempts.\nContact the help desk at extension 4711.";
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connecting("alpha"));
    shell.until_title("Connecting…");
    helper.emit(failed(long));
    let s = shell.until_title("Couldn’t connect");
    assert_eq!(s.menu.details, ["The gateway refused the sign-in: account… at extension 4711."]);
    assert_eq!(header(&s).subtitle, long);
}

#[test]
fn the_menu_carries_the_reason_the_panel_shows_for_how_a_session_ended() {
    // A queda sem Reconexão automática também diz o que o Helper informou.
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    helper.emit(json!({"state": "disconnected", "reason": "Tunnel dropped: write timed out", "cause": "tunnel-dropped"}));
    assert_eq!(shell.until_title("Not connected").menu.details, ["Write timed out"]);

    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    helper.emit(resuming("alpha"));
    shell.until_title("Reconnecting…");
    helper.emit(json!({"state": "disconnected", "reason": "Could not reconnect: no route", "cause": "tunnel-dropped"}));
    assert_eq!(shell.until_title("Not connected").menu.details, ["Could not reconnect: no route"]);

    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    helper.emit(json!({"state": "disconnected", "reason": "Something else"}));
    assert_eq!(shell.until_title("Not connected").menu.details, ["Something else"]);

    let (shell, _helper) = with_refusing_helper(&[browser("alpha"), browser("mike")], "alpha");
    shell.until_title("Connected");
    click(&shell, "mike");
    let s = shell.until("the refusal", |s| s.menu.state == "Couldn’t disconnect alpha");
    assert_eq!(s.menu.details, ["Not now", "IP address: 10.0.0.2"]);
}

#[test]
fn a_click_in_the_menu_connects_switches_and_does_nothing_on_the_owner() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], idle());
    shell.next();
    click(&shell, "alpha");
    helper.wait_for("connect");
    helper.emit(connected("alpha"));
    shell.until("the session", |s| s.menu.icon == MenuIcon::Connected);

    // No dono, nada: a resposta é o mesmo snapshot, e os pedidos saem em ordem.
    let before = shell.shown.borrow().clone();
    click(&shell, "alpha");
    assert_eq!(Some(shell.next()), before);

    click(&shell, "mike");
    helper.wait_for("disconnect");
    let s = shell.reached("the switch", |s| s.menu.state == "Connecting to mike…");
    // A Sessão ainda é do alpha.
    assert_eq!((menu(&s).1, menu(&s).2), (MenuIcon::Busy, vec!["alpha"]));
    helper.emit(idle());
    wait_for_requests(&helper, "connect", 2);
    assert_eq!((asked(&helper), connects(&helper)), (vec!["connect".into(), "disconnect".into(), "connect".to_string()], vec!["alpha".into(), "mike".to_string()]));
    helper.emit(connected("mike"));
    let s = shell.until("the new session", |s| s.menu.icon == MenuIcon::Connected);
    assert_eq!(menu(&s), ("Connected to mike", MenuIcon::Connected, vec!["mike"], true));
}

#[test]
fn a_click_on_a_profile_with_otp_brings_the_window_and_disconnect_gives_up_on_it() {
    let (shell, helper) = with_otp_profile(connected("alpha"));
    shell.until_title("Connected");
    click(&shell, "mike");
    let s = shell.until("the request", |s| s.request.is_some());
    assert_eq!((shell.raised(), menu(&s)), (1, ("Connecting to mike…", MenuIcon::Busy, vec!["alpha"], true)));
    assert!(sent(&helper).is_empty(), "{:?}", sent(&helper));

    // A janela abre no Profile do pedido, e não no que estava selecionado.
    assert_eq!(s.selected_id.as_deref(), Some("alpha"));
    shell.facade.window_opened();
    assert_eq!(shell.next().selected_id.as_deref(), Some("mike"));

    shell.facade.perform(s.menu.disconnect.command);
    let s = shell.next();
    assert_eq!((s.request.is_none(), menu(&s)), (true, ("Disconnecting from alpha…", MenuIcon::Busy, vec!["alpha"], false)));
}

#[test]
fn disconnect_in_the_menu_during_a_switch_gives_up_on_the_target_without_asking_twice() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    shell.until_title("Connected");
    click(&shell, "mike");
    helper.wait_for("disconnect");
    let s = shell.reached("the switch", |s| status(s, "alpha") == Some(("Disconnecting…", Tone::Busy)));
    assert_eq!(menu(&s), ("Connecting to mike…", MenuIcon::Busy, vec!["alpha"], true));
    shell.facade.perform(s.menu.disconnect.command);
    assert_eq!(menu(&shell.next()), ("Disconnecting from alpha…", MenuIcon::Busy, vec!["alpha"], false));
    helper.emit(idle());
    shell.until("the end", |s| s.menu.icon == MenuIcon::Off);
    // Os pedidos saem em ordem: um segundo disconnect viria antes deste connect.
    click(&shell, "mike");
    helper.wait_for("connect");
    assert_eq!(asked(&helper), ["disconnect", "connect"]);
}

#[test]
fn disconnect_in_the_menu_is_off_while_the_session_is_already_ending() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    shell.facade.perform(Command::Disconnect);
    let s = shell.until_title("Disconnecting…");
    assert_eq!(menu(&s), ("Disconnecting from alpha…", MenuIcon::Busy, vec!["alpha"], false));
    helper.emit(idle());
    assert_eq!(menu(&shell.until_title("Not connected")), ("Not connected", MenuIcon::Off, vec![], false));
}

#[test]
fn a_refused_disconnect_is_said_in_the_menu_and_the_session_stays_marked() {
    let (shell, _helper) = with_refusing_helper(&[browser("alpha"), browser("mike")], "alpha");
    shell.until_title("Connected");
    click(&shell, "mike");
    let s = shell.until("the refusal", |s| s.menu.state == "Couldn’t disconnect alpha");
    assert_eq!(menu(&s), ("Couldn’t disconnect alpha", MenuIcon::Connected, vec!["alpha"], true));
    // A janela abre na Sessão que continua; o motivo está no painel de quem o pediu.
    select(&shell, "mike");
    shell.facade.window_opened();
    assert_eq!(shell.next().selected_id.as_deref(), Some("alpha"));
    let s = select(&shell, "mike");
    assert!(header(&s).subtitle.starts_with("Couldn’t disconnect alpha: Not now"), "{}", header(&s).subtitle);
}

#[test]
fn a_refused_disconnect_is_forgotten_when_that_session_ends() {
    let ends = [(lost("tunnel-dropped"), "The tunnel to alpha dropped · 14:32"), (idle(), "Not connected")];
    for (end, line) in ends {
        let (shell, helper) = with_refusing_helper(&[browser("alpha"), browser("mike")], "alpha");
        shell.until_title("Connected");
        select(&shell, "mike");
        click(&shell, "mike");
        shell.until("the refusal", |s| s.menu.state == "Couldn’t disconnect alpha");
        helper.emit(end);
        let s = shell.until("the end", |s| s.menu.icon == MenuIcon::Off);
        assert_eq!((menu(&s), header(&s).subtitle.as_str()), ((line, MenuIcon::Off, vec![], false), "Ready to connect."));
    }
}

#[test]
fn a_refusal_that_arrives_after_another_session_began_is_not_said() {
    let dir = home(&[browser("alpha"), browser("mike"), browser("zulu")]);
    let (release, held) = mpsc::channel::<()>();
    let held = Mutex::new(held);
    let helper = FakeHelper::start(&dir.join("helper.sock"), connected("alpha"), move |r| match r["cmd"].as_str() {
        Some("disconnect") => {
            let _ = held.lock().unwrap().recv();
            vec![refusal("Not now")]
        }
        _ => vec![current_state()],
    });
    let shell = Shell::open_in(dir);
    shell.until_title("Connected");
    click(&shell, "mike");
    helper.wait_for("disconnect");
    helper.emit(connected("zulu"));
    shell.until("the switch given up", |s| s.menu.state == "Disconnecting from alpha…");
    release.send(()).unwrap();
    let s = shell.until("the other session", |s| s.menu.state != "Disconnecting from alpha…");
    assert_eq!(menu(&s), ("Connected to zulu", MenuIcon::Connected, vec!["zulu"], true));
}

#[test]
fn a_failed_login_or_a_dropped_session_does_not_take_the_selection_when_the_window_opens() {
    for (state, end) in [(connecting("alpha"), failed("Wrong password")), (connected("alpha"), lost("expired"))] {
        let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], state);
        shell.until("the session", |s| s.menu.icon != MenuIcon::Off);
        helper.emit(end);
        shell.until("the end", |s| s.menu.icon == MenuIcon::Off);
        select(&shell, "mike");
        shell.facade.window_opened();
        assert_eq!(shell.next().selected_id.as_deref(), Some("mike"));
    }
}

#[test]
fn without_a_usable_helper_the_profiles_are_off_and_the_line_says_why() {
    let (shell, mac) = open_on(home(&[browser("alpha")]), missing());
    let s = shell.shown.borrow().clone().unwrap();
    assert_eq!((menu(&s), s.menu.profiles[0].enabled), (("The Helper isn’t installed", MenuIcon::Off, vec![], false), false));
    assert_eq!(s.menu.details, [""; 0]);
    shell.facade.perform(Command::InstallHelper);
    assert_eq!(shell.next().menu.state, "Installing the Helper…");
    mac.answer(Ok(()), super::settings::running());
    let s = until_helper(&shell, "Running");
    assert_eq!((s.menu.state.as_str(), s.menu.profiles[0].enabled), ("Not connected", true));
}

#[test]
fn a_session_on_an_outdated_helper_is_what_the_line_says() {
    let dir = home(&[browser("alpha")]);
    let _helper = FakeHelper::with_state(&dir.join("helper.sock"), connected("alpha"));
    let (_mac, installer): (Mac, _) = Mac::new(outdated());
    let keychain = file_keychain(&dir);
    let shell = Shell::open_with(dir, keychain, installer);
    let s = shell.until("both", |s| s.menu.icon == MenuIcon::Connected && s.helper_notice.is_none() && !s.menu.profiles[0].enabled);
    assert_eq!(menu(&s), ("Connected to alpha", MenuIcon::Connected, vec!["alpha"], true));
}

#[test]
fn a_menu_without_profiles_says_so() {
    let shell = Shell::open(&[]);
    let s = shell.next();
    assert_eq!((s.menu.profiles.len(), s.menu.empty.as_deref()), (0, Some("No Profiles yet")));
    std::fs::write(shell.dir.join("profiles.json"), "{").unwrap();
    shell.facade.reload();
    assert_eq!(shell.next().menu.empty.as_deref(), Some("Couldn’t read your Profiles"));
}

#[test]
fn a_long_name_is_cut_in_the_middle_to_fit_the_menu() {
    let long = VpnProfile { name: "Northwind Traders International, customer support access, São Paulo".into(), ..browser("alpha") };
    let (shell, _helper) = Shell::with_helper(&[long], connected("alpha"));
    let s = shell.until_title("Connected");
    assert_eq!(s.menu.profiles[0].label, "Northwind Traders Internat…ss, São Paulo (SAML)");
    assert_eq!(s.menu.state, "Connected to Northwind Traders Internat…ss, São Paulo");
}

#[test]
fn the_window_opens_on_the_owner_and_without_one_keeps_the_selection() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike"), browser("zulu")], idle());
    shell.next();
    select(&shell, "zulu");
    shell.facade.window_opened();
    assert_eq!(shell.next().selected_id.as_deref(), Some("zulu"));
    helper.wait_for("status");
    helper.emit(connected("mike"));
    shell.until("the session", |s| status(s, "mike").is_some());
    shell.facade.window_opened();
    assert_eq!(shell.next().selected_id.as_deref(), Some("mike"));
}

#[test]
fn the_about_panel_credits_the_author_links_the_project_and_disclaims_the_vendors() {
    let texts = app_menu_texts();
    let credits = texts.credits;
    assert_eq!((texts.about.as_str(), credits.author.as_str()), ("About VPN Connect", "Created by Wallacy Santos Ferreira"));
    assert_eq!((credits.link.as_str(), credits.url.as_str()), ("View on GitHub", "https://github.com/walcew/vpnconnect"));
    assert_eq!(
        credits.disclaimer,
        "This project is not affiliated with Fortinet, FortiClient or Check Point. This is an independent open-source project. \
         All trademarks belong to their respective owners."
    );
}
