use super::*;
use crate::facade::log_buffer::MAX_LINES;
use crate::plain_text::MAX_CHARS;

/// A janela com o canal de eventos já aberto, para o que o Helper falso mandar chegar.
fn watching() -> (Shell, FakeHelper) {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    (shell, helper)
}

fn say(helper: &FakeHelper, line: &str) {
    helper.broadcast(event(json!({"event": "log", "line": line})));
}

/// Um estado depois das linhas, no mesmo canal: quando ele aparece, a fachada já as leu.
fn all_read(shell: &Shell, helper: &FakeHelper) {
    helper.emit(resuming("alpha"));
    shell.until_title("Reconnecting…");
}

/// Os números da página e as linhas como se mostram.
fn read(shell: &Shell, after: u64) -> (u64, u64, Vec<String>) {
    let page = shell.facade.log_since(after);
    (page.first, page.next, page.lines.into_iter().map(|l| l.stamp + &l.text).collect())
}

#[test]
fn the_log_keeps_the_lines_of_the_helper_in_order_with_the_time_they_arrived() {
    let (shell, helper) = watching();
    assert_eq!(read(&shell, 0), (0, 0, vec![]));
    let page = shell.facade.log_since(0);
    assert_eq!((page.empty, page.count.as_str()), (true, ""));

    say(&helper, "connecting to alpha.example:443");
    shell.log_changed();
    assert_eq!(read(&shell, 0), (0, 1, vec!["14:32:00  connecting to alpha.example:443".into()]));
    assert_eq!(shell.facade.log_since(0).count, "1 line");
    shell.set_time("14:33");
    say(&helper, "waiting for push approval");
    shell.log_changed();
    // Quem já leu recebe só o que falta.
    assert_eq!(read(&shell, 1), (0, 2, vec!["14:33:00  waiting for push approval".into()]));
    // Vazio é o log, não a página, e a contagem também é a dele.
    let page = shell.facade.log_since(2);
    assert_eq!((page.empty, page.lines.len(), page.count.as_str()), (false, 0, "2 lines"));
    // Copiado, o log leva também a data e o fuso.
    let [first, second] = ["14:32", "14:33"].map(|time| local(time).to_rfc3339());
    assert_eq!(shell.facade.log_text(), format!("[{first}] connecting to alpha.example:443\n[{second}] waiting for push approval"));

    let texts = log_texts();
    assert_eq!(
        [texts.title, texts.follow, texts.copy, texts.clear, texts.empty],
        ["Log", "Scroll to newest", "Copy", "Clear", "No log lines yet"]
    );
}

#[test]
fn a_burst_asks_to_be_read_once_and_redraws_nothing_else() {
    let (shell, helper) = watching();
    shell.facade.log_since(0);
    for n in 0..3 {
        say(&helper, &format!("line {n}"));
    }
    helper.emit(resuming("alpha"));
    // O primeiro snapshot depois das linhas é o do estado.
    assert_eq!(header(&shell.next()).title, "Reconnecting…");
    assert_eq!(shell.logs.try_iter().count(), 1);

    assert_eq!(read(&shell, 0).1, 3);
    say(&helper, "line 3");
    shell.log_changed();
}

#[test]
fn past_the_limit_the_oldest_lines_leave_and_the_numbers_go_on() {
    let (shell, helper) = watching();
    let sent = MAX_LINES + 10;
    for n in 0..sent {
        say(&helper, &format!("line {n}"));
    }
    all_read(&shell, &helper);

    let page = shell.facade.log_since(0);
    assert_eq!((page.first, page.next, page.lines.len()), (10, sent as u64, MAX_LINES));
    assert_eq!((page.lines[0].text.as_str(), page.lines[MAX_LINES - 1].text.clone()), ("line 10", format!("line {}", sent - 1)));
    assert_eq!(page.count, format!("{MAX_LINES} lines"));
    // Quem leu antes de o limite levar linhas sabe pelo `first` quantas apagar.
    let tail = shell.facade.log_since(page.next - 2);
    assert_eq!((tail.first, tail.lines.len()), (10, 2));
    // Um número adiante do fim não traz nada.
    assert_eq!(shell.facade.log_since(page.next + 5).lines, vec![]);
}

#[test]
fn clear_empties_the_log_and_the_numbers_go_on() {
    let (shell, helper) = watching();
    say(&helper, "one");
    say(&helper, "two");
    all_read(&shell, &helper);
    assert_eq!(read(&shell, 0).1, 2);
    shell.logs.try_iter().for_each(drop);

    shell.facade.clear_log();
    shell.log_changed();
    assert_eq!(read(&shell, 2), (2, 2, vec![]));
    assert!(shell.facade.log_since(2).empty);
    assert_eq!(shell.facade.log_text(), "");
    // Como a linha, o Clear não redesenha o resto: o próximo snapshot é o do estado.
    helper.emit(connected("alpha"));
    assert_eq!(header(&shell.next()).title, "Connected");

    say(&helper, "three");
    shell.log_changed();
    // A janela que abre depois lê do zero e não traz o que o Clear levou.
    assert_eq!(read(&shell, 0), (2, 3, vec!["14:32:00  three".into()]));
}

#[test]
fn a_line_from_the_gateway_stays_one_plain_line_of_a_bounded_size() {
    let (shell, helper) = watching();
    say(&helper, "Login failed:\r\nfake line\t\u{1b}[31m \u{202e}gpj.exe\u{2066}\u{2028}end [link](https://x.example)");
    say(&helper, &"é".repeat(20_000));
    all_read(&shell, &helper);

    let lines = shell.facade.log_since(0).lines;
    assert_eq!(lines[0].text, "Login failed:  fake line  [31m  gpj.exe  end [link](https://x.example)");
    assert_eq!(lines[1].text, format!("{}…", "é".repeat(MAX_CHARS)));
    assert_eq!(lines.len(), 2);
}

/// O Profile antigo com `extra_args` avisa a cada conexão pedida aqui, como na CLI: as flags não valem mais.
#[test]
fn connecting_a_profile_with_old_extra_args_says_in_the_log_they_are_ignored() {
    let old = VpnProfile { extra_args: vec!["--old".into()], ..browser("alpha") };
    let (shell, helper) = Shell::with_helper(&[old, browser("mike")], idle());
    shell.next();
    // A cor do aviso não é o único sinal dele.
    let ignored = "Warning: Ignoring extra_args of profile 'alpha': extra options no longer apply since 0.4.0";
    let notices = || shell.facade.log_since(0).lines.iter().filter(|l| l.warning && l.text == ignored).count();

    shell.connect("alpha");
    // O segundo clique, com o pedido em curso, não é outra conexão.
    shell.connect("alpha");
    helper.wait_for("connect");
    shell.log_changed();
    assert_eq!(notices(), 1);
    // O que o Helper conta não é aviso.
    say(&helper, "Warning: from the gateway");
    shell.log_changed();
    assert_eq!(shell.facade.log_since(0).lines.iter().filter(|l| l.warning).count(), 1);

    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    shell.facade.perform(Command::Disconnect);
    helper.wait_for("disconnect");
    helper.emit(idle());
    shell.until_title("Not connected");
    assert_eq!(notices(), 1);
    shell.connect("alpha");
    wait_for_requests(&helper, "connect", 2);
    shell.log_changed();
    assert_eq!(notices(), 2);
}

/// A Sessão que outro cliente abriu não foi pedida aqui: o aviso é de quem a pediu.
#[test]
fn a_profile_without_extra_args_or_a_session_from_elsewhere_adds_nothing_to_the_log() {
    let old = VpnProfile { extra_args: vec!["--old".into()], ..browser("alpha") };
    let (shell, helper) = Shell::with_helper(&[old, browser("mike")], idle());
    shell.next();
    shell.connect("mike");
    helper.wait_for("connect");
    helper.emit(connected("alpha"));
    shell.until("the other session", |s| s.menu.icon == MenuIcon::Connected);
    assert!(shell.facade.log_since(0).empty);
}
