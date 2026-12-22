use super::*;
use crate::facade::log_buffer::{MAX_CHARS, MAX_LINES};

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
    helper.emit(json!({"state": "connecting", "profile_id": "alpha", "resuming": true}));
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
    assert!(shell.facade.log_since(0).empty);

    say(&helper, "connecting to alpha.example:443");
    shell.log_changed();
    assert_eq!(read(&shell, 0), (0, 1, vec!["14:32:00  connecting to alpha.example:443".into()]));
    shell.set_time("14:33");
    say(&helper, "waiting for push approval");
    shell.log_changed();
    // Quem já leu recebe só o que falta.
    assert_eq!(read(&shell, 1), (0, 2, vec!["14:33:00  waiting for push approval".into()]));
    // Vazio é o log, não a página.
    let page = shell.facade.log_since(2);
    assert_eq!((page.empty, page.lines.len()), (false, 0));
    assert_eq!(shell.facade.log_text(), "14:32:00  connecting to alpha.example:443\n14:33:00  waiting for push approval");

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
    helper.emit(json!({"state": "connecting", "profile_id": "alpha", "resuming": true}));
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
