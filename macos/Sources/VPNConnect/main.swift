import Darwin
import VPNConnectCore

// Como em todo executável Rust: escrever num pipe ou socket fechado vira erro, e não a morte do processo.
signal(SIGPIPE, SIG_IGN)

// A CLI sai antes de existir uma aplicação (ADR 0003).
if wantsCli() {
    runCli()
}
Notifications.shared.start()
// Quem cria a aplicação escolhe a classe dela.
_ = Application.shared
VPNConnectApp.main()
