import Foundation
import VPNConnectCore

// Como em todo executável Rust: escrever num pipe ou socket fechado vira erro, e não a morte do processo.
signal(SIGPIPE, SIG_IGN)

// A CLI sai antes de existir uma aplicação (ADR 0003).
if wantsCli() {
    runCli()
}
// Chamado pelo symlink do PATH, o macOS não acha o bundle, e sem ele não há notificação, versão nem ícone. O
// execv recomeça o mesmo processo pelo caminho real, e lá os dois caminhos são iguais: não há segunda vez.
if Bundle.main.bundleIdentifier == nil, let called = Bundle.main.executablePath,
   let real = realpath(called, nil), strcmp(called, real) != 0 {
    execv(real, CommandLine.unsafeArgv)
}
Notifications.shared.start()
// Quem cria a aplicação escolhe a classe dela.
_ = Application.shared
VPNConnectApp.main()
