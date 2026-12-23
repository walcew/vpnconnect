//! O DNS do macOS, lido da saída do `scutil --dns`.

use std::process::Command;

/// Os endereços do resolver principal, como o sistema os lista; vazio se não deu para ler.
pub fn nameservers() -> Vec<String> {
    let output = match Command::new("scutil").args(["--dns"]).output() {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    parse(&String::from_utf8_lossy(&output.stdout))
}

/// Os `nameserver[…]` do primeiro bloco, que é o do resolver principal.
fn parse(stdout: &str) -> Vec<String> {
    let mut servers = Vec::new();
    let mut in_first_resolver = false;
    for line in stdout.lines().map(str::trim) {
        if line.starts_with("resolver #1") {
            in_first_resolver = true;
            continue;
        }
        if in_first_resolver && line.starts_with("resolver #") {
            break;
        }
        // "nameserver[0] : 1.1.1.1"
        if in_first_resolver && line.starts_with("nameserver[") {
            servers.extend(line.split(':').nth(1).map(|ip| ip.trim().to_string()));
        }
    }
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_primary_resolver_is_read() {
        let stdout = "DNS configuration\n\nresolver #1\n  search domain[0] : lan\n  nameserver[0] : 192.0.2.1\n  \
                      nameserver[1] : 192.0.2.2\n\nresolver #2\n  domain   : local\n  nameserver[0] : 192.0.2.3\n";
        assert_eq!(parse(stdout), ["192.0.2.1", "192.0.2.2"]);
    }
}
