//! A linha de comando. Nomes de comando e de opção em inglês e estáveis; help só em inglês.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use super::browser::BrowserCommand;
use crate::models::Engine;
use crate::wording::{
    helper_access, helper_admin_help, helper_install_check, helper_kind, openvpn_connect_profiles, password_example, share_skill, shares_skill,
    the_vault, this_computer,
};

#[derive(Parser)]
#[command(
    name = "vpnconnect",
    version,
    about = "Control the VPN Connect VPN session from the terminal",
    long_about = format!("Control the VPN Connect VPN session from the terminal.\n\n\
        The session lives in the Helper, so the app window and this CLI see and control the same \
        session. {}\n\n\
        Exit codes: 0 success; 1 refused by the Helper or the gateway, or the Helper install was \
        cancelled or failed; 255 CLI failure (bad argument, Helper unavailable); 130 interrupted \
        (Ctrl-C).", helper_access()),
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Print only JSON on stdout, in one line; errors go to stderr as {"error":{"code","message"}}
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Show the VPN session: state, IP, connected since, expiry, DNS and Profile
    #[command(long_about = concat!("Show the VPN session: state, IP, connected since, expiry, DNS servers and \
        suffixes, and the Profile. After a disconnect, shows the reason and the cause (tunnel-dropped, \
        expired, login-failed).\n\n\
        Full tunnel: when the session sends all of this machine's traffic through the VPN, the text says \
        so in a warning line and the JSON has \"full_tunnel\": true (false in a split session). The \
        organization behind the VPN can then see all of this traffic; only a human decides whether to \
        keep it or limit the Profile with `profile edit --route`.\n\n\
        Reconnecting: \"connecting\" with \"resuming\": true (text: a Reconnecting line) is the Helper \
        bringing a session that was up back by itself (see `settings set auto-reconnect`). It ends in \
        \"connected\" again, or \"disconnected\" with a reason: cause \"expired\" means the session needs a login \
        the Helper cannot do alone (browser, code, phone approval, or a refused password), \"tunnel-dropped\" that the \
        gateway could not be reached for 5 minutes or the tunnel kept dropping. An OpenVPN session that another connection \
        would not fix ends at once with \"tunnel-dropped\", and the reason says what to fix: the gateway compresses packets, its \
        compression setting does not match the .ovpn file, it may use another cipher, or it does not want this client back. \
        One whose gateway refuses the password when the keys are renewed ends at once with \"expired\". \
        \"Could not reconnect after 3 automatic logins\" means that the password went to an OpenVPN gateway three times \
        and the login failed each time: read the rest of the reason before you connect again, because the gateway may \
        be refusing it.\n\n\
        With --json, prints the Helper's state as-is (state, profile_id, resuming, ip, since, expires_at, \
        dns_servers, dns_suffixes, full_tunnel, url, prompt, hidden, reason, cause, cert_digest, login_options; only the fields of the \
        current state) plus \"profile\": {\"id\", \"name\"}, or null when no session is active. \"name\" is \
        null when the Profile no longer exists on ", this_computer!(), "."))]
    Status,
    /// Connect a Profile and wait until the session is up or has failed
    #[command(long_about = concat!("Connect a Profile and wait until the session is up (exit 0, prints the \
        status, same format as `status`) or has failed (exit 1 and the error code). The session \
        lives in the Helper: it stays up after this command returns or the terminal closes.\n\n\
        Runs the same checks as the app: the password comes from ", the_vault!(), " (no prompt, there is \
        no password flag), an OTP Profile needs --otp (else OTP_REQUIRED, with the text the .ovpn file asks for the code with), --otp on a Check Point \
        Profile, or on an OpenVPN one with \"otp_required\": false, is refused with INVALID_ARGUMENT, extra_args only print a warning, and the DNS fallback setting applies. Refused with SESSION_ACTIVE when a session \
        is already active.\n\n\
        Check Point Profile without a login option: when the gateway offers several, it fails with \
        LOGIN_OPTION_REQUIRED and the list in the error JSON (\"login_options\": [{\"id\", \"name\"}]), before \
        any credential is sent. Only a human knows which one is theirs: save it with `profile edit <profile> \
        --realm <id>` and connect again. The app asks for it by itself.\n\n\
        Check Point password Profile: after the password the gateway may ask for an OTP (often a code it \
        sends by e-mail). Then stderr shows the gateway's prompt and `connect` keeps waiting: send the \
        code from another command with `vpnconnect otp <code>`; raise --timeout if the e-mail is slow.\n\n\
        OpenVPN Profile: signs in with the client certificate of its .ovpn file, with the password, or with both. A key \
        missing from ", the_vault!(), " fails with CREDENTIALS_MISSING: import the file again. This version connects over UDP or \
        TCP, with TLS 1.2 or newer and the tls-auth, tls-crypt or tls-crypt-v2 key of the file. The packets go with AES-GCM, \
        ChaCha20-Poly1305 or AES-CBC, whichever the gateway picks among the ciphers of the file, and never compressed: a \
        gateway that requires compression is refused, and the error says so. A file with auth-user-pass and \
        static-challenge needs a code along with the password, in --otp. Without it, the gateway may still ask for a code after the password, as on Check \
        Point: stderr shows its prompt, and you send the code with `vpnconnect otp <code>`. The code goes only to that gateway, \
        never to the next one of the file. A gateway that requires signing in through the browser is not supported, and the login \
        ends at once. The gateways of the file are tried in order, or shuffled if it has remote-random, until one answers: each address \
        takes up to 15 s, or 60 s more if it goes silent after the credentials, so raise --timeout for a file with many. When \
        a gateway says that it refuses the password or the certificate, or drops the connection after the password, the login \
        ends without trying the next one. If the error says that the key in the file may be wrong, the gateway may also be \
        down: try again later, then check with the administrator whether the gateway is up and the file is current. The keys \
        are renewed while the session is up, and the gateway checks the login again each time, with the token it gave or the \
        password, never with a used code. If it refuses the password, the session ends with cause \"expired\" and the reason. \
        After a drop, with auto-reconnect on, the session comes back with that token, with the certificate alone or \
        with the saved password, trying the gateways of the file again. Without a token that the gateway takes, a session \
        that needed a code ends with cause \"expired\", and you connect again.\n\n\
        If the session comes up in full tunnel (all of this machine's traffic through the VPN), a warning \
        goes to stderr; the exit code is still 0.\n\n\
        SAML (Fortinet or Check Point): opens the login URL in the default browser and prints it on stderr. \
        --browser COMMAND opens it with that command instead, as in --browser \"firefox --private-window\": it runs without a \
        shell, with the URL as the last argument; quotes group words and the command's output is discarded. Give it the \
        browser itself, never a shell such as `sh -c` or `cmd /c`: the gateway chooses the URL, and a shell would \
        run parts of it. If the command fails, a warning goes to stderr and `connect` keeps waiting. --no-browser only prints the URL. The gateway \
        limits how long the login may take (120 s on Check Point) and --timeout does not extend it. An AI agent can \
        do this login by itself: `vpnconnect skill` says how. FortiToken push: stderr says it waits for the approval on the phone.\n\n\
        After --timeout seconds without a session, or on Ctrl-C, the pending login is cancelled \
        (exit 1 TIMEOUT, or 130). An untrusted certificate fails with CERT_UNTRUSTED and the \
        digest in the error JSON (\"cert_digest\"); only a human may decide to trust it."))]
    Connect {
        /// Profile id or exact name; partial or ambiguous names are refused
        profile: String,
        /// One-time password, for a Fortinet or OpenVPN Profile that requires OTP
        #[arg(long, value_name = "CODE")]
        otp: Option<String>,
        /// Seconds to wait for the session before cancelling the login
        #[arg(long, value_name = "SECONDS", default_value_t = 120)]
        timeout: u64,
        /// Print the SAML login URL without opening the browser
        #[arg(long)]
        no_browser: bool,
        /// Open the SAML login URL with this command instead of the default browser; the URL goes as the last argument
        #[arg(long, value_name = "COMMAND", conflicts_with = "no_browser")]
        browser: Option<BrowserCommand>,
    },
    /// End the session or cancel a pending login (SAML, push, OTP), from the app or the CLI
    #[command(long_about = "End the VPN session, connected or still logging in (SAML, push, OTP), \
        whether the app or the CLI started it. Waits until the Helper reports disconnected and \
        prints the status. Without a session it is not an error: exits 0 and says so on stderr.")]
    Disconnect,
    /// Send the OTP the gateway asked for during a pending login
    #[command(long_about = "Send the OTP that the gateway asked for in the middle of a login (state \
        \"waiting-otp\", with the gateway's \"prompt\"), as on a Check Point password Profile that \
        sends a code by e-mail, or on an OpenVPN Profile. The `connect` that is waiting, from the app or the CLI, goes on by \
        itself; this command prints the state right after the Helper takes the code (\"connecting\").\n\n\
        Without a login waiting for an OTP it fails with NO_OTP_PENDING (exit 1). A code with control \
        or non-ASCII characters, or longer than 256, fails with INVALID_ARGUMENT. A wrong code ends the \
        login with LOGIN_FAILED on the `connect`. Always send a fresh code.")]
    Otp {
        /// The code the gateway asked for
        otp: String,
    },
    /// Stream the Helper events as NDJSON until Ctrl-C
    #[command(
        long_about = "Stream the Helper events as NDJSON (one JSON object per line on stdout, always, with or \
            without --json) until Ctrl-C, which exits 130. It follows the same session the app shows, \
            whoever started it. Nothing is read from the past: the first line is the current state.\n\n\
            If the Helper is not running, or the socket closes (the Helper restarted), it emits a \"reconnecting\" \
            event and retries with a growing wait (1 s to 15 s), then streams again, starting with the \
            current state. It never gives up for a missing Helper. If the Helper refuses this user it exits \
            255 (HELPER_UNAUTHORIZED), since retrying would not help.",
        after_help = "Each line has an \"event\" field that says which one it is:\n\
            \x20 {\"event\":\"state\",\"state\":\"connected\",\"profile_id\":\"...\",\"ip\":\"10.0.0.2\",\"since\":\"...\",\"expires_at\":\"...\",\"dns_servers\":[...],\"dns_suffixes\":[...],\"full_tunnel\":false,\"profile\":{\"id\":\"...\",\"name\":\"...\"}}\n\
            \x20   the session state, the same fields as `status --json` plus \"event\"; the other states are \"connecting\" (with \"resuming\": true while the Helper reconnects a session that was up),\n\
            \x20   \"waiting-saml\" (with \"url\"), \"waiting-push\", \"waiting-otp\" (with \"prompt\" and, if the gateway asks not to show the code, \"hidden\": true) and \"disconnected\" (with \"reason\", \"cause\" (tunnel-dropped, expired, login-failed), \"cert_digest\" or \"login_options\" when they apply)\n\
            \x20 {\"event\":\"log\",\"line\":\"...\"}                                  a line of the Helper's session log\n\
            \x20 {\"event\":\"bandwidth\",\"rx_bytes\":1024,\"tx_bytes\":512}      session totals in IP bytes, every few seconds\n\
            \x20 {\"event\":\"expiring\",\"expires_at\":\"...\"}                      the session expires soon (once per session)\n\
            \x20 {\"event\":\"reconnecting\",\"in_ms\":1000}                      the Helper is unreachable; retrying in in_ms"
    )]
    Watch,
    /// Manage the saved Profiles, their passwords and trusted certificates
    #[command(subcommand, long_about = "Manage the saved Profiles, the same ones the app shows. Every command \
        takes <profile> as the Profile id or its exact name; partial or ambiguous names are refused. \
        --json prints a Profile as {\"id\", \"name\", \"engine\" (fortinet|checkpoint), \"host\", \"port\", \"auth\" (password|saml), \"username\", \
        \"realm\", \"otp_required\", \"auto_trust\", \"trusted_certs\", \"dns_domains\", \"routes\", \"has_password\"}; the \
        password itself is never printed. `ls` prints an array of them.\n\n\
        An OpenVPN Profile (engine openvpn) comes only from an .ovpn file, with `import`. It also has \"remotes\" (the \
        gateways in order, each with host, port and proto), \"ca\" (the certificate authorities, each with name and \
        expires_at) and \"client_cert\" (whether it has a client certificate). Its auth is password, or certificate for a \
        file that asks for no user name. No key is ever printed. Only its name, user name, password, DNS domains and networks \
        can change: the rest is refused with INVALID_ARGUMENT.\n\n\
        \"routes\" are the networks that go through the VPN (--route). Empty, the gateway decides, and it may send \
        everything through the VPN (full tunnel). Set, only those networks use the tunnel, whatever the gateway sends.\n\n\
        Profile names are unique. Refusals (exit 1): PROFILE_NAME_TAKEN, INVALID_PROFILE_FILE, UNSUPPORTED_OPTION, \
        EXPORT_UNSUPPORTED, INVALID_DNS_DOMAIN, INVALID_ROUTE, INVALID_CERT_DIGEST. Bad usage (exit 255): INVALID_ARGUMENT.")]
    Profile(ProfileCmd),
    /// Show or change the app settings
    #[command(subcommand, long_about = "Show or change the app settings, stored in the same file the app uses. \
        --json prints {\"dns_fallback\", \"auto_reconnect\", \"helper_install_declined\"}. Changing one setting keeps the others.\n\n\
        auto-reconnect (on by default): when the tunnel drops or the authentication expires, the Helper brings the session \
        back by itself instead of ending it (state \"connecting\" with \"resuming\": true, then \"connected\" again). It \
        reopens the tunnel and, for a Profile that logs in with a saved password and no OTP, logs in again silently. A \
        Profile that needs the browser, a code or a phone approval is never reconnected by itself: the session ends \
        \"disconnected\" with the reason and cause \"expired\", and you connect again. An OpenVPN session also comes back with \
        the token the gateway gave, even if the login took a code, or with the certificate alone. One that another \
        connection would not fix also ends: see `status --help`. The setting applies from the next connection, not to a session \
        already up.")]
    Settings(SettingsCmd),
    #[command(
        subcommand,
        about = concat!("Show, install or uninstall the Helper, ", helper_kind!(), " the VPN runs in"),
        long_about = concat!(
            "Show, install or uninstall the Helper. The same installer as the app. ",
            helper_admin_help!(),
            " Other failures exit 1 with HELPER_INSTALL_FAILED."
        )
    )]
    Helper(HelperCmd),
    #[command(about = concat!("Print the agent skill that teaches this CLI, or install it for the agents on ", this_computer!()), long_about = concat!("Print the agent skill (SKILL.md) embedded in this binary, so it always \
        matches the installed version. `skill install` writes it to ~/.agents/skills/vpnconnect/ and ", shares_skill!(), " \
        the skills folder of Claude Code ($CLAUDE_CONFIG_DIR or ~/.claude), Windsurf, \
        Goose and Kiro, only for the agents whose folder exists. Run it again after updating the app."))]
    Skill {
        #[command(subcommand)]
        cmd: Option<SkillCmd>,
    },
}

#[derive(Subcommand)]
pub enum SkillCmd {
    #[command(about = concat!("Install the skill in ~/.agents/skills/vpnconnect/ and ", share_skill!(), " it for the agents present"))]
    Install,
}

#[derive(Subcommand)]
pub enum HelperCmd {
    /// Show whether the Helper is installed and running, its version and whether it needs an update
    #[command(long_about = "Show whether the Helper is installed and running, its version and whether it needs \
        an update (running with another version than this app's). With --json, prints \
        {\"installed\", \"running\", \"version\", \"needs_update\"}; version is null when the Helper is not \
        running, or is running but refuses this user. Exits 0 even when the Helper is not running.")]
    Status,
    /// Install the Helper, or update it to this app's version
    #[command(long_about = concat!("Install the Helper, or update it to this app's version, from the app. ", helper_install_check!(), "Prints the \
        status after the install. Refused with SESSION_ACTIVE while a session is up or signing in, because \
        replacing the Helper ends it: run `vpnconnect disconnect` first. A Helper that does not answer does not \
        block it."))]
    Install,
    /// Remove the Helper, and what the 0.3.0 Helper left behind
    #[command(long_about = "Remove the Helper and the files of the 0.3.0 Helper. Prints the status after the removal. \
        Refused with SESSION_ACTIVE while a session is up or signing in: run `vpnconnect disconnect` first. A Helper \
        that does not answer does not block it.")]
    Uninstall,
}

#[derive(Subcommand)]
pub enum ProfileCmd {
    /// List the Profiles
    Ls,
    /// Show every field of a Profile and whether it has a saved password
    Show {
        /// Profile id or exact name
        profile: String,
    },
    /// Create a Profile and print it
    #[command(long_about = "Create a Profile and print it. --name and --host are required and the name must be \
        unique. Defaults are the app's: Fortinet engine, port 8443, password authentication, no OTP, no \
        DNS domains. The password is not set here: pipe it to `profile set-password --password-stdin`.\n\n\
        --engine checkpoint makes a Check Point Profile, with port 443 and --auth saml as the defaults. \
        With --auth saml it signs in through the identity provider, in the browser, without user name or \
        password. With --auth password it takes --username and the password from `profile set-password`, \
        and the gateway may ask for an OTP during the login (`vpnconnect otp`). --otp-required is refused \
        with INVALID_ARGUMENT, and so is `profile set-password` on a SAML one. --realm holds the login \
        option id; leave it out: only a gateway with several options of the Profile's method needs it, \
        and then `connect` lists them. The engine is fixed after creation.\n\n\
        --engine openvpn is refused with INVALID_ARGUMENT: an OpenVPN Profile comes only from an .ovpn file, with \
        `profile import`.")]
    Add {
        /// Profile name, unique among Profiles
        #[arg(long)]
        name: String,
        /// Gateway host name or address
        #[arg(long)]
        host: String,
        /// VPN engine, fixed after creation: fortinet (default) or checkpoint; for OpenVPN, use `profile import`
        #[arg(long, value_parser = engine, default_value = "fortinet")]
        engine: Engine,
        #[command(flatten)]
        fields: Fields,
    },
    /// Change only the fields passed and print the Profile
    #[command(long_about = "Change only the fields passed and print the resulting Profile. Fields not passed, \
        including trusted certificates, keep their value. --dns-domain replaces the whole list; \
        --clear-dns-domains empties it. --route replaces the whole list of networks; --clear-routes \
        empties it. An empty --username or --realm clears it. The engine cannot \
        be changed. On a Check Point Profile, --otp-required is refused with INVALID_ARGUMENT; --realm is \
        the login option.\n\n\
        On an OpenVPN Profile, only --name, --username and the DNS domain and route flags apply. The gateway and the \
        sign-in come from its .ovpn file, and only the certificate authority in it is trusted, so --host, --port, --auth, \
        --realm, --otp-required, --no-otp-required, --auto-trust and --no-auto-trust are refused with INVALID_ARGUMENT, and so \
        is --username when it signs in with its client certificate only. If you get a new file, import it as a new \
        Profile.")]
    Edit {
        /// Profile id or exact name
        profile: String,
        /// New name, unique among Profiles
        #[arg(long)]
        name: Option<String>,
        /// New gateway host name or address
        #[arg(long)]
        host: Option<String>,
        #[command(flatten)]
        fields: Fields,
    },
    /// Write a Profile as a file to send to someone else
    #[command(long_about = "Write a Profile to stdout as a Profile file, for someone else to import: \
        `vpnconnect profile export Corp > Corp.vpnconnect`. It carries the name, engine, gateway, port, \
        authentication, OTP flag, realm, DNS domains, networks and trusted certificates. The user name, the password \
        and auto-trust never go in it: each person has their own. A Profile with a value no import would take, such as \
        an invalid host, is refused with INVALID_PROFILE_FILE. The output is JSON either way; --json puts it on one line.\n\n\
        An OpenVPN Profile is refused with EXPORT_UNSUPPORTED: send its original .ovpn file to the other person.")]
    Export {
        /// Profile id or exact name
        profile: String,
    },
    /// Create a Profile from a file someone sent you, and print it
    #[command(long_about = concat!("Create a Profile from a Profile file (`profile export`, or Export Profile in the app) or \
        from an OpenVPN client file (.ovpn), and print it. The content tells which one it is. It always creates a new \
        Profile: one that exists is never changed. A name already in use is refused with PROFILE_NAME_TAKEN; --name \
        gives another. A file of neither kind, or with an invalid value, is refused with INVALID_PROFILE_FILE.\n\n\
        Profile file: it has no user name or password. Set them with --username (or `profile edit --username`) and \
        `profile set-password`. Its trusted certificates stay out unless --trust-certs is passed, and \"skipped_certs\" \
        lists the ones left out; `profile trust` adds one later. Only a human decides whether to trust a certificate.\n\n\
        .ovpn file: makes an OpenVPN Profile (`connect --help` says which gateways it reaches). The private key, the control \
        channel key and a password inside the file go to ", the_vault!(), ". Without --name, the Profile takes the \
        FRIENDLY_NAME of the file, or the file name; from stdin with neither, --name is required. --username replaces \
        the user name in the file, and then a password in it for someone else is left out; it is refused when the file \
        signs in with a certificate only. --trust-certs is refused: only the certificate authority of the file is \
        trusted. A certificate or key the file points to is read only from the same folder, by its name alone; the \
        file named in auth-user-pass is never read. \"ignored_options\" lists the options with no effect here, \
        and the ones that are not supported but that the file itself marks as optional (`setenv opt`, \
        `ignore-unknown-option`). A `route` there is a network that the file sends through another gateway, outside the \
        VPN: that route is not applied. \"skipped_scripts\" lists the scripts the file asks for: VPN Connect never runs them. An option that is not \
        supported refuses the whole file with UNSUPPORTED_OPTION, and the error has \"option\" and \"line\". The option is \
        only an ellipsis when it is a word right after auth-user-pass, which may be the password.\n\n\
        OpenVPN Connect is another app, not this one. It keeps its files in ", openvpn_connect_profiles!(), ", with \
        numbers for names: pass --name when you import one."))]
    Import {
        /// Path of the file, or - to read it from stdin
        file: PathBuf,
        /// Name for the new Profile, instead of the one in the file
        #[arg(long)]
        name: Option<String>,
        /// User name for the new Profile
        #[arg(long)]
        username: Option<String>,
        /// Trust the certificates the file lists
        #[arg(long)]
        trust_certs: bool,
    },
    /// Delete a Profile and its saved password and keys; asks nothing
    #[command(long_about = concat!("Delete a Profile, its saved password and, in an OpenVPN one, its keys; asks nothing. Refused with SESSION_ACTIVE \
        while that Profile has the session, connected, signing in or reconnecting: run `vpnconnect disconnect` first. Other \
        Profiles can be deleted during a session. If the Helper does not answer or refuses this user, no session \
        is known and the Profile is deleted. If ", the_vault!(), " refuses to delete the password, the Profile stays. The \
        same goes for a key, and the error says what was already removed."))]
    Rm {
        /// Profile id or exact name
        profile: String,
    },
    /// Save the password read from stdin
    #[command(long_about = concat!("Save the Profile's password in ", the_vault!(), ". It is read from stdin only (there is no \
        password argument, so it never reaches `ps` or the shell history): one trailing newline is \
        dropped and an empty password is refused. Never prompts: with a terminal on stdin it fails \
        instead of waiting. Refused with INVALID_ARGUMENT on a Profile that has no password: a Check Point SAML one, or an \
        OpenVPN one that signs in with its client certificate only.\n\n", password_example!()))]
    SetPassword {
        /// Profile id or exact name
        profile: String,
        /// Read the password from stdin
        #[arg(long, required = true)]
        password_stdin: bool,
    },
    /// Remove the saved password
    ClearPassword {
        /// Profile id or exact name
        profile: String,
    },
    /// Trust a certificate (sha256 digest) for a Profile
    #[command(long_about = "Add a certificate digest to the Profile's trusted certificates, as the app's \
        \"Trust & Reconnect\" does. The digest is 64 hex characters (sha256 of the certificate); \
        upper case, `:` separators and line breaks are accepted and normalized. Adding a digest already trusted \
        succeeds. Only a human decides whether to trust a certificate. Refused with INVALID_ARGUMENT on an OpenVPN Profile, \
        which trusts only the certificate authority of its .ovpn file.")]
    Trust {
        /// Profile id or exact name
        profile: String,
        /// sha256 digest of the certificate, 64 hex characters
        digest: String,
    },
    /// Stop trusting a certificate (sha256 digest) for a Profile
    #[command(long_about = "Remove a certificate digest from the Profile's trusted certificates. The digest is \
        64 hex characters (sha256 of the certificate); upper case, `:` separators and line breaks are accepted \
        and normalized. Removing a digest that is not trusted succeeds. Refused with INVALID_ARGUMENT on an OpenVPN \
        Profile, which trusts only the certificate authority of its .ovpn file.")]
    Untrust {
        /// Profile id or exact name
        profile: String,
        /// sha256 digest of the certificate, 64 hex characters
        digest: String,
    },
}

/// Os campos de `profile add` e `profile edit` que não são obrigatórios.
#[derive(Args)]
pub struct Fields {
    /// Gateway port (default 8443, or 443 for Check Point)
    #[arg(long)]
    pub port: Option<u16>,
    /// Authentication method; saml never asks for an OTP
    #[arg(long, value_enum)]
    pub auth: Option<Auth>,
    /// User name, for password authentication
    #[arg(long)]
    pub username: Option<String>,
    /// Fortinet realm name for password or SAML login; for Check Point, the login option id (optional)
    #[arg(long)]
    pub realm: Option<String>,
    /// Ask for an OTP on every connect (Fortinet password authentication only)
    #[arg(long, conflicts_with = "no_otp_required")]
    pub otp_required: bool,
    /// Do not ask for an OTP
    #[arg(long)]
    pub no_otp_required: bool,
    /// Trust whatever certificate the gateway presents, like the app's "Ignore certificate errors"; only for gateways you control
    #[arg(long, conflicts_with = "no_auto_trust")]
    pub auto_trust: bool,
    /// Do not trust certificates automatically
    #[arg(long)]
    pub no_auto_trust: bool,
    /// Split-DNS domain that uses the VPN DNS; repeat for several. Without any, the gateway's DNS suffixes apply.
    /// In full tunnel the VPN DNS resolves every name and these are only search domains
    #[arg(long = "dns-domain", value_name = "DOMAIN", conflicts_with = "clear_dns_domains")]
    pub dns_domains: Vec<String>,
    /// Empty the DNS domains list
    #[arg(long)]
    pub clear_dns_domains: bool,
    /// Network that goes through the VPN, in CIDR (10.0.0.0/8; an address alone is a /32); repeat for several.
    /// When set, only these networks use the tunnel and the gateway's routes, full tunnel included, are ignored.
    /// Without any, the gateway's routes apply
    #[arg(long = "route", value_name = "CIDR", conflicts_with = "clear_routes")]
    pub routes: Vec<String>,
    /// Empty the networks list: the gateway's routes apply again
    #[arg(long)]
    pub clear_routes: bool,
}

/// O `--engine`. Uma função, e não um `ValueEnum`: a recusa do OpenVPN diz por onde se cria, mesmo sem as outras opções.
fn engine(name: &str) -> Result<Engine, &'static str> {
    match name {
        "fortinet" => Ok(Engine::Fortinet),
        "checkpoint" => Ok(Engine::Checkpoint),
        "openvpn" => Err("an OpenVPN Profile comes only from an .ovpn file: use `vpnconnect profile import <file.ovpn>`"),
        _ => Err("it must be fortinet or checkpoint"),
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Auth {
    Password,
    Saml,
}

#[derive(Subcommand)]
pub enum SettingsCmd {
    /// Show the settings
    Show,
    /// Change one setting
    #[command(subcommand)]
    Set(SettingCmd),
}

#[derive(Subcommand)]
pub enum SettingCmd {
    /// Use the system DNS as a fallback for names the VPN DNS cannot resolve
    DnsFallback {
        /// on or off
        #[arg(value_enum)]
        value: Toggle,
    },
    /// Bring the session back by itself after a dropped tunnel or an expiry, from the next connection
    AutoReconnect {
        /// on or off
        #[arg(value_enum)]
        value: Toggle,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Toggle {
    On,
    Off,
}
