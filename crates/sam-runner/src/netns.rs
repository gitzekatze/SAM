//! "This computer only" (`network.mode = localhost`) for the Bubblewrap
//! backend. `pasta --splice-only` creates the network namespace and starts
//! Bubblewrap inside it (Bubblewrap then does not create its own). The
//! namespace has only loopback, no route to the internet. pasta forwards:
//! - the app's own listening ports to the host (detected automatically
//!   where the installed pasta can do so on loopback alone, otherwise only
//!   the ports listed in `network.app_ports`), so its web page opens in the
//!   user's browser;
//! - only the host ports listed in `network.host_ports` into the sandbox
//!   (e.g. 11434 for Ollama). Other local services stay unreachable.
//!
//! (Attaching pasta to a namespace Bubblewrap already created fails with
//! EPERM when pasta isolates itself, so pasta has to be the outer process.)

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use anyhow::{bail, Result};
use sam_core::util::which;
use sam_core::SandboxCommand;

/// A pasta SAM uses for "This computer only".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pasta {
    pub path: PathBuf,
    /// Whether this pasta can offer an app's ports automatically on chosen
    /// addresses (`-t 127.0.0.1/auto`). Without it, SAM offers only the
    /// ports listed in `network.app_ports` (owner decision C of 2026-11-28).
    pub auto_on_address: bool,
}

/// Whether pasta's `--help` text shows that its `-t` option accepts `auto`
/// after an address (`-t ::1/auto`, pasta 2026_05_07 and newer). Older
/// versions accept `auto` only as the whole argument, which listens on
/// every address, and refuse `127.0.0.1/auto` ("Invalid port specifier"):
/// Ubuntu 26.04 ships one with `--splice-only` (2026_01_20). Wording SAM
/// does not know counts as the older kind: the app's ports are then offered
/// only when listed, which is less convenient and never less safe.
pub fn offers_auto_on_an_address(help: &str) -> bool {
    help.split_whitespace().any(|w| {
        w.strip_suffix("/auto")
            .is_some_and(|addr| addr.parse::<std::net::IpAddr>().is_ok())
    })
}

/// The pasta to use for "This computer only", or why there is none.
/// `--splice-only` is what keeps the app off the internet; pasta versions
/// without it (Ubuntu 24.04 ships one) would give the app internet access,
/// so they are not used: the launcher then starts the app with no network at
/// all. Checked once per process.
pub fn pasta_usable() -> Result<Pasta> {
    static CHECKED: OnceLock<Result<Pasta, String>> = OnceLock::new();
    let r = CHECKED.get_or_init(|| {
        let pasta = which("pasta").ok_or_else(|| sam_core::i18n::tr("\"This computer only\" needs pasta (package \"passt\"), which is not installed"))?;
        #[expect(clippy::disallowed_methods, reason = "way out: pasta --help")]
        let mut cmd = Command::new(&pasta);
        let help = cmd.arg("--help").stdin(Stdio::null()).output().map_err(|e| format!("cannot run {}: {e}", pasta.display()))?;
        let text = format!("{}{}", String::from_utf8_lossy(&help.stdout), String::from_utf8_lossy(&help.stderr));
        if !text.contains("--splice-only") {
            return Err("'This computer only' needs a newer pasta (package 'passt'): the installed one has no --splice-only, which is what keeps the app off the internet. Update passt, or choose 'No network' or 'Full network' for this app".into());
        }
        Ok(Pasta {
            path: pasta,
            auto_on_address: offers_auto_on_an_address(&text),
        })
    });
    match r {
        Ok(p) => Ok(p.clone()),
        Err(e) => bail!("{e}"),
    }
}

/// Ports an app must never take over on the host's loopback when its ports
/// are detected automatically: privileged ports and local services whose
/// clients would talk to the app instead (and hand it passwords, keys or
/// control). An app that needs one of them gets it only when the person
/// lists it in `network.app_ports`.
const NEVER_FORWARD_FROM_APP: &[&str] = &[
    "~1-1023",
    "~1234",
    "~3306",
    "~5432",
    "~5984",
    "~6379",
    "~8384",
    "~9090",
    "~11211",
    "~11434",
    "~27017",
    // Proxies and anonymity: SOCKS, Privoxy, Tor.
    "~1080",
    "~8118",
    "~9050-9051",
    "~9150-9151",
    // The desktop: X11 over TCP, PulseAudio, VNC, KDE Connect, Barrier and
    // Synergy, MPD, Discord's local control, Steam, Dropbox, Syncthing.
    "~6000-6063",
    "~4713",
    "~5900-5910",
    "~1714-1764",
    "~24800",
    "~6600",
    "~6463-6472",
    "~27036-27037",
    "~17500",
    "~22000",
    // Remote control of programs: Chrome/Electron DevTools, Node.js
    // inspector, Android debugging, Docker, Kubernetes, Remote Desktop.
    "~9222",
    "~9229",
    "~5037",
    "~2375-2376",
    "~6443",
    "~3389",
    // Databases, queues and secret stores beyond the first ones.
    "~1433",
    "~1521",
    "~1883",
    "~8883",
    "~2379-2380",
    "~4369",
    "~5672",
    "~7687",
    "~8086",
    "~8200",
    "~8500",
    "~9200",
    "~9300",
    "~9100",
    "~2049",
];

/// Where pasta listens on the host for the app's ports: this computer's
/// loopback addresses only. Without them pasta listens on every address,
/// and the port shows up to anyone scanning the network (audit L-F7). ::1
/// only where the loopback has it: pasta cannot listen on a missing
/// address.
fn listen_addresses() -> Vec<&'static str> {
    let ipv6 = std::fs::read_to_string("/proc/net/if_inet6").is_ok_and(|t| has_ipv6_loopback(&t));
    if ipv6 {
        vec!["127.0.0.1", "::1"]
    } else {
        vec!["127.0.0.1"]
    }
}

/// Whether `/proc/net/if_inet6` lists ::1 on the loopback.
fn has_ipv6_loopback(if_inet6: &str) -> bool {
    if_inet6.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.first() == Some(&"00000000000000000000000000000001") && f.last() == Some(&"lo")
    })
}

/// pasta arguments: `app_ports` from the app to the host, listening on
/// `addresses` only; `host_ports` from the host into the sandbox. With no
/// `app_ports`, a pasta that can (`auto_on_address`) offers the app's ports
/// automatically with exclusions; an older one offers none, because its only
/// automatic form listens on every address (audit L-F7). No address is an
/// error: without a `-t` option pasta's default listens on every address.
pub fn pasta_args(
    host_ports: &[u16],
    app_ports: &[u16],
    addresses: &[&str],
    auto_on_address: bool,
) -> Result<Vec<String>> {
    if addresses.is_empty() {
        bail!(
            "{}",
            sam_core::i18n::tr(
                "SAM found no loopback address for pasta to offer the app's ports on"
            )
        );
    }
    let join = |v: &[u16]| v.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
    let to_host = if host_ports.is_empty() {
        "none".to_string()
    } else {
        join(host_ports)
    };
    let from_app = if app_ports.is_empty() {
        format!("auto,{}", NEVER_FORWARD_FROM_APP.join(","))
    } else {
        join(app_ports)
    };
    let mut args: Vec<String> = vec!["--quiet".into(), "--splice-only".into()];
    if app_ports.is_empty() && !auto_on_address {
        args.push("-t".into());
        args.push("none".into());
    } else {
        for a in addresses {
            args.push("-t".into());
            args.push(format!("{a}/{from_app}"));
        }
    }
    for s in ["-T", &to_host, "-u", "none", "-U", "none"] {
        args.push(s.to_string());
    }
    Ok(args)
}

/// Run `cmd` inside a pasta loopback-only network namespace.
pub fn wrap_localhost(
    cmd: &mut SandboxCommand,
    host_ports: &[u16],
    app_ports: &[u16],
) -> Result<()> {
    let pasta = pasta_usable()?;
    wrap_with(cmd, pasta, host_ports, app_ports, &listen_addresses())
}

/// [`wrap_localhost`] with the pasta and the listening addresses given.
fn wrap_with(
    cmd: &mut SandboxCommand,
    pasta: Pasta,
    host_ports: &[u16],
    app_ports: &[u16],
    addresses: &[&str],
) -> Result<()> {
    let mut args = pasta_args(host_ports, app_ports, addresses, pasta.auto_on_address)?;
    args.push("--".into());
    args.push(cmd.program.to_string_lossy().into_owned());
    args.append(&mut cmd.args);
    cmd.program = pasta.path;
    cmd.args = args;
    cmd.notes.push(format!(
        "this computer only (pasta --splice-only): no internet, no DNS; host ports reachable: {}",
        if host_ports.is_empty() {
            "none".to_string()
        } else {
            host_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    // The person is told why the app's own ports need listing here.
    if !pasta.auto_on_address {
        cmd.notes.push(sam_core::i18n::tr("The installed pasta cannot offer the app's own ports automatically on this computer alone, so SAM offers them only when they are listed in the app's settings (network.app_ports)."));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With "this computer only", the app reaches only the ports on this computer the user lists.
    #[test]
    fn only_listed_host_ports() {
        let a = pasta_args(&[], &[], &["127.0.0.1"], true).unwrap();
        assert_eq!(a[a.iter().position(|x| x == "-T").unwrap() + 1], "none");
        assert!(
            a[a.iter().position(|x| x == "-t").unwrap() + 1].starts_with("127.0.0.1/auto,~1-1023")
        );
        let a = pasta_args(&[11434, 1234], &[8080], &["127.0.0.1"], true).unwrap();
        assert_eq!(
            a[a.iter().position(|x| x == "-T").unwrap() + 1],
            "11434,1234"
        );
        assert_eq!(
            a[a.iter().position(|x| x == "-t").unwrap() + 1],
            "127.0.0.1/8080"
        );
    }

    /// The app's ports are offered on this computer's loopback addresses
    /// only, for IPv4 and IPv6 alike, never on every address (audit L-F7).
    #[test]
    fn the_apps_ports_listen_on_loopback_only() {
        let a = pasta_args(&[], &[8080, 9000], &["127.0.0.1", "::1"], true).unwrap();
        let specs: Vec<&String> = a
            .iter()
            .enumerate()
            .filter(|(i, _)| *i > 0 && a[i - 1] == "-t")
            .map(|(_, s)| s)
            .collect();
        assert_eq!(specs, ["127.0.0.1/8080,9000", "::1/8080,9000"]);
        for spec in pasta_args(&[], &[], &listen_addresses(), true)
            .unwrap()
            .iter()
            .filter(|s| s.contains("auto"))
        {
            assert!(
                spec.starts_with("127.0.0.1/") || spec.starts_with("::1/"),
                "{spec}"
            );
        }
        let lo = "00000000000000000000000000000001 01 80 10 80       lo\n";
        let eth = "fe800000000000000000000000000001 02 40 20 80   enp1s0\n";
        assert!(has_ipv6_loopback(&format!("{eth}{lo}")));
        assert!(!has_ipv6_loopback(eth));
        assert!(!has_ipv6_loopback(""));
        // Both are needed: ::1 on another device, or another address on the
        // loopback, is not it (mutation run P14).
        let one_elsewhere = "00000000000000000000000000000001 05 80 10 80     tun0\n";
        let other_on_lo = "fe800000000000000000000000000001 01 40 20 80       lo\n";
        assert!(!has_ipv6_loopback(&format!("{one_elsewhere}{other_on_lo}")));
    }

    /// Local services whose clients would hand an app control or secrets
    /// are never taken over automatically.
    #[test]
    fn well_known_local_services_are_never_taken_over() {
        let auto = &pasta_args(&[], &[], &["127.0.0.1"], true).unwrap()[3];
        for port in [
            22, 631, 9222, 9229, 6000, 4713, 5900, 9050, 2375, 11434, 3389, 1716,
        ] {
            let excluded = auto
                .split(',')
                .filter_map(|e| e.strip_prefix('~'))
                .any(|r| {
                    let (a, b) = r.split_once('-').unwrap_or((r, r));
                    (a.parse::<u16>().unwrap()..=b.parse::<u16>().unwrap()).contains(&port)
                });
            assert!(excluded, "port {port} can be taken over: {auto}");
        }
    }

    /// The `-t` arguments of a pasta command line.
    fn specs(a: &[String]) -> Vec<&str> {
        a.iter()
            .enumerate()
            .filter(|(i, _)| *i > 0 && a[i - 1] == "-t")
            .map(|(_, s)| s.as_str())
            .collect()
    }

    /// pasta 2026_01_20 (Ubuntu 26.04) refuses `127.0.0.1/auto`, and its
    /// only automatic form listens on every address. With it SAM offers the
    /// app's ports only when they are listed, on loopback only, and never
    /// uses `auto` in any form; the rest of the command line is unchanged.
    #[test]
    fn an_older_pasta_offers_only_the_listed_ports_on_loopback() {
        let lo = ["127.0.0.1", "::1"];
        let listed = pasta_args(&[11434], &[8080], &lo, false).unwrap();
        assert_eq!(specs(&listed), ["127.0.0.1/8080", "::1/8080"]);
        let none = pasta_args(&[], &[], &lo, false).unwrap();
        assert_eq!(specs(&none), ["none"]);
        for a in [&listed, &none] {
            assert!(!a.iter().any(|s| s.contains("auto")), "{a:?}");
            assert_eq!(&a[..2], ["--quiet", "--splice-only"]);
            assert!(
                a.ends_with(&["-u".into(), "none".into(), "-U".into(), "none".into()]),
                "{a:?}"
            );
        }
        assert_eq!(
            listed[listed.iter().position(|x| x == "-T").unwrap() + 1],
            "11434"
        );
        assert_eq!(
            none[none.iter().position(|x| x == "-T").unwrap() + 1],
            "none"
        );
        // The newer kind is unchanged: automatic, on each loopback address.
        let auto = pasta_args(&[], &[], &lo, true).unwrap();
        let auto_specs = specs(&auto);
        assert_eq!(auto_specs.len(), 2);
        assert!(
            auto_specs[0].starts_with("127.0.0.1/auto,~1-1023,"),
            "{auto:?}"
        );
        assert!(auto_specs[1].starts_with("::1/auto,~1-1023,"), "{auto:?}");
        assert_eq!(
            specs(&pasta_args(&[], &[8080], &lo, true).unwrap()),
            ["127.0.0.1/8080", "::1/8080"]
        );
    }

    /// Excerpts of `pasta --help` as passt's conf.c prints them (usage()):
    /// at tag 2026_01_20.386b5f5, and at 2026_05_07.1afd4ed and
    /// 2026_10_02.cba3570, which print the same lines.
    const HELP_2026_01_20: &str = "  -t, --tcp-ports SPEC\tTCP port forwarding to namespace
    can be specified multiple times
    SPEC can be:
      'none': don't forward any ports
      'auto': forward all ports currently bound in namespace
      a comma-separated list, optionally ranged with '-'
        and optional target ports after ':', with optional
        address specification suffixed by '/' and optional
        interface prefixed by '%'. Examples:
        -t 22\tForward local port 22 to port 22 in netns
        -t 192.0.2.1/5\tBind port 5 of 192.0.2.1 to namespace
        -t 5-25,~10-20\tForward ports 5 to 9, and 21 to 25
        -t ~25\t\tForward all bound ports except for 25
    default: auto
  --splice-only\tOnly enable loopback forwarding
";
    const HELP_2026_05_07: &str = "  -t, --tcp-ports SPEC\tTCP port forwarding to namespace
    can be specified multiple times
    SPEC can be:
      'none': don't forward any ports
      [ADDR[%IFACE]/]PORTS: forward specific ports
        PORTS is a comma-separated list of ports or port
         ranges.  'all' indicates all unbound non-ephemeral
         ports.  Ranges can be reduced by excluding ports or
         ranges prefixed by '~'.
        The 'auto' keyword may be given to only forward
        ports which are bound in the target namespace
        Examples:
        -t all\t\tForward all ports
        -t ::1/all\tForward all ports from local address ::1
        -t 192.0.2.1/5\tBind port 5 of 192.0.2.1 to namespace
        -t ~25\t\tForward all ports except for 25
        -t auto\t\tForward all ports bound in namespace
        -t ::1/auto\tForward ports from ::1 if they are
        \t\tbound in the namespace
        -t 80-82,auto\tForward ports 80-82 if they are bound
        \t\tin the namespace
    default: auto
  --splice-only\tOnly enable loopback forwarding
";

    /// SAM tells the two kinds apart by the help text it already reads: the
    /// newer one shows `auto` after an address. Wording SAM does not know
    /// counts as the older kind (less convenient, never less safe).
    #[test]
    fn the_pasta_kind_is_read_from_its_help() {
        assert!(!offers_auto_on_an_address(HELP_2026_01_20));
        assert!(offers_auto_on_an_address(HELP_2026_05_07));
        for unknown in [
            "",
            "  --splice-only\tOnly enable loopback forwarding\n  -t auto\n",
            "      'auto': forward all ports\n    default: auto\n",
            "  -t ADDR/auto\n",
            "  -t /auto\n",
            "  -t ::1/automatic\n",
        ] {
            assert!(!offers_auto_on_an_address(unknown), "{unknown:?}");
        }
        assert!(offers_auto_on_an_address("  -t 127.0.0.1/auto\n"));
        // Only an address counts, not a word that merely looks like one.
        for word in ["dead/auto", "::g/auto", "1.2.3/auto"] {
            assert!(!offers_auto_on_an_address(word), "{word}");
        }
    }

    /// With the older kind the start note tells the person that the app's
    /// own ports are offered only when listed; with the newer kind it does
    /// not. Either way pasta is the program and the app comes after `--`.
    #[test]
    fn the_start_note_names_an_older_pastas_limit() {
        for auto_on_address in [false, true] {
            let mut cmd = SandboxCommand {
                program: "bwrap".into(),
                args: vec!["--unshare-all".into()],
                ..Default::default()
            };
            let pasta = Pasta {
                path: "/usr/bin/pasta".into(),
                auto_on_address,
            };
            wrap_with(&mut cmd, pasta, &[], &[], &["127.0.0.1"]).unwrap();
            assert_eq!(cmd.program, PathBuf::from("/usr/bin/pasta"));
            assert!(cmd
                .args
                .ends_with(&["--".into(), "bwrap".into(), "--unshare-all".into()]));
            let told = cmd
                .notes
                .iter()
                .any(|n| n.contains("only when they are listed"));
            assert_eq!(told, !auto_on_address, "{:?}", cmd.notes);
            assert_eq!(
                specs(&cmd.args).iter().any(|s| s.contains("auto")),
                auto_on_address
            );
        }
    }

    /// Without a loopback address SAM refuses to build the command: pasta
    /// without a `-t` option would offer the app's ports on every address.
    #[test]
    fn no_listening_address_is_refused_not_left_to_pastas_default() {
        for auto_on_address in [false, true] {
            assert!(pasta_args(&[], &[], &[], auto_on_address).is_err());
            assert!(pasta_args(&[], &[8080], &[], auto_on_address).is_err());
        }
        let mut cmd = SandboxCommand::default();
        let pasta = Pasta {
            path: "/usr/bin/pasta".into(),
            auto_on_address: true,
        };
        assert!(wrap_with(&mut cmd, pasta, &[], &[], &[]).is_err());
    }
}
