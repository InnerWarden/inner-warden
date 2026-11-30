//! The Landlock rules a Linux jail's command starts under: no `connect`, and
//! no datagram sent, to an abstract unix socket made outside the jail; and,
//! unless the person shares the whole network (`--allow-net`), no outgoing
//! TCP connection but to the ports the agent needs ([`ENV_CONNECT_PORTS`]).
//!
//! The jail shares the host's network namespace (the agent, its hook and git
//! need it), and an abstract unix socket (`@name`, no file behind it) lives in
//! the network namespace, not in the file system the jail hides. So without
//! this a program in the jail reached every abstract socket of the person's
//! session: an X server's (`@/tmp/.X11-unix/X0`), where the display lets the
//! local user in, took keystrokes typed into the person's terminal. The
//! seccomp filter cannot refuse it: it sees the pointer to the address, never
//! the address.
//!
//! Landlock scopes it (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`, ABI 6, Linux
//! 6.12): a process in the domain may connect only to an abstract socket made
//! by a process in the same domain or one nested in it. A socket the jail's
//! programs make themselves still works. No file access is handled by the
//! domain, so unix sockets reached by a path (the launcher's record channel,
//! the system's resolver) are as they were.
//!
//! Landlock also takes outgoing TCP by port (`LANDLOCK_ACCESS_NET_CONNECT_TCP`,
//! ABI 4, Linux 6.7). The jail's factory profile lets its programs connect
//! only to the ports of the endpoints the agent declares (its model's, a
//! proxy handed in): a POST of a file, a download over plain http and a
//! reverse shell to any other port end with "Permission denied". The rule is
//! by port, never by host: a connection to another host on an allowed port
//! (443) still goes, and so does UDP (the resolver among it), and a server
//! on the host or in the jail on another port is out of reach too.
//!
//! The launcher's own binary, shown read-only in the jail, applies it as the
//! jail's command ([`crate::contain::launch::exec_child`]) and then
//! replaces itself with the command, so every program the command starts is
//! in the domain. bubblewrap has set `no_new_privs` by then; it is set again
//! here, as Landlock asks for it.

// Only a Linux jail starts through this; elsewhere the pure parts are
// built for their tests alone.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

/// `LANDLOCK_CREATE_RULESET_VERSION`: asked with no ruleset, the call answers
/// the highest Landlock ABI this kernel runs.
#[cfg(target_os = "linux")]
const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;

/// `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` (`include/uapi/linux/landlock.h`).
pub const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1;

/// `LANDLOCK_ACCESS_NET_CONNECT_TCP` (`include/uapi/linux/landlock.h`).
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

/// `LANDLOCK_RULE_NET_PORT`, the rule type of a port.
#[cfg(target_os = "linux")]
const LANDLOCK_RULE_NET_PORT: libc::c_uint = 2;

/// The first Landlock ABI with scopes (Linux 6.12).
pub const SCOPE_ABI: i64 = 6;

/// The first Landlock ABI that takes TCP by port (Linux 6.7).
pub const NET_ABI: i64 = 4;

/// The variable the launcher hands the jail's first program in
/// (`--setenv`), with the ports its programs may connect to over TCP, by
/// commas (`443,3128`). It never reaches the command: the first program
/// takes it out before it starts it. Absent: every port, as before.
pub const ENV_CONNECT_PORTS: &str = "IW_JAIL_CONNECT_PORTS";

/// `struct landlock_ruleset_attr` as ABI 6 lays it out. No file access is
/// handled; a kernel before ABI 6 reads the first fields alone, and takes
/// the struct only while what it does not know is zero.
#[cfg(target_os = "linux")]
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// `struct landlock_net_port_attr`.
#[cfg(target_os = "linux")]
#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// PURE. The ports [`ENV_CONNECT_PORTS`] names: `None` where it is not
/// handed in (every port), each port named once otherwise. A word that is
/// not a port from 1 to 65535 is left out, so a value that names none
/// leaves no port open: never every port.
pub fn ports_from_env(value: Option<&str>) -> Option<Vec<u16>> {
    let value = value?;
    let mut ports: Vec<u16> = value
        .split(',')
        .filter_map(|word| word.trim().parse::<u16>().ok())
        .filter(|port| *port != 0)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    Some(ports)
}

/// What the kernel did with the rules the jail asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    /// Abstract unix sockets made outside the jail are closed to it.
    pub scoped: bool,
    /// Outgoing TCP is limited to the ports asked for. `true` where none
    /// was asked for (every port, as the person chose).
    pub ports_held: bool,
}

/// PURE. What a kernel that answered `abi` takes of the rules: the scope
/// from ABI 6, ports from ABI 4 (only where ports are asked for).
pub fn applies(abi: Option<i64>, ports_asked: bool) -> Applied {
    Applied {
        scoped: kernel_from_abi(abi) == Kernel::Scopes,
        ports_held: !ports_asked || abi.is_some_and(|v| v >= NET_ABI),
    }
}

/// What a ruleset handles ([`handled`]): the network accesses and the
/// scopes, as the kernel's flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handled {
    /// `handled_access_net`: [`LANDLOCK_ACCESS_NET_CONNECT_TCP`] or 0.
    pub net: u64,
    /// `scoped`: [`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`] or 0.
    pub scoped: u64,
}

/// PURE. What the jail's ruleset handles, by what the kernel takes
/// (`applied`, [`applies`]) and whether ports were asked for: TCP connect
/// where ports were asked for and the kernel holds them, the abstract socket
/// scope where it has it. `None` where it handles nothing: no ruleset is
/// made then (the kernel refuses an empty one).
pub fn handled(applied: Applied, ports_asked: bool) -> Option<Handled> {
    let asked = Handled {
        net: if ports_asked && applied.ports_held {
            LANDLOCK_ACCESS_NET_CONNECT_TCP
        } else {
            0
        },
        scoped: if applied.scoped {
            LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
        } else {
            0
        },
    };
    (asked.net != 0 || asked.scoped != 0).then_some(asked)
}

/// What the kernel takes, by its answer to the version question: an ABI, or
/// an error (`EOPNOTSUPP`: built in and not turned on; `ENOSYS`: not built).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kernel {
    /// The kernel runs Landlock with scopes.
    Scopes,
    /// It does not: no Landlock, or one older than ABI 6.
    NoScopes,
}

/// PURE. Whether a kernel that answered `abi` to the version question
/// (`None` for an error) scopes abstract unix sockets.
pub fn kernel_from_abi(abi: Option<i64>) -> Kernel {
    match abi {
        Some(v) if v >= SCOPE_ABI => Kernel::Scopes,
        _ => Kernel::NoScopes,
    }
}

/// What the jail's command is told, on stderr, where the kernel cannot keep
/// it from the session's abstract sockets. The command still starts: a jail
/// on such a kernel is what it was before.
pub const NO_SCOPES_SAID: &str =
    "innerwarden contain: this kernel cannot keep the jail's programs \
     from abstract unix sockets made outside it, an X server's among them (Landlock with \
     abstract socket scoping needs Linux 6.12 or later with landlock in the LSM list); \
     the jail runs without that rule.";

/// What the jail's command is told, on stderr, where the kernel cannot
/// limit its outgoing connections. The command still starts, sharing the
/// host's network as a jail did before.
pub const NO_PORTS_SAID: &str =
    "innerwarden contain: this kernel cannot limit the ports the jail's programs \
     connect to (Landlock network rules need Linux 6.7 or later with landlock in the LSM \
     list); the jail shares the host's whole network.";

/// The highest Landlock ABI this kernel runs, `None` where it runs none.
#[cfg(target_os = "linux")]
pub fn landlock_abi() -> Option<i64> {
    // SAFETY: the version question reads no ruleset (a null pointer and a
    // size of 0 are what the kernel asks for with this flag).
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    (v >= 0).then_some(v)
}

/// Put this process (its calling thread, before `exec`) under the jail's
/// rules: the scope where the kernel has it, and where `ports` names the
/// ports the jail may connect to, outgoing TCP to those alone where the
/// kernel takes ports. What the kernel took is the answer; nothing changes
/// where it takes neither. An error where the kernel takes a rule and still
/// refused, which the caller treats as a jail it cannot build.
#[cfg(target_os = "linux")]
pub fn restrict(ports: Option<&[u16]>) -> std::io::Result<Applied> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let applied = applies(landlock_abi(), ports.is_some());
    let Some(asked) = handled(applied, ports.is_some()) else {
        return Ok(applied);
    };
    let limit_ports = asked.net != 0;
    let attr = RulesetAttr {
        handled_access_fs: 0,
        handled_access_net: asked.net,
        scoped: asked.scoped,
    };
    // SAFETY: `attr` lives until the call returns, and its size is the one
    // given.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            std::mem::size_of::<RulesetAttr>(),
            0 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the kernel just made this descriptor for us; it is ours alone.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
    if limit_ports {
        for port in ports.unwrap_or_default() {
            let rule = NetPortAttr {
                allowed_access: LANDLOCK_ACCESS_NET_CONNECT_TCP,
                port: u64::from(*port),
            };
            // SAFETY: the descriptor is a ruleset the kernel made, and `rule`
            // lives until the call returns; flags 0.
            let added = unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset.as_raw_fd(),
                    LANDLOCK_RULE_NET_PORT,
                    &rule as *const NetPortAttr,
                    0 as libc::c_uint,
                )
            };
            if added != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    // SAFETY: `prctl` with these arguments only sets this thread's flag.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the descriptor is a ruleset the kernel made; flags 0.
    let restricted = unsafe {
        libc::syscall(
            libc::SYS_landlock_restrict_self,
            ruleset.as_raw_fd(),
            0 as libc::c_uint,
        )
    };
    if restricted != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ABI 6 is the first with scopes; an error or an older ABI has none.
    ///
    /// FAILS ON REVERT: take ABI 5 (Linux 6.10, no scopes) as one that has
    /// them, or an error as one.
    #[test]
    fn only_abi_6_and_later_scope_abstract_sockets() {
        assert_eq!(kernel_from_abi(None), Kernel::NoScopes);
        for old in [0, 1, 4, 5] {
            assert_eq!(kernel_from_abi(Some(old)), Kernel::NoScopes, "{old}");
        }
        for new in [6, 7, 9] {
            assert_eq!(kernel_from_abi(Some(new)), Kernel::Scopes, "{new}");
        }
    }

    /// The words said on an older kernel never use "scope" alone: the jail
    /// tests read that word as the word of a systemd scope.
    #[test]
    fn what_an_older_kernel_is_told_names_the_x_server_and_the_kernel() {
        let flat = NO_SCOPES_SAID
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(flat.contains("an X server's among them"), "{flat}");
        assert!(flat.contains("Linux 6.12 or later"), "{flat}");
        assert!(flat.contains("the jail runs without that rule"), "{flat}");
        assert!(!flat.contains(" scope "), "{flat}");
        assert!(!flat.contains('\u{2014}'), "{flat}");
    }

    /// The struct the kernel reads: three u64, 24 bytes.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_ruleset_attr_is_laid_out_as_abi_6() {
        assert_eq!(std::mem::size_of::<RulesetAttr>(), 24);
    }

    /// The ports handed in: `None` where nothing is (every port); each
    /// port once otherwise, and a word that is not a port left out, so a
    /// value that names none opens none, never every port.
    ///
    /// FAILS ON REVERT: read an empty or unreadable value as every port.
    #[test]
    fn the_ports_handed_in_never_widen_to_every_port() {
        assert_eq!(ports_from_env(None), None);
        assert_eq!(ports_from_env(Some("443")), Some(vec![443]));
        assert_eq!(
            ports_from_env(Some(" 3128,443,x,0,443,70000 ")),
            Some(vec![443, 3128])
        );
        assert_eq!(ports_from_env(Some("")), Some(vec![]));
        assert_eq!(ports_from_env(Some("all")), Some(vec![]));
    }

    /// Ports are held from ABI 4 (Linux 6.7), the scope from ABI 6; where
    /// no port is asked for, the ports are as the person chose.
    ///
    /// FAILS ON REVERT: take ABI 3 as one that holds ports, or say a kernel
    /// with no Landlock holds them.
    #[test]
    fn ports_are_held_from_abi_4_and_the_scope_from_abi_6() {
        assert_eq!(
            applies(None, true),
            Applied {
                scoped: false,
                ports_held: false
            }
        );
        assert!(!applies(Some(3), true).ports_held);
        assert!(applies(Some(4), true).ports_held);
        assert!(!applies(Some(5), true).scoped);
        assert!(applies(Some(6), true).scoped);
        assert!(applies(None, false).ports_held);
        assert!(applies(Some(1), false).ports_held);
    }

    /// The words said where the kernel cannot hold the ports name the
    /// kernel it needs and what the jail does instead.
    #[test]
    fn what_a_kernel_without_ports_is_told() {
        let flat = NO_PORTS_SAID
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(flat.contains("Linux 6.7 or later"), "{flat}");
        assert!(
            flat.contains("the jail shares the host's whole network"),
            "{flat}"
        );
        assert!(!flat.contains('\u{2014}'), "{flat}");
    }

    /// On a kernel that takes Landlock ports, a thread under the jail's
    /// rules connects to an allowed port and is refused another
    /// ("Permission denied"), while a thread outside them still connects to
    /// both. Run in a thread of its own: the rules hold that thread alone.
    ///
    /// FAILS ON REVERT: hand no port rule to the kernel, and the refused
    /// connection goes through.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_jailed_thread_connects_only_to_its_ports() {
        if landlock_abi().is_none_or(|abi| abi < NET_ABI) {
            eprintln!("this kernel takes no Landlock ports; nothing to prove here");
            return;
        }
        let allowed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (allowed_port, other_port) = (
            allowed.local_addr().unwrap().port(),
            other.local_addr().unwrap().port(),
        );
        let jailed = std::thread::spawn(move || {
            let applied = restrict(Some(&[allowed_port])).expect("rules applied");
            assert!(applied.ports_held);
            let to = |port: u16| std::net::TcpStream::connect(("127.0.0.1", port));
            let refused = to(other_port).expect_err("another port is refused");
            (to(allowed_port).is_ok(), refused.kind())
        })
        .join()
        .unwrap();
        assert_eq!(jailed, (true, std::io::ErrorKind::PermissionDenied));
        assert!(std::net::TcpStream::connect(("127.0.0.1", other_port)).is_ok());
    }

    /// What the ruleset handles: TCP connect only where ports were asked
    /// for and the kernel holds them, the scope only where it has it, and
    /// no ruleset at all where neither (the kernel refuses an empty one).
    ///
    /// FAILS ON REVERT: handle TCP connect where no port was asked for (every
    /// connection refused), or skip the scope when no port is asked for.
    #[test]
    fn the_ruleset_handles_only_what_was_asked_and_the_kernel_takes() {
        let both = Applied {
            scoped: true,
            ports_held: true,
        };
        assert_eq!(handled(both, true), Some(Handled { net: 2, scoped: 1 }));
        assert_eq!(handled(both, false), Some(Handled { net: 0, scoped: 1 }));
        let old = Applied {
            scoped: false,
            ports_held: true,
        };
        assert_eq!(handled(old, true), Some(Handled { net: 2, scoped: 0 }));
        assert_eq!(handled(old, false), None);
        let none = Applied {
            scoped: false,
            ports_held: false,
        };
        assert_eq!(handled(none, true), None);
    }

    /// With no port asked for, a thread under the jail's rules still
    /// connects to every port.
    ///
    /// FAILS ON REVERT: handle TCP connect with no rule when no port was
    /// asked for.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_jailed_thread_with_no_ports_asked_connects_anywhere() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let connected = std::thread::spawn(move || {
            restrict(None).expect("rules applied");
            std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
        })
        .join()
        .unwrap();
        assert!(connected);
    }
}
