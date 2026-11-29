//! The jail's first program (`innerwarden contain-exec`) under the ports the
//! launcher hands it: the command it starts connects over TCP to those ports
//! and is refused every other, and never sees the variable that named them.
#![cfg(target_os = "linux")]

use std::net::TcpListener;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_innerwarden")
}

/// The highest Landlock ABI this kernel runs, `None` where it runs none.
fn landlock_abi() -> Option<i64> {
    // SAFETY: the version question reads no ruleset: a null pointer, a size
    // of 0 and flag 1 (LANDLOCK_CREATE_RULESET_VERSION).
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            1 as libc::c_uint,
        )
    };
    (v >= 0).then_some(v)
}

/// A shell line that tries one TCP connection to each port and says what
/// happened, and whether the ports variable reached it.
fn probe(allowed: u16, other: u16) -> String {
    format!(
        "exec 3<>/dev/tcp/127.0.0.1/{allowed} && echo allowed-ok || echo allowed-refused; \
         exec 4<>/dev/tcp/127.0.0.1/{other} && echo other-ok || echo other-refused; \
         echo \"var=${{IW_JAIL_CONNECT_PORTS-unset}}\"; exit 7"
    )
}

/// With the ports handed in, the command connects to the one named and is
/// refused the other, the variable is gone before it starts, its own exit
/// code comes back, and nothing is said about a kernel that cannot hold
/// the rules where this one holds them. Without the variable every port
/// goes, as before.
///
/// FAILS ON REVERT: apply no port rule in the first program, keep the
/// variable in the command's environment, or say a kernel lacks a rule it
/// has.
#[test]
fn the_jails_first_program_holds_the_command_to_its_ports() {
    let Some(abi) = landlock_abi().filter(|abi| *abi >= 4) else {
        eprintln!("this kernel takes no Landlock ports; nothing to prove here");
        return;
    };
    let allowed = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let (a, o) = (
        allowed.local_addr().unwrap().port(),
        other.local_addr().unwrap().port(),
    );
    let out = Command::new(bin())
        .args(["contain-exec", "--", "/bin/bash", "-c", &probe(a, o)])
        .env("IW_JAIL_CONNECT_PORTS", a.to_string())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(7), "{stdout}\n{stderr}");
    assert!(stdout.contains("allowed-ok"), "{stdout}\n{stderr}");
    assert!(stdout.contains("other-refused"), "{stdout}\n{stderr}");
    assert!(stdout.contains("var=unset"), "{stdout}\n{stderr}");
    assert!(!stderr.contains("cannot limit the ports"), "{stderr}");
    if abi >= 6 {
        assert!(!stderr.contains("abstract unix sockets"), "{stderr}");
    }

    let open = Command::new(bin())
        .args(["contain-exec", "--", "/bin/bash", "-c", &probe(a, o)])
        .env_remove("IW_JAIL_CONNECT_PORTS")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&open.stdout);
    assert!(stdout.contains("allowed-ok"), "{stdout}");
    assert!(stdout.contains("other-ok"), "{stdout}");
}
