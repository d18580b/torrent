//! What the kill switch reads of the host it runs on: which process holds a
//! table's lock, the uid it confines, and whether `nft` runs. Each is asked
//! where the answer differs from the test process's own, since that is the
//! answer a constant would also give.

use super::*;

/// A lock another process holds is found in that process, by its pid and
/// command name, and not in this one, which holds descriptors of its own,
/// nor in whichever process `/proc` lists first.
///
/// The child is `sleep`, handed the socket by clearing its close-on-exec
/// flag between fork and exec; this process then closes its own copy. A
/// child another test forks holds a copy of every descriptor until it
/// execs, so the lookup is repeated for up to a second until it names the
/// `sleep`.
#[test]
fn the_holder_of_another_processs_lock_is_that_process() {
    use std::os::fd::AsRawFd;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::process::CommandExt;

    let name = lock_name("other");
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let socket = std::os::unix::net::UnixDatagram::bind_addr(&addr).expect("bind");
    let fd = socket.as_raw_fd();
    let mut sleep = std::process::Command::new("sleep");
    sleep.arg("30");
    // SAFETY: `fcntl` is async-signal-safe and touches only `fd`, which is
    // open in the child as in this process.
    unsafe {
        sleep.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
    let mut child = sleep.spawn().expect("spawn sleep");
    drop(socket);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    let found = loop {
        let found = find_socket_holder(&name);
        if found.as_ref().is_some_and(|(pid, _)| *pid == child.id())
            || std::time::Instant::now() >= deadline
        {
            break found;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(found, Some((child.id(), "sleep".to_string())));
}

/// The holder lookup is tried five times, with a pause between each try
/// and the next and none after the last, and stops at the first answer.
#[test]
fn the_holder_lookup_retries_five_times_and_stops_at_an_answer() {
    let (mut finds, mut pauses) = (0, 0);
    let none: Option<u32> = retry_lookup(
        || {
            finds += 1;
            None
        },
        || pauses += 1,
    );
    assert_eq!((none, finds, pauses), (None, 5, 4));

    let (mut finds, mut pauses) = (0, 0);
    let third = retry_lookup(
        || {
            finds += 1;
            (finds == 3).then_some(finds)
        },
        || pauses += 1,
    );
    assert_eq!((third, finds, pauses), (Some(3), 3, 2));
}

/// Set in the processes [`run_alone`] starts: the only ones in which the
/// test it names does anything.
const ALONE: &str = "TORRENTD_TEST_KS_ALONE";

/// Run the ignored test `test` in this test binary again, as a process of
/// its own with [`ALONE`] set, after `setup` has shaped its command, and
/// require that it ran and passed.
fn run_alone(test: &str, setup: impl FnOnce(&mut std::process::Command)) {
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args([test, "--exact", "--ignored", "--test-threads=1"])
        .env(ALONE, "1");
    setup(&mut cmd);
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "the filter ran no test: {stdout}"
    );
}

/// On a host where `nft` does not run, `--check-config` says so: a process
/// whose `PATH` names only an empty directory finds no `nft`. Where `nft`
/// is installed, as the netns suite needs, this is the only test in which
/// it is absent.
#[test]
fn nft_is_unavailable_where_it_is_not_on_the_path() {
    let empty = tempfile::tempdir().unwrap();
    run_alone("vpn::killswitch::tests::host::nft_off_the_path", |cmd| {
        cmd.env("PATH", empty.path());
    });
}

#[test]
#[ignore = "run by nft_is_unavailable_where_it_is_not_on_the_path"]
fn nft_off_the_path() {
    if std::env::var_os(ALONE).is_none() {
        return;
    }
    assert!(!nft_available());
}

/// The uid the inner process of [`the_current_uid_is_not_assumed_to_be_root`]
/// runs as.
const INNER_UID: u32 = 1234;

/// The effective uid is read, not assumed: in a user namespace mapping this
/// process's uid to [`INNER_UID`], the uid read is that one. The netns
/// suites run as uid 0 in their namespace, where reading 0 and assuming it
/// cannot be told apart.
#[test]
#[ignore = "needs an unprivileged user namespace, as the netns suite has"]
fn the_current_uid_is_not_assumed_to_be_root() {
    use std::os::unix::process::CommandExt;

    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let map = format!("{INNER_UID} {} 1\n", unsafe { libc::geteuid() });
    run_alone(
        "vpn::killswitch::tests::host::current_uid_in_a_user_namespace",
        |cmd| {
            // SAFETY: between fork and exec the child calls only `unshare`,
            // `open`, `write` and `close`, each async-signal-safe, on a path
            // and a buffer made before the fork.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let fd = libc::open(c"/proc/self/uid_map".as_ptr(), libc::O_WRONLY);
                    if fd < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let wrote = libc::write(fd, map.as_ptr().cast(), map.len());
                    libc::close(fd);
                    if wrote < 0 || wrote as usize != map.len() {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        },
    );
}

#[test]
#[ignore = "run by the_current_uid_is_not_assumed_to_be_root"]
fn current_uid_in_a_user_namespace() {
    if std::env::var_os(ALONE).is_none() {
        return;
    }
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    assert_eq!(unsafe { libc::geteuid() }, INNER_UID);
    assert_eq!(current_uid().unwrap(), INNER_UID);
}
