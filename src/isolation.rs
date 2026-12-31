//! Explicit controlled-workload profile. Kernel mutations are opt-in helper only.
use std::io;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    User,
    Mapping,
    Mount,
    Root,
    Finalize,
}
pub fn establish(mut operation: impl FnMut(Stage) -> io::Result<()>) -> io::Result<()> {
    for s in [
        Stage::User,
        Stage::Mapping,
        Stage::Mount,
        Stage::Root,
        Stage::Finalize,
    ] {
        operation(s)?;
    }
    Ok(())
}
pub fn profile(name: &str) -> io::Result<()> {
    if name == "user-mount" {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported isolation profile; only user-mount is implemented",
        ))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_minimum_profile() {
        assert!(profile("user-mount").is_ok());
        for p in ["", "auto", "pid", "network", "chroot", "none"] {
            assert!(profile(p).is_err());
        }
    }
    #[test]
    fn every_setup_failure_prevents_exec() {
        let stages = [
            Stage::User,
            Stage::Mapping,
            Stage::Mount,
            Stage::Root,
            Stage::Finalize,
        ];
        for fail in stages {
            let mut seen = vec![];
            let mut exec = false;
            let r = establish(|s| {
                seen.push(s);
                if s == fail {
                    Err(io::Error::from_raw_os_error(libc::EPERM))
                } else {
                    Ok(())
                }
            });
            if r.is_ok() {
                exec = true;
            }
            assert!(!exec);
            assert_eq!(seen.last(), Some(&fail));
            assert_eq!(
                seen.len(),
                stages.iter().position(|s| *s == fail).unwrap() + 1
            );
        }
    }
    #[test]
    fn successful_order_finishes_before_exec() {
        let mut seen = vec![];
        establish(|s| {
            seen.push(s);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            seen,
            [
                Stage::User,
                Stage::Mapping,
                Stage::Mount,
                Stage::Root,
                Stage::Finalize
            ]
        );
    }
}

pub fn setup_failure(data: &[u8]) -> io::Error {
    let malformed = || io::Error::other("malformed private isolation failure record");
    if data.len() != 5 {
        return malformed();
    }
    let name = match data[0] {
        0 => "User",
        1 => "Mapping",
        2 => "Mount",
        3 => "Root",
        4 => "Finalize",
        5 => "MountPrivate",
        6 => "RootBind",
        7 => "RootReadonlyRemount",
        8 => "WorkspaceTmpfs",
        9 => "WorkspaceOverlay",
        _ => return malformed(),
    };
    let errno = i32::from_ne_bytes(data[1..].try_into().unwrap());
    if errno <= 0 {
        return malformed();
    }
    io::Error::other(format!(
        "isolation setup failed phase={name} errno={errno}: {}",
        io::Error::from_raw_os_error(errno)
    ))
}

pub fn helper_failure(data: &[u8]) -> io::Error {
    let malformed = || io::Error::other("malformed private helper failure record");
    if data.len() != 5 {
        return malformed();
    }
    let stage = match data[0] {
        0 => "StatusFd",
        1 => "Arguments",
        7 => "OverlayFd",
        _ => return malformed(),
    };
    let errno = i32::from_ne_bytes(data[1..].try_into().unwrap());
    if errno <= 0 {
        return malformed();
    }
    io::Error::other(format!(
        "trusted helper failed stage={stage} errno={errno}: {}",
        io::Error::from_raw_os_error(errno)
    ))
}
#[cfg(test)]
mod status_tests {
    use super::*;
    #[test]
    fn failed_setup_retains_phase_and_errno() {
        for (phase, name) in [
            (0, "User"),
            (1, "Mapping"),
            (2, "Mount"),
            (3, "Root"),
            (4, "Finalize"),
        ] {
            let mut data = vec![phase];
            data.extend(libc::EPERM.to_ne_bytes());
            let message = setup_failure(&data).to_string();
            assert!(message.contains(name), "{message}");
            assert!(message.contains("errno=1"));
        }
    }
    #[test]
    fn mount_failure_identifies_exact_operation() {
        for (code, name) in [
            (5, "MountPrivate"),
            (6, "RootBind"),
            (7, "RootReadonlyRemount"),
            (8, "WorkspaceTmpfs"),
        ] {
            let mut record = vec![code];
            record.extend(libc::EINVAL.to_ne_bytes());
            let error = setup_failure(&record).to_string();
            assert!(error.contains(name), "{error}");
            assert!(error.contains("errno=22"));
        }
    }
    #[test]
    fn malformed_setup_failure_is_explicit() {
        for data in [b"".as_slice(), b"I", b"\xffabcd", b"\x01\0\0\0\0"] {
            assert!(setup_failure(data).to_string().contains("malformed"));
        }
    }

    #[test]
    fn helper_failure_retains_bounded_stage_and_errno() {
        for (stage, name) in [(0, "StatusFd"), (1, "Arguments"), (7, "OverlayFd")] {
            let mut data = vec![stage];
            data.extend(libc::EPERM.to_ne_bytes());
            let message = helper_failure(&data).to_string();
            assert!(message.contains(&format!("stage={name}")), "{message}");
            assert!(message.contains("errno=1"), "{message}");
        }
    }

    #[test]
    fn malformed_helper_failure_is_explicit() {
        for data in [b"".as_slice(), b"X", b"\xffabcd", b"\x01\0\0\0\0"] {
            assert!(helper_failure(data).to_string().contains("malformed"));
        }
    }
}

/// Re-resolve the pinned workspace in the current namespace, and again after
/// stacking its bind mount. Open fds/cwd can retain a different namespace's mount.
pub fn bind_workspace_view(
    mut reenter: impl FnMut() -> io::Result<()>,
    bind: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    reenter()?;
    bind()?;
    reenter()
}
#[cfg(test)]
mod bind_tests {
    use super::*;
    use std::cell::Cell;
    #[test]
    fn inherited_mount_reference_is_reentered_before_bind() {
        let current_namespace = Cell::new(false);
        let stacked = Cell::new(false);
        let entries = Cell::new(0);
        bind_workspace_view(
            || {
                current_namespace.set(true);
                entries.set(entries.get() + 1);
                Ok(())
            },
            || {
                if !current_namespace.get() {
                    return Err(io::Error::from_raw_os_error(libc::EINVAL));
                }
                stacked.set(true);
                current_namespace.set(false);
                Ok(())
            },
        )
        .unwrap();
        assert!(stacked.get() && current_namespace.get());
        assert_eq!(entries.get(), 2);
    }
    #[test]
    fn invalid_workspace_prevents_any_bind() {
        let called = Cell::new(false);
        assert!(
            bind_workspace_view(
                || Err(io::Error::other("identity mismatch")),
                || {
                    called.set(true);
                    Ok(())
                }
            )
            .is_err()
        );
        assert!(!called.get());
    }
    #[test]
    fn failed_bind_does_not_continue_to_remount() {
        let entries = Cell::new(0);
        let result = bind_workspace_view(
            || {
                entries.set(entries.get() + 1);
                Ok(())
            },
            || Err(io::Error::from_raw_os_error(libc::EPERM)),
        );
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EPERM));
        assert_eq!(entries.get(), 1);
    }
}
