use std::process::Command;

fn probe(arguments: &[&str], opt_in: bool) -> std::process::Output {
    let mut command = Command::new("/usr/bin/timeout");
    command.args([
        "--signal=KILL",
        "8s",
        env!("CARGO_BIN_EXE_forkbudget"),
        "cgroup-probe",
    ]);
    command.args(arguments).env_remove("FORKBUDGET_CGROUP_LIVE");
    if opt_in {
        command.env("FORKBUDGET_CGROUP_LIVE", "1");
    }
    command.output().unwrap()
}

#[test]
fn live_probe_requires_explicit_flag_and_environment_opt_in() {
    for (arguments, opt_in) in [
        (&[][..], false),
        (&["--live"][..], false),
        (&[][..], true),
        (&["--live", "extra"][..], true),
    ] {
        let result = probe(arguments, opt_in);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("explicit opt-in"));
    }
}

#[test]
fn live_probe_refuses_an_unapproved_scope_before_mutation() {
    // Ordinary cargo test never invokes live mutation, even on a delegated host.
    let result = probe(&["--live", "--scope", "session-1.scope"], true);
    assert!(!result.status.success());
    assert!(!String::from_utf8_lossy(&result.stdout).contains("created="));
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("dedicated scope")
            || String::from_utf8_lossy(&result.stderr).contains("read-only")
    );
}

#[test]
fn controlled_fixture_exits_on_eof_without_membership_changes() {
    let result = Command::new("/usr/bin/timeout")
        .args([
            "--signal=KILL",
            "8s",
            env!("CARGO_BIN_EXE_forkbudget"),
            "cgroup-probe",
            "--fixture",
        ])
        .env("FORKBUDGET_PROBE_FIXTURE", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
}

#[test]
fn controlled_fixture_does_no_work_until_released() {
    use std::io::Write;
    let mut child = Command::new("/usr/bin/timeout")
        .args([
            "--signal=KILL",
            "8s",
            env!("CARGO_BIN_EXE_forkbudget"),
            "cgroup-probe",
            "--fixture",
        ])
        .env("FORKBUDGET_PROBE_FIXTURE", "1")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    assert!(child.try_wait().unwrap().is_none());
    child.stdin.take().unwrap().write_all(b"G").unwrap();
    assert!(child.wait().unwrap().success());
}
