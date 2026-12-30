//! Ordinary tests reject bad profiles before any live cgroup or namespace write.
use std::process::Command;
fn invoke(extra: &[&str]) -> std::process::Output {
    let mut args = vec![
        "constrained",
        "--scope",
        "forkbudget-m23-1790000000.scope",
        "--cpu-max",
        "50000/100000",
        "--memory-max",
        "67108864",
        "--pids-max",
        "16",
    ];
    args.extend_from_slice(extra);
    args.extend(["--", "/fixture"]);
    Command::new(env!("CARGO_BIN_EXE_forkbudget"))
        .args(args)
        .env_remove("FORKBUDGET_LIMITS_LIVE")
        .env_remove("FORKBUDGET_ISOLATION_LIVE")
        .output()
        .unwrap()
}
#[test]
fn explicit_profile_requires_separate_opt_in() {
    let r = invoke(&[
        "--isolation",
        "user-mount",
        "--workspace-root",
        "/tmp",
        "--fixture",
        "/tmp/fixture",
    ]);
    assert_eq!(r.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&r.stderr).contains("opt-in"));
}
#[test]
fn unsupported_profile_is_not_downgraded() {
    let r = invoke(&["--isolation", "network"]);
    assert_eq!(r.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&r.stderr).contains("unsupported isolation profile"));
    assert!(r.stdout.is_empty());
}
#[test]
fn incomplete_profile_is_rejected() {
    for args in [
        vec!["--isolation", "user-mount"],
        vec!["--workspace-root", "/tmp"],
        vec!["--fixture", "/tmp/a"],
    ] {
        let r = invoke(&args);
        assert_eq!(r.status.code(), Some(2));
        assert!(r.stdout.is_empty());
    }
}
#[test]
fn cancellation_and_refusal_before_namespace_creation() {
    let r = Command::new("/usr/bin/timeout")
        .args([
            "--signal=KILL",
            "8s",
            "python3",
            "-B",
            "tests/support/isolation_startup.py",
            env!("CARGO_BIN_EXE_forkbudget"),
        ])
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
}
