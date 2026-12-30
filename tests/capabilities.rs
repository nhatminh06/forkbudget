use std::process::Command;
fn inspect(arguments: &[&str]) -> std::process::Output {
    Command::new("/usr/bin/timeout")
        .args(["--signal=KILL", "8s"])
        .arg(env!("CARGO_BIN_EXE_forkbudget"))
        .args(arguments)
        .output()
        .expect("capability CLI starts")
}
#[test]
fn inspection_never_claims_live_delegation() {
    let result = inspect(&["capabilities"]);
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(stdout.contains("delegation_verified=false"), "{stdout}");
    assert!(stdout.contains("enforcement_qualified=false"));
    if result.status.success() {
        assert!(stdout.contains("hierarchy_resolved=true"));
        assert!(stdout.contains("cgroups_version=2"));
        assert!(
            stdout.contains("delegation_status=blocked")
                || stdout.contains("delegation_status=unverified")
        );
    } else {
        assert_eq!(result.status.code(), Some(1));
        assert!(stdout.contains("capability_inspection=failed"));
        assert!(!result.stderr.is_empty());
    }
}
#[test]
fn inspection_rejects_extra_arguments() {
    let result = inspect(&["capabilities", "/arbitrary/root"]);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
}
