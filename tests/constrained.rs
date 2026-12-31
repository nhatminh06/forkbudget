use std::process::Command;
fn constrained(args: &[&str]) -> std::process::Output {
    Command::new("/usr/bin/timeout")
        .args([
            "--signal=KILL",
            "8s",
            env!("CARGO_BIN_EXE_forkbudget"),
            "constrained",
        ])
        .args(args)
        .env_remove("FORKBUDGET_LIMITS_LIVE")
        .output()
        .unwrap()
}
#[test]
fn invalid_settings_never_launch_a_workload() {
    for args in [
        vec!["--cpu-max", "0/100000", "--", "/usr/bin/true"],
        vec!["--memory-max", "128MiB", "--", "/usr/bin/true"],
        vec!["--pids-max", "0", "--", "/usr/bin/true"],
    ] {
        let r = constrained(&args);
        assert_eq!(r.status.code(), Some(2));
        assert!(r.stdout.is_empty());
        assert!(String::from_utf8_lossy(&r.stderr).contains("configuration"));
    }
}
#[test]
fn explicit_opt_in_is_required() {
    let r = constrained(&[
        "--scope",
        "forkbudget-m22-1790000000.scope",
        "--cpu-max",
        "50000/100000",
        "--memory-max",
        "67108864",
        "--pids-max",
        "16",
        "--",
        "/usr/bin/true",
    ]);
    assert_eq!(r.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&r.stderr).contains("opt-in"));
}
#[test]
fn m34_worker_scope_is_exact_and_still_requires_live_opt_in() {
    let r = constrained(&[
        "--scope",
        "forkbudget-m34-1790000000.scope",
        "--cpu-max",
        "50000/100000",
        "--memory-max",
        "134217728",
        "--pids-max",
        "16",
        "--telemetry",
        "50",
        "--",
        "/usr/bin/true",
    ]);
    assert_eq!(r.status.code(), Some(2));
    let diagnostic = String::from_utf8_lossy(&r.stderr);
    assert!(diagnostic.contains("opt-in"), "{diagnostic}");
}

#[test]
fn m35_worker_scope_is_exact_and_still_requires_live_opt_in() {
    let r = constrained(&[
        "--scope",
        "forkbudget-m35-1790000000.scope",
        "--cpu-max",
        "100000/100000",
        "--memory-max",
        "134217728",
        "--pids-max",
        "16",
        "--telemetry",
        "50",
        "--",
        "/usr/bin/true",
    ]);
    assert_eq!(r.status.code(), Some(2));
    let diagnostic = String::from_utf8_lossy(&r.stderr);
    assert!(diagnostic.contains("opt-in"), "{diagnostic}");

    let malformed = constrained(&[
        "--scope",
        "forkbudget-m35-not-a-timestamp.scope",
        "--cpu-max",
        "100000/100000",
        "--memory-max",
        "134217728",
        "--pids-max",
        "16",
        "--telemetry",
        "50",
        "--",
        "/usr/bin/true",
    ]);
    assert_eq!(malformed.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("configuration"));
}

fn startup(scenario: &str) {
    let result = Command::new("/usr/bin/timeout")
        .args([
            "--signal=KILL",
            "8s",
            "/usr/bin/python3",
            "tests/support/startup.py",
            scenario,
            env!("CARGO_BIN_EXE_forkbudget"),
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{scenario}: {}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
#[test]
fn arbitrary_work_waits_for_release() {
    startup("success");
}
#[test]
fn failed_attachment_eof_prevents_exec() {
    startup("attachment-failure");
}
#[test]
fn cancelled_startup_prevents_exec() {
    startup("cancel");
}
#[test]
fn exec_failure_uses_private_status_not_child_stderr() {
    startup("exec-error");
}
#[test]
fn pre_readiness_helper_failure_reports_stage_and_errno() {
    startup("overlay-fd-failure");
}
#[test]
fn startup_preserves_literal_os_arguments() {
    startup("literal");
}
#[test]
fn exec_closes_status_fd_and_restores_null_stdin() {
    startup("fds");
}

#[test]
fn runner_preserves_blocked_preflight_without_starting_a_scope() {
    let code = r#"
import importlib.util,json,os,sys,tempfile
from pathlib import Path
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('enforcement',Path('tests/support/enforcement.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
with tempfile.TemporaryDirectory(prefix='forkbudget-preflight-') as directory:
    root=Path(directory)
    m.BINARY=root/'binary';m.BINARY.write_text('fixture')
    m.FIXTURE=root/'native';m.FIXTURE.write_text('fixture')
    def blocked():raise AssertionError('simulated host PSI stop')
    def forbidden(*args):raise RuntimeError('live scope must not start')
    m.headroom=blocked;m.run=forbidden
    output=root/'blocked.jsonl'
    sys.argv=['enforcement.py','--live-approved','--output',str(output)]
    os.environ['FORKBUDGET_M22_APPROVED']='1'
    try:m.main()
    except AssertionError as e:assert 'simulated host PSI stop' in str(e)
    else:raise AssertionError('blocked preflight unexpectedly passed')
    assert output.exists(), 'blocked preflight evidence was not preserved'
    rows=[json.loads(line) for line in output.read_text().splitlines()]
    assert len(rows)==1 and rows[0]['kind']=='preflight' and not rows[0]['valid']
    assert 'simulated host PSI stop' in rows[0]['error']
"#;
    let result = Command::new("/usr/bin/timeout")
        .args(["--signal=KILL", "8s", "/usr/bin/python3", "-c", code])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn telemetry_modes_are_explicit_and_require_live_opt_in() {
    for mode in [
        "final", "50", "100", "250", "proc100", "0", "1", "auto", "500",
    ] {
        let result = constrained(&[
            "--scope",
            "forkbudget-m22-1790000000.scope",
            "--cpu-max",
            "50000/100000",
            "--memory-max",
            "67108864",
            "--pids-max",
            "16",
            "--telemetry",
            mode,
            "--",
            "/usr/bin/true",
        ]);
        assert_eq!(result.status.code(), Some(2));
        let diagnostic = String::from_utf8_lossy(&result.stderr);
        if matches!(mode, "final" | "50" | "100" | "250" | "proc100") {
            assert!(diagnostic.contains("opt-in"), "{diagnostic}");
        } else {
            assert!(diagnostic.contains("telemetry"), "{diagnostic}");
        }
    }
}
