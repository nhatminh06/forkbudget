use std::process::{Command, Output};

fn bounded_cli() -> Command {
    let mut command = Command::new("/usr/bin/timeout");
    command.args(["--signal=KILL", "8s", env!("CARGO_BIN_EXE_forkbudget")]);
    command
}

fn run(args: &[&str]) -> Output {
    bounded_cli().args(args).output().expect("CLI must start")
}

#[test]
fn help_explains_supported_options() {
    let output = run(&["--help"]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for expected in ["forkbudget", "Usage:", "--help", "--version"] {
        assert!(text.contains(expected), "missing {expected}");
    }
    assert!(output.stderr.is_empty());
}

#[test]
fn version_identifies_the_package() {
    let output = run(&["--version"]);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("forkbudget {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn no_arguments_displays_help() {
    let output = run(&[]);
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout).unwrap().contains("Usage:"));
    assert!(output.stderr.is_empty());
}

#[test]
fn unsupported_arguments_are_usage_errors() {
    for args in [["--unknown"], ["run"], [""]] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr).unwrap().contains("--help"));
    }
}

#[test]
fn extra_arguments_are_not_ignored() {
    for args in [["--help", "run"], ["--version", "--help"]] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[cfg(unix)]
#[test]
fn non_unicode_arguments_are_rejected_without_panicking() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let output = bounded_cli()
        .arg(OsString::from_vec(vec![0xff]))
        .output()
        .expect("CLI must start");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr).unwrap().contains("--help"));
}

fn summary(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr)
        .unwrap()
        .lines()
        .find(|line| line.starts_with("forkbudget run_id="))
        .expect("execution summary must be present")
}

fn field<'a>(output: &'a Output, key: &str) -> &'a str {
    summary(output)
        .split_whitespace()
        .find_map(|part| part.split_once('=').filter(|(name, _)| *name == key))
        .map(|(_, value)| value)
        .expect("summary field must be present")
}

#[test]
fn executes_a_successful_command_and_reports_identity_and_duration() {
    let output = run(&["run", "--", "/usr/bin/true"]);
    assert!(output.status.success());
    assert_eq!(field(&output, "outcome"), "success");
    assert_eq!(field(&output, "code"), "0");
    assert!(!field(&output, "run_id").is_empty());
    field(&output, "duration_ms").parse::<u128>().unwrap();
}

#[test]
fn preserves_nonzero_child_exit_status() {
    let output = run(&["run", "--", "/usr/bin/sh", "-c", "exit 7"]);
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(field(&output, "outcome"), "nonzero_exit");
    assert_eq!(field(&output, "code"), "7");
}

#[test]
fn missing_executable_is_a_spawn_failure() {
    let output = run(&["run", "--", "/forkbudget-m11-no-such-executable"]);
    assert_eq!(output.status.code(), Some(127));
    assert_eq!(field(&output, "outcome"), "spawn_error");
    assert!(output.stdout.is_empty());
}

#[test]
fn non_executable_program_is_a_different_spawn_failure() {
    let output = run(&["run", "--", "/"]);
    assert_eq!(output.status.code(), Some(126));
    assert_eq!(field(&output, "outcome"), "spawn_error");
}

#[test]
fn forwards_literal_argument_boundaries_without_shell_interpretation() {
    let output = run(&[
        "run",
        "--",
        "/usr/bin/printf",
        "<%s>",
        "a b",
        "",
        "*",
        "$HOME",
        "x;y",
        "--help",
        "--",
    ]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"<a b><><*><$HOME><x;y><--help><-->");
}

#[test]
fn captures_stdout_as_bytes() {
    let output = run(&["run", "--", "/usr/bin/printf", "hello\\n"]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"hello\n");
    assert_eq!(field(&output, "stdout_bytes"), "6");
    assert_eq!(field(&output, "stdout_truncated"), "false");
    assert_eq!(field(&output, "stdout_incomplete"), "false");
}

#[test]
fn captures_stderr_separately() {
    let output = run(&["run", "--", "/usr/bin/sh", "-c", "printf problem >&2"]);
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert!(output.stderr.starts_with(b"problem\n"));
    assert_eq!(field(&output, "stderr_bytes"), "7");
}

#[test]
fn drains_large_stdout_and_stderr_concurrently_with_bounded_capture() {
    let output = run(&[
        "run",
        "--",
        "/usr/bin/sh",
        "-c",
        "i=0; while [ \"$i\" -lt 256 ]; do printf '%01024d' 0; printf '%01024d' 0 >&2; i=$((i+1)); done",
    ]);
    assert!(output.status.success());
    assert_eq!(output.stdout, vec![b'0'; 65536]);
    assert!(output.stderr.starts_with(&vec![b'0'; 65536]));
    assert!(output.stderr.len() < 66560);
    for key in ["stdout_bytes", "stderr_bytes"] {
        assert_eq!(field(&output, key), "65536");
    }
    for key in ["stdout_truncated", "stderr_truncated"] {
        assert_eq!(field(&output, key), "true");
    }
    for key in ["stdout_incomplete", "stderr_incomplete"] {
        assert_eq!(field(&output, key), "false");
    }
}

#[test]
fn continues_draining_overflow_until_the_child_finishes() {
    let output = run(&[
        "run",
        "--",
        "/usr/bin/sh",
        "-c",
        "i=0; while [ \"$i\" -lt 256 ]; do printf '%01024d' 0; i=$((i+1)); done; printf after-overflow >&2",
    ]);
    assert!(output.status.success());
    assert_eq!(output.stdout.len(), 65536);
    assert!(output.stderr.starts_with(b"after-overflow\n"));
    assert_eq!(field(&output, "stdout_truncated"), "true");
}

#[test]
fn exactly_the_capture_limit_is_not_truncated() {
    let output = run(&[
        "run",
        "--",
        "/usr/bin/sh",
        "-c",
        "i=0; while [ \"$i\" -lt 64 ]; do printf '%01024d' 0; i=$((i+1)); done",
    ]);
    assert!(output.status.success());
    assert_eq!(output.stdout.len(), 65536);
    assert_eq!(field(&output, "stdout_truncated"), "false");
}

#[test]
fn classifies_signal_termination_separately_from_exit_codes() {
    let output = run(&["run", "--", "/usr/bin/sh", "-c", "kill -TERM \"$$\""]);
    assert_eq!(output.status.code(), Some(143));
    assert_eq!(field(&output, "outcome"), "signal");
    assert_eq!(field(&output, "code"), "none");
    assert_eq!(field(&output, "signal"), "15");
}

#[test]
fn times_out_kills_and_reaps_the_direct_child() {
    let started = std::time::Instant::now();
    let output = run(&[
        "run",
        "--",
        "/usr/bin/sh",
        "-c",
        "trap '' TERM; printf '%s' \"$$\"; exec /usr/bin/sleep 4",
    ]);
    assert_eq!(output.status.code(), Some(124));
    assert_eq!(field(&output, "outcome"), "timeout");
    assert_eq!(field(&output, "signal"), "9");
    let pid = std::str::from_utf8(&output.stdout)
        .unwrap()
        .parse::<u32>()
        .unwrap();
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    assert!(started.elapsed() >= std::time::Duration::from_millis(1500));
    assert!(started.elapsed() < std::time::Duration::from_secs(8));
}

#[test]
fn repeated_runs_reap_children_and_have_distinct_execution_ids() {
    let mut ids = std::collections::HashSet::new();
    for _ in 0..6 {
        let output = run(&["run", "--", "/usr/bin/sh", "-c", "printf '%s' \"$$\""]);
        assert!(output.status.success());
        let pid = std::str::from_utf8(&output.stdout)
            .unwrap()
            .parse::<u32>()
            .unwrap();
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        assert!(ids.insert(field(&output, "run_id").to_owned()));
    }
}

#[test]
fn requires_the_run_separator_and_a_nonempty_program() {
    for args in [
        vec!["run"],
        vec!["run", "--"],
        vec!["run", "/usr/bin/true"],
        vec!["run", "--", ""],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn child_stdin_is_eof_instead_of_inherited_input() {
    let output = run(&[
        "run",
        "--",
        "/usr/bin/sh",
        "-c",
        "if read -r line; then exit 9; fi",
    ]);
    assert!(output.status.success());
}

#[test]
fn forwards_non_unicode_child_arguments_losslessly() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let output = bounded_cli()
        .args(["run", "--", "/usr/bin/printf", "%s"])
        .arg(OsString::from_vec(vec![0xff, b' ', 0xfe]))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, [0xff, b' ', 0xfe]);
}
