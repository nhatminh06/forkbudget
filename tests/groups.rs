use std::process::Command;

fn scenario(name: &str) {
    let output = Command::new("/usr/bin/timeout")
        .args([
            "--signal=KILL",
            "8s",
            "/usr/bin/python3",
            "tests/support/groups.py",
            name,
            env!("CARGO_BIN_EXE_forkbudget"),
        ])
        .output()
        .expect("bounded group fixture driver must start");
    assert!(
        output.status.success(),
        "{name}: status={}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn creates_a_dedicated_group() {
    scenario("normal");
}

#[test]
fn terminates_multiple_in_group_descendants_after_leader_exit() {
    scenario("descendants");
}

#[test]
fn times_out_a_group_with_descendants() {
    scenario("timeout");
}

#[test]
fn supervisor_sigint_requests_group_cancellation() {
    scenario("int");
}

#[test]
fn supervisor_sigterm_requests_group_cancellation() {
    scenario("term");
}

#[test]
fn permits_graceful_termination_before_final_sweep() {
    scenario("graceful");
}

#[test]
fn escalates_a_worker_ignoring_sigterm() {
    scenario("ignore");
}

#[test]
fn closes_descendant_held_pipes_without_detached_reader_threads() {
    scenario("held");
}

#[test]
fn repeated_fast_leaders_leave_no_running_members() {
    for _ in 0..3 {
        scenario("fast");
    }
}

#[test]
fn exit_and_cancellation_races_preserve_group_ownership() {
    for _ in 0..3 {
        scenario("race");
    }
}

#[test]
fn fixture_readiness_is_published_only_after_pid_contents() {
    scenario("ready-publication");
}
