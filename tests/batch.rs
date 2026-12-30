use std::process::Command;

fn scenario(name: &str) {
    let output = Command::new("/usr/bin/timeout")
        .args([
            "--signal=KILL",
            "15s",
            "/usr/bin/python3",
            "tests/support/batch.py",
            name,
            env!("CARGO_BIN_EXE_forkbudget"),
        ])
        .output()
        .expect("bounded batch driver must start");
    assert!(
        output.status.success(),
        "{name}: {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn multiple_jobs_default_to_two_concurrent_groups() {
    scenario("default");
}
#[test]
fn concurrency_one_is_serial() {
    scenario("one");
}
#[test]
fn concurrency_two_runs_real_overlapping_processes() {
    scenario("two");
}
#[test]
fn concurrency_four_is_the_allowed_maximum() {
    scenario("four");
}
#[test]
fn fifo_admission_is_observable_in_fixture_events() {
    scenario("fifo");
}
#[test]
fn invalid_concurrency_is_rejected_before_start() {
    scenario("invalid");
}
#[test]
fn batch_capacity_rejects_every_job_atomically() {
    scenario("overfull");
}
#[test]
fn configured_queue_capacity_is_enforced() {
    scenario("queue");
}
#[test]
fn a_failed_job_does_not_corrupt_successful_jobs() {
    scenario("failure");
}
#[test]
fn spawn_failure_is_independent_and_not_counted_as_started() {
    scenario("spawn");
}
#[test]
fn deadlines_are_per_job_and_do_not_block_other_progress() {
    scenario("timeout");
}
#[test]
fn simultaneous_captures_remain_separate_and_bounded() {
    scenario("truncation");
}
#[test]
fn cancellation_prevents_queued_start_and_cancels_active_groups() {
    scenario("cancel");
}
#[test]
fn supervisor_sigterm_cancels_several_jobs() {
    scenario("term");
}
#[test]
fn fast_exit_cancellation_races_have_unique_terminal_results() {
    scenario("race");
}
#[test]
fn maximum_total_batch_is_accepted() {
    scenario("capacity");
}
#[test]
fn malformed_final_record_prevents_the_first_job_from_starting() {
    scenario("validation");
}
#[test]
fn empty_and_non_unicode_arguments_have_unambiguous_output() {
    scenario("bytes");
}
#[test]
fn complete_input_contract_is_validated_before_admission() {
    scenario("input-contract");
}
#[test]
fn repeated_batches_leave_no_recorded_running_survivors() {
    for _ in 0..3 {
        scenario("two");
    }
}
