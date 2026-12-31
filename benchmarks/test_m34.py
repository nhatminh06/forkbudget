"""Bounded fixture tests for the single-threaded M3.4 prefork worker."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import m34


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "workloads" / "prefork.c"


def initial_byte(seed, offset):
    return (seed + offset * 131 + (offset >> 12) * 17) & 0xff


def branch_seed(seed, branch):
    return (seed + (branch + 1) * 0x9e3779b9) & ((1 << 64) - 1)


def reference(seed, branch, size, page_size, write_pages):
    pages = size // page_size
    branch_id = branch_seed(seed, branch)
    stride = (branch_id % pages) or 1
    while pages > 1 and __import__("math").gcd(stride, pages) != 1:
        stride = (stride + 1) % pages or 1
    start = (branch_id >> 17) % pages
    touched = {(start + i * stride) % pages for i in range(write_pages)}
    value = (branch * 29 + 0x5b) & 0xff
    checksum = 0xcbf29ce484222325
    for offset in range(size):
        byte = initial_byte(seed, offset)
        if offset % page_size == 0 and offset // page_size in touched:
            byte ^= value
        checksum = ((checksum ^ byte) * 0x100000001b3) & ((1 << 64) - 1)
    initial = 0xcbf29ce484222325
    for offset in range(size):
        initial = ((initial ^ initial_byte(seed, offset)) * 0x100000001b3) & ((1 << 64) - 1)
    return branch_id, checksum, len(touched), initial


class PreforkWorkerTests(unittest.TestCase):
    def test_independent_mapping_checks_exclude_parent_without_target_mapping(self):
        processes = [
            {"id": -1, "target_mapping": {"available": False}},
            {"id": 0, "target_mapping": {"available": True}},
            {"id": 1, "target_mapping": {"available": True}},
        ]
        selected = m34.target_mapping_processes(processes, "independent")
        self.assertEqual([p["id"] for p in selected], [0, 1])
        self.assertEqual(m34.target_mapping_processes(processes, "prefork"), processes)

    def test_cgroup_report_and_proc_paths_resolve_to_same_job_directory(self):
        job = "/sys/fs/cgroup/user.slice/user-1000.slice/job-1"
        encoded = job.encode().hex()
        self.assertEqual(m34.reported_job_path({"job_path_hex": encoded}), job)
        self.assertEqual(m34.proc_cgroup_fs_path("/user.slice/user-1000.slice/job-1"), job)
        with self.assertRaises(ValueError):
            m34.reported_job_path({"job_path_hex": b"/wrong/root/job-1".hex()})

    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="forkbudget-m34-test-")
        cls.binary = Path(cls.temporary.name) / "prefork"
        cls.test_binary = Path(cls.temporary.name) / "prefork-test-hooks"
        subprocess.run([
            "gcc", "-std=c17", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
            str(SOURCE), "-o", str(cls.binary),
        ], check=True, capture_output=True, text=True)
        subprocess.run([
            "gcc", "-DM34_TESTING", "-std=c17", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
            str(SOURCE), "-o", str(cls.test_binary),
        ], check=True, capture_output=True, text=True)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def run_worker(self, mode, pages, *, size_mib=1, pattern=None, operations=None):
        command = [
            self.binary, "--mode", mode, "--size-mib", str(size_mib), "--branches", "2",
            "--write-pages", str(pages), "--seed", "3304",
        ]
        if pattern is not None:
            command += ["--pattern", pattern]
        if operations is not None:
            command += ["--write-ops", str(operations)]
        result = subprocess.run([
            *command,
        ], check=False, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_prefork_and_independent_outputs_match_independent_reference(self):
        prefork = self.run_worker("prefork", 7)
        independent = self.run_worker("independent", 7)
        self.assertEqual(prefork["page_size"], 4096)
        self.assertEqual(prefork["mapping_bytes"], 1024 * 1024)
        self.assertEqual(prefork["parent_initial_checksum"], prefork["parent_final_checksum"])
        self.assertEqual(len(prefork["branches"]), 2)
        self.assertEqual(len({branch["pid"] for branch in prefork["branches"]}), 2)
        self.assertTrue(all(branch["pgid"] == prefork["process_group_id"]
                            for branch in prefork["branches"]))
        self.assertTrue(all(branch["reaped"] for branch in prefork["branches"]))
        for branch_id, branch in enumerate(prefork["branches"]):
            expected_seed, expected_checksum, expected_pages, expected_initial = reference(
                3304, branch_id, 1024 * 1024, 4096, 7)
            self.assertEqual(int(branch["seed"]), expected_seed)
            self.assertEqual(branch["checksum"], f"{expected_checksum:016x}")
            self.assertEqual(branch["initial_checksum"], f"{expected_initial:016x}")
            self.assertEqual(branch["write_ops"], 7)
            self.assertEqual(branch["bytes_written"], 7)
            self.assertEqual(branch["distinct_pages"], expected_pages)
        self.assertEqual(
            [b["checksum"] for b in prefork["branches"]],
            [b["checksum"] for b in independent["branches"]],
        )
        self.assertEqual(independent["mode"], "independent")
        phases = {item["phase"]: item for item in prefork["observations"]}
        self.assertEqual(list(phases), ["before_allocation", "after_initialization",
                                        "children_ready", "children_written", "children_reaped",
                                        "after_cleanup"])
        ready = phases["children_ready"]["processes"]
        written = phases["children_written"]["processes"]
        self.assertTrue(all("available" in item["rollup"] and
                            "rss_kib" in item["rollup"] for item in ready))
        for branch_id in (0, 1):
            before = ready[branch_id + 1]["target_mapping"]
            after = written[branch_id + 1]["target_mapping"]
            if before["available"] and after["available"]:
                self.assertEqual(before["rss_kib"], 1024)
                self.assertGreaterEqual(before["shared_dirty_kib"], 1024)
                self.assertGreaterEqual(after["private_dirty_kib"] -
                                         before["private_dirty_kib"], 7 * 4)
                self.assertEqual(after["anon_huge_pages_kib"], 0)
        self.assertTrue(all("available" in item["cgroup"] for item in phases.values()))
        self.assertTrue(all(not item["target_mapping"]["available"]
                            for item in phases["after_cleanup"]["processes"]))

    def test_read_only_and_full_page_selection_counts(self):
        read_only = self.run_worker("prefork", 0)
        full = self.run_worker("prefork", 256)
        self.assertTrue(all(b["write_ops"] == 0 and b["bytes_written"] == 0
                            for b in read_only["branches"]))
        self.assertTrue(all(b["write_ops"] == 256 and b["distinct_pages"] == 256
                            for b in full["branches"]))

    def test_pattern_modes_keep_equal_operation_and_distinct_page_counts(self):
        import m35
        reports = [self.run_worker("prefork", 16, pattern=pattern, operations=32)
                   for pattern in ("sequential", "scattered", "repeated-hot")]
        for pattern, report in zip(("sequential", "scattered", "repeated-hot"), reports):
            with self.subTest(pattern=pattern):
                self.assertEqual(report["pattern"], pattern)
                self.assertEqual(report["write_ops_per_branch"], 32)
                for branch_id, branch in enumerate(report["branches"]):
                    self.assertEqual(branch["write_ops"], 32)
                    self.assertEqual(branch["bytes_written"], 32)
                    self.assertEqual(branch["distinct_pages"], 16)
                    self.assertGreaterEqual(branch["write_duration_ns"], 0)
                    derived, initial, final, distinct = m35.expected_branch(
                        3304, branch_id, 1024 * 1024, 4096, pattern, 16, 32)
                    self.assertEqual(int(branch["seed"]), derived)
                    self.assertEqual(branch["initial_checksum"], initial)
                    self.assertEqual(branch["checksum"], final)
                    self.assertEqual(branch["distinct_pages"], distinct)
                    order = m35.write_sequence(pattern, 256, 16, 32, derived)
                    self.assertEqual(branch["page_order_hash"], m35.page_order_hash(order))

    def test_worker_reports_final_cleanup_and_monotonic_observation_times(self):
        report = self.run_worker("prefork", 8)
        observations = report["observations"]
        self.assertEqual(observations[-1]["phase"], "after_cleanup")
        times = [phase["monotonic_ns"] for phase in observations]
        self.assertEqual(times, sorted(times))
        self.assertTrue(all(not process["target_mapping"]["available"]
                            for process in observations[-1]["processes"]))
        self.assertIn("memory_swap_current_bytes", observations[-1]["cgroup"])

    def test_worker_accepts_bounded_32_mib_mapping(self):
        report = self.run_worker("prefork", 0, size_mib=32)
        self.assertEqual(report["mapping_bytes"], 32 * 1024 * 1024)
        self.assertEqual(report["branches_count"], 2)
        self.assertTrue(all(branch["distinct_pages"] == 0 for branch in report["branches"]))

    def test_configuration_rejects_unbounded_or_malformed_values(self):
        for args in (("--branches", "5"), ("--branches", "0"),
                     ("--size-mib", "33"), ("--write-pages", "257"),
                     ("--seed", "-1"), ("--mode", "exec"),
                     ("--pattern", "unknown"), ("--write-ops", "-1"),
                     ("--write-ops", "1")):
            command = [self.binary, "--mode", "prefork", "--size-mib", "1",
                       "--branches", "1", "--write-pages", "0", "--seed", "1", *args]
            result = subprocess.run(command, check=False, capture_output=True, text=True,
                                    timeout=3)
            self.assertNotEqual(result.returncode, 0, args)

    def test_partial_fork_failure_reaps_every_created_child(self):
        result = subprocess.run([
            self.test_binary, "--mode", "prefork", "--size-mib", "1", "--branches", "4",
            "--write-pages", "1", "--seed", "5",
        ], env={**__import__("os").environ, "M34_TEST_FAIL_FORK_AFTER": "1"},
            check=False, capture_output=True, text=True, timeout=3)
        self.assertEqual(result.returncode, 2)
        self.assertIn("fork: Resource temporarily unavailable", result.stderr)
        self.assertIn("m34_test_reaped=1", result.stderr)

    def test_unexpected_early_child_exit_stops_and_reaps_the_fanout(self):
        result = subprocess.run([
            self.test_binary, "--mode", "prefork", "--size-mib", "1", "--branches", "2",
            "--write-pages", "1", "--seed", "5",
        ], env={**__import__("os").environ, "M34_TEST_EXIT_CHILD": "1"},
            check=False, capture_output=True, text=True, timeout=3)
        self.assertEqual(result.returncode, 2)
        self.assertIn("child readiness", result.stderr)
        self.assertIn("m34_test_reaped=2", result.stderr)

    def test_cooperative_parent_termination_reaps_children(self):
        result = subprocess.run([
            self.test_binary, "--mode", "prefork", "--size-mib", "1", "--branches", "2",
            "--write-pages", "1", "--seed", "5",
        ], env={**__import__("os").environ, "M34_TEST_SIGNAL_AFTER_READY": "1"},
            check=False, capture_output=True, text=True, timeout=3)
        self.assertEqual(result.returncode, 2)
        self.assertIn("m34_test_reaped=2", result.stderr)

    def test_preserved_scope_prefix_revalidates_offline_for_continuation(self):
        first = ROOT / "evidence" / "m34-prefix-a.jsonl"
        segment = ROOT / "evidence" / "m34-prefix-b.jsonl"
        if not first.is_file() or not segment.is_file():
            self.skipTest("preserved approved M3.4 host observations are unavailable")
        prefix = m34.validate_preserved_prefix(
            [first, segment],
            "5f8dbad97938a1abd770fd27a2a56f257c708473d7ee1bdced0cac429dc3cdbb",
            "3ce83d6458a1060a0fc1051f2b0d2467900a7a2a999efcf051bc651d194d745a",
            __import__("os").sysconf("SC_PAGESIZE"),
            json.loads(first.read_text().splitlines()[0])["sha256"]["source"],
        )
        self.assertEqual(prefix["verified_scopes"], 5)
        self.assertEqual(prefix["last_index"], 4)
        self.assertEqual(prefix["cases"][-1]["case"], "moderate-baseline")

    def test_continuation_plan_preserves_original_order_after_completed_prefix(self):
        complete = m34.plan(4096)
        one_prior = m34.continuation_plan(4096)
        five_prior = m34.continuation_plan(4096, 5)
        self.assertEqual(one_prior, complete[1:])
        self.assertEqual(len(one_prior), 14)
        self.assertEqual(one_prior[0], ("prefork", "sparse", 16, 0, 340400))
        self.assertEqual(five_prior, complete[5:])
        self.assertEqual(len(five_prior), 10)
        self.assertEqual(five_prior[0], ("prefork", "read-only", 0, 1, 340401))

    def test_live_plan_is_small_matched_and_keeps_exact_resource_bounds(self):
        cells = m34.plan(4096)
        self.assertEqual(len(cells), 15)
        self.assertEqual({cell[1] for cell in cells},
                         {"read-only", "sparse", "moderate", "full", "moderate-baseline"})
        for rep in range(3):
            current = [cell for cell in cells if cell[3] == rep]
            self.assertEqual(len(current), 5)
            matched = [cell for cell in current if cell[1] in ("moderate", "moderate-baseline")]
            self.assertEqual({(cell[2], cell[4]) for cell in matched}, {(256, 340400 + rep)})
        self.assertEqual((m34.WORKER_MIB, m34.FANOUT, m34.CPU_MAX, m34.MEMORY_MAX, m34.PIDS_MAX),
                         (4, 2, "100000/100000", 128 * 1024**2, 16))
        command = m34.systemd_command("forkbudget-m34-1790000000000000000.scope",
                                      "prefork", 256, 340400)
        self.assertIn("FORKBUDGET_LIMITS_LIVE=1", command)
        self.assertIn("--memory-max", command)
        self.assertIn("--pids-max", command)
        self.assertIn("--", command)


if __name__ == "__main__":
    unittest.main()
