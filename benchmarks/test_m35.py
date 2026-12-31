"""Focused tests for M3.5 planning and result accounting."""
import unittest
import json
from pathlib import Path
import subprocess
import tempfile

import m35


class M35Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="forkbudget-m35-test-")
        cls.worker = Path(cls.temporary.name) / "prefork"
        source = Path(m35.ROOT) / "workloads" / "prefork.c"
        subprocess.run(["gcc", "-O2", "-std=c17", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                        str(source), "-o", str(cls.worker)], check=True, capture_output=True, text=True)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_plan_is_bounded_paired_and_avoids_duplicate_cells(self):
        cells = m35.plan(4096)
        self.assertEqual(len(cells), 100)
        unique = {(row["size_mib"], row["branches"], row["write_pages"], row["pattern"])
                  for row in cells}
        self.assertEqual(len(unique), 10)
        self.assertEqual(len({row["pair_id"] for row in cells}), 50)
        self.assertTrue(all(row["mode"] in {"prefork", "independent"} for row in cells))
        for pair_id in {row["pair_id"] for row in cells}:
            pair = [row for row in cells if row["pair_id"] == pair_id]
            self.assertEqual({row["mode"] for row in pair}, {"prefork", "independent"})
            self.assertEqual(pair[0]["seed"], pair[1]["seed"])

    def test_safe_envelope_covers_largest_selected_case_below_job_limit(self):
        envelope = m35.envelope(4096)
        self.assertEqual(envelope["max_target_bytes"], 64 * 1024**2)
        self.assertLess(envelope["max_target_bytes"] + envelope["overhead_reserve_bytes"],
                        m35.MEMORY_MAX)

    def test_write_sequence_preserves_equal_work_and_distinct_pages(self):
        for pattern in ("sequential", "scattered", "repeated-hot"):
            order = m35.write_sequence(pattern, pages=128, distinct=16, operations=32, seed=99)
            self.assertEqual(len(order), 32)
            self.assertEqual(len(set(order)), 16)
        hot = m35.write_sequence("repeated-hot", 128, 16, 32, 99)
        self.assertGreater(max(hot.count(page) for page in set(hot)), 2)

    def test_invalid_write_dimensions_and_missing_phase_are_rejected(self):
        for args in (("unknown", 128, 16, 32, 1), ("scattered", 128, 129, 130, 1),
                     ("sequential", 128, 16, 15, 1)):
            with self.assertRaises(ValueError):
                m35.write_sequence(*args)
        with self.assertRaises(ValueError):
            m35.observation_phases({"observations": [{"phase": "before_allocation"}]})

    def test_summary_excludes_incomplete_pairs(self):
        rows = [
            {"pair_id": "a", "cell": 0, "mode": "prefork", "duration_ns": 100, "valid": True,
             "size_mib": 16, "branches": 2, "write_pages": 32, "write_ops": 64,
             "pattern": "scattered", "seed": 1,
             "worker": {"observations": [], "branches": []}},
            {"pair_id": "a", "cell": 0, "mode": "independent", "duration_ns": 130, "valid": True,
             "size_mib": 16, "branches": 2, "write_pages": 32, "write_ops": 64,
             "pattern": "scattered", "seed": 1,
             "worker": {"observations": [], "branches": []}},
            {"pair_id": "b", "cell": 0, "mode": "prefork", "duration_ns": 200, "valid": True,
             "size_mib": 16, "branches": 2, "write_pages": 32, "write_ops": 64,
             "pattern": "scattered", "seed": 2,
             "worker": {"observations": [], "branches": []}},
        ]
        summary = m35.paired_summary(rows)
        self.assertEqual(summary["valid_pairs"], 1)
        self.assertEqual(summary["excluded_pairs"], 1)
        self.assertEqual(summary["duration_difference_ns"], [30])

    def test_checksum_mismatch_excludes_a_matched_pair(self):
        matching = {"id": 0, "seed": "9", "initial_checksum": "a", "checksum": "b",
                    "write_ops": 2, "bytes_written": 2, "distinct_pages": 1,
                    "page_order_hash": "c", "write_duration_ns": 10}
        other = {**matching, "checksum": "wrong"}
        rows = []
        for mode, branch, duration in (("prefork", matching, 100),
                                       ("independent", other, 110)):
            rows.append({"pair_id": "checksum", "cell": 0, "mode": mode, "valid": True,
                         "size_mib": 16, "branches": 1, "write_pages": 1,
                         "write_ops": 2, "pattern": "scattered", "seed": 8,
                         "duration_ns": duration, "worker": {"branches": [branch]}})
        summary = m35.paired_summary(rows)
        self.assertEqual(summary["valid_pairs"], 0)
        self.assertEqual(summary["excluded_pairs"], 1)

    def test_offline_analysis_preserves_failed_rows_and_excludes_their_pairs(self):
        plan = m35.plan(4096)
        failed = {**plan[0], "kind": "pilot", "page_size": 4096, "valid": False,
                  "error": "synthetic checksum failure",
                  "preflight": {"available_bytes": m35.MIN_AVAILABLE,
                                "target_free_bytes": m35.MIN_TARGET_FREE,
                                "pressure_full_avg10": {"memory": 0, "io": 0}}}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw = root / "raw.jsonl"
            raw.write_text(json.dumps({"kind": "metadata", "run_id": "test-run",
                                       "page_size": 4096, "plan": plan}) + "\n" +
                           json.dumps(failed) + "\n")
            summary = m35.analyze([raw], root / "analysis")
            self.assertEqual(summary["pairs"]["valid_pairs"], 0)
            self.assertEqual(summary["pairs"]["excluded_pairs"], 50)
            report = json.loads((root / "analysis" / "m35-pair-summary.json").read_text())
            self.assertEqual(report["invalid_scopes"], 1)
            self.assertEqual(report["unattempted_pairs"], 49)

    def test_complete_runner_validation_on_synthetic_paired_reports(self):
        plan = m35.plan(4096)
        path = "/user.slice/user-1000.slice/forkbudget-m35-synthetic.scope"
        job_path = "/sys/fs/cgroup" + path
        rows = []
        for template in plan[:2]:
            row = {**template, "kind": "pilot", "page_size": 4096, "valid": True,
                   "scope": f"synthetic-{template['mode']}.scope",
                   "scope_state": {"ActiveState": "inactive", "ControlGroup": ""},
                   "duration_ns": 100 if template["mode"] == "prefork" else 130,
                   "preflight": {"available_bytes": m35.MIN_AVAILABLE,
                                 "target_free_bytes": m35.MIN_TARGET_FREE,
                                 "pressure_full_avg10": {"memory": 0, "io": 0}}}
            command = [str(self.worker), "--mode", row["mode"], "--size-mib", str(row["size_mib"]),
                       "--branches", str(row["branches"]), "--write-pages", str(row["write_pages"]),
                       "--write-ops", str(row["write_ops"]), "--pattern", row["pattern"],
                       "--seed", str(row["seed"])]
            output = subprocess.run(command, check=True, capture_output=True, text=True, timeout=10)
            worker = json.loads(output.stdout)
            for phase in worker["observations"]:
                phase["cgroup"].update({"available": True, "scope": job_path,
                                        "memory_current_bytes": 64 * 1024**2,
                                        "pids_current": row["branches"] + 1
                                        if phase["phase"] in ("children_ready", "children_written") else 1})
                for process in phase["processes"]:
                    process["cgroup"] = {"available": True, "path": path}
            outer = {"outcome": "success", "cleanup_verified": True,
                     "membership_verified_before_release": True, "limits_readback_verified": True,
                     "exit_code": 0, "cpu_quota_us": 100000, "cpu_period_us": 100000,
                     "memory_max_bytes": m35.MEMORY_MAX, "memory_swap_max_bytes": 0,
                     "pids_max": m35.PIDS_MAX, "pids_current": 0,
                     "memory_swap_current_bytes": 0, "memory_peak_bytes": 64 * 1024**2,
                     "memory_events_local_delta": {"high": 0, "max": 0, "oom": 0, "oom_kill": 0},
                     "stdout_truncated": False, "stderr_truncated": False,
                     "stdout_incomplete": False, "stderr_incomplete": False,
                     "stdout_hex": (json.dumps(worker, separators=(",", ":")) + "\n").encode().hex(),
                     "job_path_hex": job_path.encode().hex()}
            row["outer"] = outer
            rows.append(row)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw = root / "raw.jsonl"
            raw.write_text("\n".join(json.dumps(item) for item in
                                      [{"kind": "metadata", "run_id": "synthetic-pair",
                                        "page_size": 4096, "plan": plan}, *rows]) + "\n")
            summary = m35.analyze([raw], root / "analysis")
            self.assertEqual(summary["pairs"]["valid_pairs"], 1)
            self.assertEqual(summary["pairs"]["excluded_pairs"], 49)
            self.assertTrue((root / "analysis" / "m35-summary.csv").is_file())
            self.assertTrue((root / "analysis" / "m35-paired-latency.svg").is_file())

    def test_page_accounting_uses_unique_pages_not_write_operations(self):
        self.assertEqual(m35.ideal_target_bytes(16, 2, 1024, 4096), 24 * 1024**2)
        self.assertEqual(m35.ideal_target_bytes(16, 2, 1024, 4096, independent=True),
                         32 * 1024**2)


if __name__ == "__main__":
    unittest.main()
