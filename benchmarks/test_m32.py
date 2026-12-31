"""Offline protocol checks; no namespace creation or host changes."""
import json
from pathlib import Path
import subprocess
import sys
import unittest
import m32


class OverlayRunnerTests(unittest.TestCase):
    def test_overlays_never_accept_tmpfs_or_a_failed_mount(self):
        for actual in ("none", "full-copy", ""):
            with self.assertRaises(AssertionError):
                m32.verify_profile("overlay", {"backend_requested":"overlay", "backend_actual":actual,
                    "setup":"verified", "cleanup":"empty-and-pins-released"}, "tmpfs")
        with self.assertRaises(AssertionError):
            m32.verify_profile("overlay", {"backend_requested":"overlay","backend_actual":"overlay",
                "setup":"verified","cleanup":"unknown"}, "overlay")

    def test_backend_cleanup_is_not_overwritten_by_job_summary(self):
        stderr = ("forkbudget backend_requested=overlay branch_id=left\n"
                  "forkbudget backend_actual=overlay setup=verified execution=success "
                  "cleanup=empty-and-pins-released capture_ns=10\n"
                  "forkbudget constrained job_id=1 cleanup=verified\n")
        metrics = m32.metrics(stderr)
        m32.verify_profile("overlay", metrics, "overlay")
        self.assertEqual(metrics["cleanup"], "empty-and-pins-released")

    def test_balanced_pairs_share_input_and_revision(self):
        schedule=list(m32.pairs())
        self.assertEqual(len(schedule),10)
        self.assertEqual({x[0] for x in schedule},{"read","one"})
        for mode in ["read","one"]:
            jobs=[x for x in schedule if x[0]==mode]
            self.assertEqual(sorted(x[1] for x in jobs), list(range(5)))
            self.assertEqual(len(set(x[2] for x in jobs)),5)
            self.assertTrue(all(set(x[3])=={"overlay","full-copy"} for x in jobs))
            self.assertGreaterEqual(sum(x[3][0]=="overlay" for x in jobs),2)
            self.assertGreaterEqual(sum(x[3][0]=="full-copy" for x in jobs),2)

    def test_continuation_keeps_original_order_and_uses_27_new_scopes(self):
        self.assertEqual(m32.CONTINUATION_CASES, m32.CASES[1:])
        self.assertEqual(m32.CONTINUATION_CASES[0], ("workspace-a", "left"))
        self.assertEqual(m32.CONTINUATION_PLAN["scopes"], 27)
        self.assertEqual(m32.CONTINUATION_PLAN["paired"], m32.PLAN["paired"])

    def test_mixed_pair_checks_each_sibling_backend_state(self):
        initial = {"f00": b"original"}
        self.assertFalse(m32.verify_branch_state(
            {"backend": "full-copy", "state": "ready"}, initial, initial))
        self.assertTrue(m32.verify_branch_state(
            {"backend": "overlay", "state": "unmounted"}, initial, initial))

    def test_resume_plan_uses_only_the_unrun_original_pairs(self):
        self.assertEqual(m32.RESUME_PAIRS, list(m32.pairs())[1:])
        self.assertEqual(len(m32.RESUME_PAIRS), 9)
        self.assertEqual(m32.RESUME_PLAN["scopes"], 18)
        self.assertEqual(m32.RESUME_PLAN["cases"][0]["rep"], 1)
        self.assertEqual(m32.RESUME_PLAN["cases"][-1]["case"], "one")

    def test_preflight_resume_uses_only_the_unrun_schedule_tail(self):
        self.assertEqual(m32.RESUME_TAIL_PAIRS, m32.RESUME_PAIRS[3:])
        self.assertEqual(len(m32.RESUME_TAIL_PAIRS), 6)
        self.assertEqual(m32.RESUME_TAIL_PLAN["scopes"], 12)
        self.assertEqual(m32.RESUME_TAIL_PLAN["cases"][0]["rep"], 4)
        self.assertEqual(m32.RESUME_TAIL_PLAN["cases"][-1]["rep"], 4)

    def test_source_record_keeps_the_log_path_and_digest(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "run.jsonl"
            path.write_bytes(b"preserved run")
            self.assertEqual(m32.source_file_record(path), {
                "source_log": str(path), "source_sha256": m32.m31.digest(b"preserved run")})

    def test_no_real_authority_from_plan_or_only_flag(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"fresh"
            cmd=[sys.executable,"-B",str(Path(m32.__file__))]
            plan=subprocess.run(cmd,check=True,text=True,capture_output=True,env={})
            self.assertEqual(json.loads(plan.stdout)["scopes"],28)
            denied=subprocess.run(cmd+["--live-approved","--output",path],capture_output=True,env={})
            self.assertEqual(denied.returncode,2)
            self.assertFalse(path.exists())

    def test_failed_and_missing_pair_never_pass_summary(self):
        with self.assertRaises((ValueError,AssertionError)):
            m32.summary([])
        with self.assertRaises((ValueError,AssertionError)):
            m32.summary([{"valid":False}])
