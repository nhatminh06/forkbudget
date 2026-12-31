"""Offline tests for the M3.3 bounded pilot helpers."""
from pathlib import Path
import tempfile
import unittest
import m33


class CheckpointPilotTests(unittest.TestCase):
    def test_matrix_stays_inside_workspace_tree_limit(self):
        self.assertEqual(m33.SIZES_MIB, (1, 2, 4))
        self.assertEqual(len(m33.SCENARIOS) * m33.REPETITIONS * len(m33.SIZES_MIB), 75)
        self.assertLessEqual(max(m33.SIZES_MIB), 4)

    def test_resume_skips_valid_cells_and_preserves_failed_cells_for_fresh_preflight(self):
        previous = [dict(size_mib=1, scenario="unchanged", rep=0, valid=True),
                    dict(size_mib=1, scenario="unchanged", rep=1, valid=False)]
        scheduled = m33.pending(previous)
        self.assertEqual(len(scheduled), 74)
        self.assertNotIn((1, "unchanged", 0), scheduled)
        self.assertIn((1, "unchanged", 1), scheduled)

    def test_resume_can_combine_distinct_partial_runs_without_repeating_valid_cells(self):
        left = [dict(size_mib=1, scenario="unchanged", rep=0, valid=True)]
        right = [dict(size_mib=1, scenario="unchanged", rep=1, valid=True)]
        scheduled = m33.pending(left + right)
        self.assertEqual(len(scheduled), 73)
        self.assertNotIn((1, "unchanged", 0), scheduled)
        self.assertNotIn((1, "unchanged", 1), scheduled)

    def test_tree_oracle_matches_normalized_manifest_and_detects_change(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "file0").write_bytes(b"alpha")
            self.assertEqual(m33.validate_tree(root, {"file0": b"alpha"}),
                             m33.sha(b"f 0600 5 " + m33.sha(b"alpha").encode() + b" file0\n"))
            with self.assertRaises(AssertionError):
                m33.validate_tree(root, {"file0": b"changed"})

    def test_checkpoint_phase_diagnostics_are_parsed(self):
        previous = m33.BINARY
        try:
            with tempfile.TemporaryDirectory() as temporary:
                binary = Path(temporary) / "fake"
                binary.write_text("#!/bin/sh\nprintf '{\\\"ok\\\":true}\\n'\nprintf 'forkbudget checkpoint id=A copy_ns=1 verify_ns=2 sync_ns=3 publication_ns=4 cleanup_ns=5 total_ns=6\\n' >&2\n")
                binary.chmod(0o700)
                m33.BINARY = binary
                _, result, phases = m33.workspace("checkpoint", Path(temporary) / "store", "left", "A")
                self.assertTrue(result["ok"])
                self.assertEqual(phases["sync_ns"], 3)
                self.assertEqual(phases["publication_ns"], 4)
        finally:
            m33.BINARY = previous


if __name__ == "__main__":
    unittest.main()
