import unittest
import os
import subprocess
import qualify as q

class MeasurementTests(unittest.TestCase):
    def test_retention_discards_overflow_but_counts_production(self):
        capture = q.Capture(4)
        capture.feed(b"abc")
        capture.feed(b"def")
        self.assertEqual(bytes(capture.data), b"abcd")
        self.assertEqual(capture.total, 6)
        self.assertTrue(capture.truncated)

    def test_exact_limit_is_not_truncation(self):
        capture = q.Capture(4)
        capture.feed(b"abcd")
        self.assertFalse(capture.truncated)

    def test_reference_is_a_fixed_width_recurrence(self):
        self.assertEqual(q.reference(0), 0x123456789abcdef)
        x = 0x123456789abcdef
        expected = ((x * 6364136223846793005 + 1442695040888963407) ^ (x >> 17)) & ((1 << 64) - 1)
        self.assertEqual(q.reference(1), expected)

    def test_statistics_and_pairing_keep_repetitions_distinct(self):
        self.assertEqual(q.stats([1, 2, 3])["median"], 2)
        a = [{"repetition": 1, "wall_ms": 2}, {"repetition": 2, "wall_ms": 4}]
        b = [{"repetition": 2, "wall_ms": 8}, {"repetition": 1, "wall_ms": 6}]
        pairs = q.paired(a, b)
        self.assertEqual(pairs["difference_ms"], [4, 4])
        self.assertEqual(pairs["ratio"], [3, 2])

    def test_zombie_is_not_a_live_zero_rss_sample(self):
        process = subprocess.Popen(['/usr/bin/true'], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
            self.assertIsNone(q.sample(process.pid))
        finally:
            process.wait(timeout=1)

    def test_rejects_missing_terminal_and_output_corruption(self):
        report = {"accepted_jobs": 1, "started_jobs": 1, "successful_jobs": 1,
                  "failed_jobs": 0, "timed_out_jobs": 0, "cancelled_jobs": 0,
                  "max_concurrent_jobs": 1, "concurrency": 1, "elapsed_ms": 1, "jobs": []}
        with self.assertRaises(AssertionError): q.groups_batch.verify_summary(report, 1)
        with self.assertRaises(AssertionError): q.check_output("B1", b"bad", b"", 0, 0)

if __name__ == "__main__": unittest.main()
