"""Exercise pilot ordering and validation with mocked scopes only."""
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import m24


class Pilot(unittest.TestCase):
    def test_plan_uses_alternating_pairs_and_removes_owned_fixtures(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'target').mkdir()
            (root / 'tests/support').mkdir(parents=True)
            (root / 'tests/support/enforcement.py').touch()
            # This test exercises ordering and cleanup without a prior live build.
            fixture = root / 'fixture'
            fixture.write_bytes(b'fixture')
            baseline = root / 'baseline'
            binary = root / 'binary'
            baseline.touch()
            binary.touch()
            real_digest = m24.digest

            def mock_digest(path):
                if path == fixture:
                    return '3f51ddeaf0a8cb1580b6757eb4012f44dfd569e0b40a53489cf8fa277b5d447f'
                return real_digest(path)

            out = io.StringIO()
            def mock_run(case, base, **options):
                self.assertTrue((base / 'peer/state').is_file())
                return dict(stdout='{}', valid=True, wall_ms=1.0, report={})
            with patch.object(m24, 'ROOT', root), patch.object(m24, 'environment', return_value={}), \
                 patch.object(m24, 'FIXTURE', fixture), patch.object(m24, 'BASELINE', baseline), \
                 patch.object(m24, 'BINARY', binary), patch.object(m24, 'digest', side_effect=mock_digest), \
                 patch.dict(m24.PLAN, fixture_bytes=fixture.stat().st_size), \
                 patch.object(m24.bench, 'headroom', return_value={}), \
                 patch.object(m24.isolate, 'run', side_effect=mock_run), \
                 patch.object(m24.isolate, 'validate'), patch.object(m24, 'check_report'), \
                 patch.object(m24.Path, 'relative_to', new=lambda path, root: Path(path.name)):
                m24.host(out, {})
            rows = [json.loads(line) for line in out.getvalue().splitlines()]
            cases = [row for row in rows if row['kind'] == 'case']
            self.assertEqual(len(cases), 86)
            self.assertEqual([r['case'] for r in cases[:8]], m24.isolate.CASES)
            for case, modes in m24.MODES.items():
                for rep in range(6):
                    actual = [r['mode'] for r in cases if r['case'] == case and r['repetition'] == rep]
                    self.assertEqual(actual, modes if rep % 2 == 0 else modes[::-1])
            self.assertTrue(rows[-1]['owned_root_absent'])
            self.assertEqual(list((root / 'target').iterdir()), [])

    def test_no_approval_stops_before_opening_output(self):
        with patch.dict('os.environ', {}, clear=True), \
             patch('sys.argv', ['m24.py','host','--output','unused']), \
             patch.object(m24, 'host') as host, patch('sys.stderr', io.StringIO()):
            with self.assertRaises(SystemExit):
                m24.main()
            host.assert_not_called()


if __name__ == '__main__':
    unittest.main()
