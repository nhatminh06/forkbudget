"""No live kernel operations: mock all subprocess execution and pressure inputs."""
import contextlib
import errno
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import isolate

class RunnerTests(unittest.TestCase):
    def test_invalid_executable_requires_matching_errno_and_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / 'workspaces').mkdir()
            scope = 'forkbudget-m23-1800000000000000000.scope'
            report = dict(isolation_requested='user-mount', isolation_established=True,
                          pid_namespace=False, network_namespace=False,
                          workspace_cleanup_verified=True, cleanup_verified=True,
                          membership_verified_before_release=True, limits_readback_verified=True,
                          cpu_quota_us=50000, cpu_period_us=100000, memory_max_bytes=67108864,
                          memory_swap_max_bytes=0, pids_max=16, aggregate_memory_max_bytes=268435456,
                          aggregate_pids_max=32, pids_current=0, memory_swap_current_bytes=0,
                          stdout_truncated=False, stderr_truncated=False, stdout_incomplete=False,
                          stderr_incomplete=False, stdout_hex='', outcome='exec_error',
                          workspace_path_hex=str(base / 'workspaces/job-test').encode().hex(),
                          scope_path_hex=str(base / scope).encode().hex())
            for error, status, reported, valid in [
                (errno.ENOENT, 127, 127, True), (errno.ENOEXEC, 126, 126, True),
                (errno.ENOENT, 126, 126, False), (errno.ENOEXEC, 127, 127, False),
                (errno.ENOENT, 127, 126, False), (errno.EACCES, 126, 126, False),
            ]:
                with self.subTest(errno=error, status=status, reported=reported):
                    row = dict(case='exec-error', scope=scope, exit=status,
                               stdout=json.dumps(dict(report, exec_errno=error, exit_code=reported)),
                               stderr='isolated_namespace=user isolated_namespace=mnt',
                               scope_state={'ActiveState': 'inactive', 'ControlGroup': ''})
                    if valid:
                        isolate.validate(row, base)
                        self.assertTrue(row['valid'])
                    else:
                        with self.assertRaises(AssertionError):
                            isolate.validate(row, base)

    def test_spawn_failure_retains_command_and_scope(self):
        state=type('State',(),{'stdout':b'ActiveState=inactive\nControlGroup=\n','stderr':b''})()
        with patch.object(isolate,'headroom',return_value=8*1024**3),patch.object(isolate.subprocess,'Popen',side_effect=PermissionError('fixture spawn refused')),patch.object(isolate.subprocess,'run',return_value=state):
            row=isolate.run('workspace-a',Path('/tmp/controlled-fixture'))
        self.assertIn('fixture spawn refused',row['error'])
        self.assertTrue(row['scope'].startswith('forkbudget-m23-'))
        self.assertIn('systemd-run',row['command'])
        self.assertEqual(row['scope_state']['ActiveState'],'inactive')
        self.assertEqual(row['stdout'],'')

    def test_startup_failure_preserves_underlying_diagnostic(self):
        row={'case':'workspace-a','exit':125,'stdout':'','stderr':'isolation setup failed phase=Mount errno=22: Invalid argument'}
        with self.assertRaisesRegex(AssertionError,'exit=125.*phase=Mount errno=22'):
            isolate.validate(row,Path('/tmp/controlled-fixture'))

    def test_preflight_failure_is_recorded_before_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            output=Path(directory)/'blocked.jsonl'
            with patch.object(isolate,'headroom',side_effect=AssertionError('fixture io PSI stop')),patch.object(isolate.subprocess,'Popen') as spawn,patch('sys.argv',['isolate.py','--live-approved','--output',str(output)]),patch.dict('os.environ',{'FORKBUDGET_M23_APPROVED':'1'}),contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(AssertionError):isolate.main()
            spawn.assert_not_called()
            row=json.loads(output.read_text())
            self.assertFalse(row['valid']);self.assertFalse(row['scope_started'])
            self.assertIn('fixture io PSI stop',row['error'])

class BranchHarnessTests(unittest.TestCase):
    """Synthetic caller data only. Never start systemd or a helper."""

    def test_branch_plan_needs_both_authority_and_interpreter_checks(self):
        import branch
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'offline.jsonl'
            with patch('sys.argv', ['branch.py', '--live-approved', '--output', str(log)]), \
                    patch.dict('os.environ', {'FORKBUDGET_M31_APPROVED': ''}), \
                    patch.object(branch.isolate, 'run') as launch, contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    import runpy
                    runpy.run_path(branch.__file__, run_name="__main__")
                launch.assert_not_called()
                self.assertFalse(log.exists())

    def test_branch_result_requires_exact_set_and_contents(self):
        import branch
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp)
            tree = store / 'test/data'
            tree.mkdir(parents=True)
            (tree / 'seed').write_bytes(b'common')
            (tree / 'delete-me').write_bytes(b'common')
            branch.check_files(store, 'test', None)
            with self.assertRaises(AssertionError):
                branch.check_files(store, 'test', 'alpha')
            (tree / 'delete-me').unlink()
            (tree / 'state').write_bytes(b'alpha')
            (tree / 'ready').touch()
            with self.assertRaises(AssertionError):
                branch.check_files(store, 'test', 'alpha')
            (tree / 'seed').write_bytes(b'alpha')
            branch.check_files(store, 'test', 'alpha')
            (tree / 'other').touch()
            with self.assertRaises(AssertionError):
                branch.check_files(store, 'test', 'alpha')


if __name__ == '__main__':
    unittest.main()
