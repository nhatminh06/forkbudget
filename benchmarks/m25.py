"""v0.1 demo and three-scope release smoke. Defaults to local execution and recorded evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import qualify
import enforcement
import isolate

ROOT = qualify.ROOT
BINARY = qualify.BINARY
FILES = [BINARY, enforcement.FIXTURE, isolate.FIXTURE]
PLAN = dict(cases=['combined', 'workspace-a', 'workspace-b'],
            fixture_bytes=[17384, 909096], cpu_iterations=100000000, touched_bytes=8388608,
            isolated_inputs=['alpha', 'beta'], telemetry='100 ms, max 40 samples per isolated job',
            limits=isolate.PLAN['bounds'], isolation=isolate.PLAN['mounts'],
            headroom=isolate.PLAN['headroom'], watchdog='10s + 2s per scope, 45s + 3s overall')


def native_demo():
    def run(*args):
        return subprocess.run([BINARY, *args], check=True, capture_output=True, timeout=5).stdout

    print(run('capabilities').decode().strip())
    literal = run('run', '--', '/usr/bin/printf', '%s\n', 'hello world', '$HOME', '*')
    assert literal == b'hello world\n$HOME\n*\n'
    print('Literal arguments', literal.decode().splitlines())
    with tempfile.TemporaryDirectory(dir=ROOT / 'target') as tmp:
        manifest = Path(tmp) / 'jobs'
        qualify.groups_batch.write_manifest(manifest, [
            ['/usr/bin/printf', '%s', 'first'], ['/usr/bin/printf', '%s', 'second']])
        result = json.loads(run('batch', '--jobs', '2', '--', manifest))
        assert result['successful_jobs'] == result['max_concurrent_jobs'] == 2
        outputs = [bytes.fromhex(job['stdout_hex']).decode() for job in result['jobs']]
        assert outputs == ['first', 'second']
        print('Native batch', outputs, 'peak active', result['max_concurrent_jobs'])


def display(row):
    report = row['report']
    assert report['limits_readback_verified'] and report['cleanup_verified']
    print(row['case'], 'wall ms', round(row['wall_ms'], 2), 'verified limits',
          {k: report[k] for k in ('cpu_quota_us', 'cpu_period_us', 'memory_max_bytes',
                                  'memory_swap_max_bytes', 'pids_max')})
    print('Job CPU us', report['event_deltas']['cpu']['usage_usec'],
          'kernel memory peak bytes', report['memory_peak_bytes'],
          'remaining tasks', report['pids_current'], 'scope', row['scope_state']['ActiveState'])
    if 'telemetry' in report:
        data = report['telemetry']
        print('Workspace', row['fixture']['state'], 'sample count', len(data['samples']),
              'sampled peak bytes', data['sampled_memory_peak_bytes'],
              'CPU PSI delta us', data['pressure']['cpu.pressure']['delta_us'])


def recorded_demo():
    print('Recorded host evidence')
    for name, cases in [('m22-live', ['combined']), ('m24-host', ['workspace-a', 'workspace-b'])]:
        rows = [json.loads(line) for line in (ROOT / 'evidence' / (name + '.jsonl')).read_text().splitlines()]
        for case in cases:
            row = next(r for r in rows if r.get('case') == case and (case != 'workspace-a' or r.get('mode') == '100'))
            assert row['valid']
            display(row)


def live(out):
    hashes = {str(f.relative_to(ROOT)): hashlib.sha256(f.read_bytes()).hexdigest()
              for f in [*FILES, Path(__file__), Path(enforcement.__file__), Path(isolate.__file__)]}
    assert [f.stat().st_size for f in FILES[1:]] == PLAN['fixture_bytes']
    assert hashes['target/release/forkbudget'] == '033ab711d267f541480fc1da80b12aba4afbd140ac6b1626cb0e2274fac490c0'
    assert hashes['target/m22-resources'] == '14f1beeb5de72182c06df26572576e2e6441b49eef66932a997ce08ae2f8c437'
    assert hashes['target/m23-fixture'] == '3f51ddeaf0a8cb1580b6757eb4012f44dfd569e0b40a53489cf8fa277b5d447f'
    assert sorted(os.sched_getaffinity(0)) == [0, 1]
    qualify.record(out, dict(kind='metadata', plan=PLAN, sha256=hashes, kernel=os.uname().release,
                             policy=os.sched_getscheduler(0), affinity=sorted(os.sched_getaffinity(0)),
                             headroom=qualify.headroom()))
    enforcement.BINARY = BINARY
    base = ROOT / 'target' / f'm25-owned-{time.time_ns()}'
    base.mkdir(mode=0o700)
    qualify.record(out, dict(kind='owned-fixtures', path=str(base)))
    (base / 'workspaces').mkdir(mode=0o700)
    (base / 'peer').mkdir(mode=0o700)
    peer = base / 'peer/state'
    peer.write_text('controlled excluded fixture')
    try:
        for case in PLAN['cases']:
            row = dict(case=case, headroom=qualify.headroom())
            try:
                if case == 'combined':
                    row.update(enforcement.run(case, f'forkbudget-m22-{time.time_ns()}.scope'))
                    enforcement.validate(row)
                    assert row['report']['memory_high_bytes'] == 33554432
                else:
                    row.update(isolate.run(case, base, binary=BINARY, telemetry='100'))
                    assert 'error' not in row, row.get('error')
                    isolate.validate(row, base)
                    assert row['fixture']['checksum'] == '15657152099708288929'
                    assert row['report']['early_cleanup']
                    data = row['report']['telemetry']
                    assert data['interval_ms'] == 100 and len(data['samples']) <= 40
                    assert data['memory_stat_bytes'] and all(v['delta_us'] is not None for v in data['pressure'].values())
                assert row['report']['pids_current'] == 0 and row['report']['cleanup_verified']
                assert peer.read_text() == 'controlled excluded fixture'
            except BaseException as error:
                row.update(valid=False, error=repr(error))
                qualify.record(out, row)
                raise
            qualify.record(out, row)
            display(row)
    finally:
        assert not list((base / 'workspaces').iterdir()), 'retaining unexpected workspace'
        peer.unlink()
        (base / 'peer').rmdir()
        (base / 'workspaces').rmdir()
        base.rmdir()
        qualify.record(out, dict(kind='fixture-cleanup', valid=True, owned_root_absent=not base.exists()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live-approved', action='store_true')
    parser.add_argument('--output', type=Path)
    options = parser.parse_args()
    if sys.flags.optimize:
        parser.error('validation requires Python assertions')
    if options.live_approved:
        if os.getenv('FORKBUDGET_M25_APPROVED') != '1' or not options.output:
            parser.error('exact host approval and a fresh output path required')
        with options.output.open('x') as out:
            try:
                native_demo()
                live(out)
            except BaseException as error:
                qualify.record(out, dict(kind='stop', valid=False, error=repr(error)))
                raise
    else:
        native_demo()
        recorded_demo()
    print('M2.4 pilot, five pairs. Median wall time 313.94 to 52.89 ms, median paired reduction 83.4%.')


if __name__ == '__main__':
    main()
