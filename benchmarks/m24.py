"""M2.4 paired pilots. Native cells reuse the M1.4 ownership and output checks."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time

import qualify as bench

ROOT = bench.ROOT
BASELINE = ROOT / 'target/m24-baseline'
BINARY = bench.BINARY
FIXTURE = ROOT / 'target/m23-fixture'
BASELINE_HASH = '04b290739bf75be9df48f64400be0e08ef6470a8c00a4cbf420ca03eba5e03e8'
NATIVE = [('B1', 'single'), ('B2', 'single'), ('B3', 'single'), ('B4', 'single'),
          ('B5', '2'), ('B6', 'single')]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def environment():
    return dict(kernel=os.uname().release, policy=os.sched_getscheduler(0),
                affinity=sorted(os.sched_getaffinity(0)),
                governors=[Path(f'/sys/devices/system/cpu/cpu{i}/cpufreq/scaling_governor').read_text().strip()
                           for i in (0, 1)])


def native(out, initial):
    info = bench.metadata()
    bench.record(out, dict(kind='metadata', comparison='A', environment=initial,
                           harness=info, baseline_sha256=digest(BASELINE)))
    for kind, shape in NATIVE:
        modes = ['F'] if kind == 'B6' else ['B', 'F']
        for rep in range(6):
            for order, mode in enumerate(modes if rep % 2 == 0 else reversed(modes)):
                assert environment() == initial
                bench.invoke_cell(out, kind, shape, mode, info['reference_checksum'], rep, order, rep == 0)
        print(kind, 'completed', flush=True)


import isolate

MODES = {
    'workspace-a': ['baseline', 'optimized', 'final', '100'],
    'timeout': ['baseline', 'optimized', 'final', '50', '100', '250', 'proc100'],
    'cancel-int': ['baseline', 'optimized'],
}
PLAN = dict(isolation=isolate.PLAN, qualification=isolate.CASES, pilots=MODES,
            repetitions='one warmup and five measured, alternate forward/reverse',
            total_scopes=8 + 6 * sum(map(len, MODES.values())),
            outer_watchdog='240s TERM, KILL after 3s', max_samples=40,
            proc='proc100 only, owned unreaped leader smaps_rollup, 16 KiB read cap',
            fixture_bytes=909096, invalid_fixture_bytes=12, input='alpha or beta')


def check_report(row, mode):
    q = row['report']
    assert q['pids_current'] == 0 and q['memory_swap_current_bytes'] == 0
    assert (q['aggregate_cpu_quota_us'], q['aggregate_cpu_period_us']) == (100000, 100000)
    assert q['events_after']['cpu']['usage_usec'] >= q['events_before']['cpu']['usage_usec']
    if row['case'] != 'exec-error':
        assert row['fixture']['checksum'] == '15657152099708288929'
    if row['case'] == 'descendant':
        assert q['pids_peak'] >= 2
    if mode == 'baseline':
        return
    assert q['cleanup_us'] >= 0
    if row['case'] == 'workspace-a':
        assert q['early_cleanup'], 'empty cgroup did not take early cleanup'
    if row['case'] in ('cancel-int', 'cancel-term', 'timeout'):
        assert not q['early_cleanup'] and q['cleanup_us'] >= 250000
    assert q['supervisor']['max_rss_kib'] > 0
    if mode == 'optimized':
        assert 'telemetry' not in q
        return
    data = q['telemetry']
    assert data['interval_ms'] == (0 if mode == 'final' else int(mode.removeprefix('proc')))
    assert data['proc_rollup'] == (mode == 'proc100')
    samples = data['samples']
    assert len(samples) <= 40
    if mode == 'final':
        assert not samples
    if row['case'] == 'timeout' and mode != 'final':
        assert samples
    times = [sample['elapsed_us'] for sample in samples]
    assert all(a < b for a, b in zip(times, times[1:]))
    peak = max((s['memory_bytes'] for s in samples if 'memory_bytes' in s), default=None)
    assert peak == data['sampled_memory_peak_bytes']
    if peak is not None and q['memory_peak_bytes'] is not None:
        assert peak <= q['memory_peak_bytes']
    for pressure in data['pressure'].values():
        if pressure['delta_us'] is not None:
            for key, value in pressure['delta_us'].items():
                assert value == pressure['after'][key] - pressure['before'][key] >= 0


def host(out, initial):
    assert FIXTURE.stat().st_size == PLAN['fixture_bytes']
    assert digest(FIXTURE) == '3f51ddeaf0a8cb1580b6757eb4012f44dfd569e0b40a53489cf8fa277b5d447f'
    files = [BASELINE, BINARY, FIXTURE, Path(__file__), Path(isolate.__file__),
             ROOT / 'tests/support/enforcement.py']
    hashes = {str(f.relative_to(ROOT)): digest(f) for f in files}
    bench.record(out, dict(kind='metadata', comparison='B', plan=PLAN, environment=initial,
                           sha256=hashes, timestamp=time.time_ns(), headroom=bench.headroom()))
    base = ROOT / 'target' / f'm24-owned-{time.time_ns()}'
    base.mkdir(mode=0o700)
    bench.record(out, dict(kind='owned-fixtures', path=str(base)))
    (base / 'workspaces').mkdir(mode=0o700)
    (base / 'peer').mkdir(mode=0o700)
    (base / 'peer/state').write_text('controlled excluded fixture')
    (base / 'invalid-exec').write_bytes(b'\x7fELF-invalid')

    def cell(case, mode, rep, order):
        row = dict(kind='case', case=case, mode=mode, repetition=rep, order=order, warmup=rep == 0)
        try:
            assert environment() == initial
            row['headroom'] = bench.headroom()
            binary = BASELINE if mode == 'baseline' else BINARY
            telemetry = None if mode in ('baseline', 'optimized') else mode
            row.update(isolate.run(case, base, binary=binary, telemetry=telemetry))
            assert 'error' not in row, row.get('error')
            isolate.validate(row, base)
            check_report(row, mode)
            row.pop('stdout')
        except BaseException as error:
            row.update(valid=False, error=repr(error))
            bench.record(out, row)
            raise
        bench.record(out, row)

    try:
        for order, case in enumerate(isolate.CASES):
            cell(case, 'final', -1, order)
        for case, modes in MODES.items():
            for rep in range(6):
                for order, mode in enumerate(modes if rep % 2 == 0 else reversed(modes)):
                    cell(case, mode, rep, order)
            print(case, 'completed', flush=True)
    finally:
        assert not list((base / 'workspaces').iterdir()), 'retaining unexpected workspace'
        (base / 'peer/state').unlink()
        (base / 'peer').rmdir()
        (base / 'invalid-exec').unlink()
        (base / 'workspaces').rmdir()
        base.rmdir()
        bench.record(out, dict(kind='fixture-cleanup', valid=True, owned_root_absent=not base.exists()))
    assert all(digest(f) == hashes[str(f.relative_to(ROOT))] for f in files)
    print('PASS: M2.4 host cases and paired pilots', flush=True)


def summarize(path):
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    assert all(row.get('valid', True) for row in rows)
    native_run = rows[0]['comparison'] == 'A'
    cells = NATIVE if native_run else [(case, 'single') for case in MODES]
    for case, shape in cells:
        samples = [r for r in rows if r.get('workload', r.get('case')) == case
                   and r.get('repetition', -1) > 0]
        modes = (['F'] if case == 'B6' else ['B', 'F']) if native_run else MODES[case]
        groups = {mode: [r for r in samples if r['mode'] == mode] for mode in modes}
        assert all([r['repetition'] for r in group] == list(range(1, 6)) for group in groups.values())
        for mode, group in groups.items():
            result = dict(case=case, shape=shape, mode=mode,
                          wall_ms=bench.stats([r['wall_ms'] for r in group]))
            if case not in ('B6','cancel-int','timeout'):
                result['correct_jobs_per_s'] = bench.stats([r.get('jobs',1)*1000/r['wall_ms'] for r in group])
            if not native_run and mode != 'baseline':
                result['cleanup_us'] = bench.stats([r['report']['cleanup_us'] for r in group])
                result['supervisor'] = {k:bench.stats([r['report']['supervisor'][k] for r in group])
                                        for k in ['user_us','system_us','max_rss_kib']}
            if case in ('B6','cancel-int'):
                result['cancel_to_cleanup_ms'] = bench.stats([r['cancel_to_cleanup_ms'] for r in group])
            if mode != modes[0]:
                paired = bench.paired(groups[modes[0]], group)
                result['delta_ms'] = paired['difference_ms']
                result['delta_pct'] = [100 * (ratio - 1) for ratio in paired['ratio']]
            if not native_run and mode not in ('optimized', 'baseline'):
                paired = bench.paired(groups['optimized'], group)
                result['telemetry_ms'] = paired['difference_ms']
                result['telemetry_pct'] = [100 * (ratio - 1) for ratio in paired['ratio']]
            print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['native', 'host', 'plan', 'summary'])
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.phase == 'plan':
        print(json.dumps(PLAN, indent=2))
        return
    if args.phase == 'summary':
        if not args.output:
            parser.error('summary requires --output')
        summarize(args.output)
        return
    if args.phase == 'host' and os.environ.get('FORKBUDGET_M24_APPROVED') != '1':
        parser.error('exact host plan approval required')
    assert args.output and not sys.flags.optimize
    with args.output.open('x') as out:
        try:
            initial = environment()
            assert initial['affinity'] == [0, 1]
            assert digest(BASELINE) == BASELINE_HASH
            bench.headroom()
            if args.phase == 'native':
                native(out, initial)
            else:
                host(out, initial)
        except BaseException as error:
            bench.record(out, dict(kind='stop', valid=False, error=repr(error)))
            raise


if __name__ == '__main__':
    main()
