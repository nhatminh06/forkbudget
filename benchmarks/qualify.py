"""Bounded M1.4 experiments. Run from the repository root; no external packages."""
import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import random
import resource
import selectors
import signal
import statistics
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tests/support'))
import groups
import batch as groups_batch

BINARY = ROOT / 'target/release/forkbudget'
FIXTURE = ROOT / 'target/m14-fixture'
SEED = 20261229
LIMIT = 65536


class Capture:
    def __init__(self, limit):
        self.limit, self.total, self.data = limit, 0, bytearray()

    def feed(self, data):
        self.total += len(data)
        self.data.extend(data[:max(0, self.limit - len(self.data))])

    @property
    def truncated(self):
        return self.total > self.limit


def reference(count):
    x = 0x123456789abcdef
    for _ in range(count):
        x = ((x * 6364136223846793005 + 1442695040888963407) ^ (x >> 17)) & ((1 << 64) - 1)
    return x


def stats(values):
    return dict(n=len(values), median=statistics.median(values), mean=statistics.mean(values),
                stdev=statistics.stdev(values) if len(values) > 1 else None,
                minimum=min(values), maximum=max(values))


def paired(baseline, runtime):
    a = {row['repetition']: row['wall_ms'] for row in baseline}
    b = {row['repetition']: row['wall_ms'] for row in runtime}
    assert a.keys() == b.keys()
    return dict(difference_ms=[b[i] - a[i] for i in sorted(a)],
                ratio=[b[i] / a[i] for i in sorted(a)])


def headroom():
    memory = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())
    available = int(memory['MemAvailable'].split()[0]) * 1024
    free = os.statvfs(ROOT).f_bavail * os.statvfs(ROOT).f_frsize
    pressures = {}
    for kind in ['cpu', 'memory', 'io']:
        text = Path('/proc/pressure/' + kind).read_text()
        pressures[kind] = text.strip()
        if kind != 'cpu':
            full = next(line for line in text.splitlines() if line.startswith('full '))
            avg10 = float(dict(field.split('=') for field in full.split()[1:])['avg10'])
            assert avg10 <= 1.0, 'stop: host PSI pressure threshold'
    assert available >= 2 * 1024**3 and free >= 1024**3, 'stop: host headroom threshold'
    return dict(available_bytes=available, filesystem_free_bytes=free, psi=pressures)


def sample(pid):
    try:
        fields = Path(f'/proc/{pid}/stat').read_text().rpartition(')')[2].split()
        status = dict(line.split(':', 1) for line in Path(f'/proc/{pid}/status').read_text().splitlines())
        if fields[0] in {'Z', 'X'} or status.get('State', '')[:1] in {'Z', 'X'}:
            return None
        item = dict(pid=pid, start=fields[19], cpu_s=(int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK'),
                    rss_kib=int(status.get('VmRSS', '0').split()[0]),
                    hwm_snapshot_kib=int(status.get('VmHWM', '0').split()[0]),
                    fds=len(list(Path(f'/proc/{pid}/fd').iterdir())))
        try:
            rollup = dict(line.split(':', 1) for line in Path(f'/proc/{pid}/smaps_rollup').read_text().splitlines() if ':' in line)
            item['pss_kib'] = int(rollup['Pss'].split()[0])
        except (OSError, KeyError):
            item['pss_kib'] = None
        return item
    except (OSError, KeyError, IndexError):
        return None


def recorded(root):
    items = []
    for directory in sorted(root.glob('job-*')):
        items.extend(groups.records(directory))
        for path in directory.glob('pid-*.stat'):
            text = path.read_text()
            fields = text.rpartition(')')[2].split()
            items.append(dict(pid=int(text.split(' ', 1)[0]), state=fields[0], ppid=int(fields[1]),
                              pgid=int(fields[2]), sid=int(fields[3]), start=fields[19]))
    return items


def cleanup(root):
    until = time.monotonic() + 6
    while True:
        items = recorded(root)
        groups.reap_adopted(items)
        if not any(groups.present(item) for item in items): return
        assert time.monotonic() < until, 'owned fixture cleanup failed'
        time.sleep(0.01)


def check_output(kind, stdout, stderr, index, expected):
    if kind == 'B1': assert stdout == stderr == b''
    elif kind == 'B2': assert stdout == f'{expected}\n'.encode() and stderr == b''
    elif kind == 'B3': assert stdout == b'65536:8355840\n' and stderr == b''
    elif kind == 'B4':
        assert stdout and len(stdout) <= 262144 and stdout == b'O' * len(stdout)
        assert stderr and len(stderr) <= 262144 and stderr == b'E' * len(stderr)
    elif kind == 'B5': assert stdout == f'{[10000,40000,20000,60000][index % 4]}\n'.encode() and stderr == b''
    else: assert kind == 'B6'


def cell(kind, shape, mode, root, expected, request):
    groups.become_test_subreaper()
    count = 1 if shape == 'single' else 32 if shape == 'probe' else 4
    concurrency = 1 if shape == 'single' else 2 if shape == 'probe' else int(shape)
    commands = []
    for index in range(count):
        directory = root / f'job-{index}'
        directory.mkdir()
        if kind == 'B1': command = ['/usr/bin/true']
        elif kind == 'B6': command = [sys.executable, str(ROOT / 'tests/support/groups.py'), 'fixture', 'graceful', str(directory)]
        else: command = [str(FIXTURE), kind, str(directory), str(index % 4)]
        commands.append(command)
    manifest = root / 'manifest'
    groups_batch.write_manifest(manifest, commands)
    if mode == 'F':
        commands = [[str(BINARY), 'run', '--', *commands[0]]] if shape == 'single' else [
            [str(BINARY), 'batch', '--jobs', str(concurrency), '--', str(manifest)]]
    pending = list(enumerate(commands))
    live, finished, identities, samples, trace = {}, {}, [], [], []
    selector = selectors.DefaultSelector()
    resource_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    self_before = resource.getrusage(resource.RUSAGE_SELF)
    started = time.perf_counter_ns()
    last_sample = last_headroom = 0
    cancel_at = None
    maximum_live = 0
    try:
        while pending or live:
            now = time.perf_counter_ns()
            assert now - started < 8_000_000_000, 'internal cell watchdog'
            if now - last_headroom >= 1_000_000_000:
                headroom(); last_headroom = now
            while pending and len(live) < (1 if mode == 'F' else concurrency):
                index, command = pending.pop(0)
                process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                identity = groups.identity(process.pid)
                if identity: identities.append(identity)
                pidfd = os.pidfd_open(process.pid)
                limit = (9 * 1024**2 if shape != 'single' else LIMIT) if mode == 'F' else (262144 if mode == 'A' else LIMIT)
                captures = [Capture(limit), Capture(66560 if mode == 'F' and shape == 'single' else limit)]
                item = dict(process=process, captures=captures, pipes=2, pidfd=pidfd, admitted_ms=(time.perf_counter_ns()-started)/1e6)
                live[index] = item
                maximum_live = max(maximum_live, len(live))
                for stream, pipe in enumerate([process.stdout, process.stderr]):
                    os.set_blocking(pipe.fileno(), False)
                    selector.register(pipe, selectors.EVENT_READ, (index, stream))
            if now - last_sample >= 10_000_000:
                for item in live.values():
                    data = sample(item['process'].pid)
                    if data:
                        samples.append(data)
                        if shape == 'probe': trace.append(dict(t_ms=(now-started)/1e6, **data))
                last_sample = now
            if kind == 'B6' and cancel_at is None:
                if all((root / f'job-{i}/ready').exists() for i in range(min(count, concurrency))):
                    process = live[0]['process']
                    assert process.poll() is None, 'supervisor exited before ready barrier'
                    items = recorded(root)
                    leaders = [int((root / f'job-{i}/ready').read_text()) for i in range(min(count, concurrency))]
                    assert all(any(x['pid'] == pid and x['ppid'] == process.pid for x in items) for pid in leaders)
                    assert len(items) == 3 * len(leaders)
                    cancel_at = time.perf_counter_ns()
                    signal.pidfd_send_signal(live[0]['pidfd'], request)
            for key, _ in selector.select(0.005):
                index, stream = key.data
                try: data = os.read(key.fileobj.fileno(), 65536)
                except BlockingIOError: continue
                if data: live[index]['captures'][stream].feed(data)
                else:
                    selector.unregister(key.fileobj); key.fileobj.close(); live[index]['pipes'] -= 1
            for index in list(live):
                item = live[index]
                if item['process'].poll() is not None and item['pipes'] == 0:
                    os.close(item['pidfd'])
                    item['exit'] = item['process'].returncode
                    item['finished_ms'] = (time.perf_counter_ns() - started) / 1e6
                    finished[index] = live.pop(index)
        exited_at = time.perf_counter_ns()
        cleanup(root)
        clean_at = time.perf_counter_ns()
        assert not any(groups.present(item) for item in identities), 'owned root was not reaped'
        resource_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        self_after = resource.getrusage(resource.RUSAGE_SELF)
        result = dict(wall_ms=(exited_at-started)/1e6, jobs=count, concurrency=concurrency,
                      aggregate_user_s=resource_after.ru_utime-resource_before.ru_utime,
                      aggregate_system_s=resource_after.ru_stime-resource_before.ru_stime,
                      voluntary_switches=resource_after.ru_nvcsw-resource_before.ru_nvcsw,
                      involuntary_switches=resource_after.ru_nivcsw-resource_before.ru_nivcsw,
                      waited_children_maxrss_kib_not_aggregate=resource_after.ru_maxrss,
                      harness_cpu_s=self_after.ru_utime+self_after.ru_stime-self_before.ru_utime-self_before.ru_stime,
                      sampled_processes=len({(x['pid'], x['start']) for x in samples}), sample_count=len(samples),
                      sampled_peak_per_process_rss_kib=max((x['rss_kib'] for x in samples), default=None),
                      sampled_peak_per_process_pss_kib=max((x['pss_kib'] for x in samples if x['pss_kib'] is not None), default=None),
                      kernel_hwm_snapshot_kib=max((x['hwm_snapshot_kib'] for x in samples), default=None),
                      sampled_fd_min=min((x['fds'] for x in samples), default=None),
                      sampled_fd_max=max((x['fds'] for x in samples), default=None),
                      sampled_fd_last=samples[-1]['fds'] if samples else None,
                      sampled_supervisor_cpu_s=max((x['cpu_s'] for x in samples), default=None) if mode == 'F' else None,
                      recorded_fixture_processes=len(recorded(root)), running_survivors=0, missing_terminal=0,
                      incorrect_output=0, directly_owned_roots_reaped=len(identities), commands=commands)
        result['correct_jobs_per_s'] = count / (result['wall_ms'] / 1000) if kind != 'B6' else None
        if trace: result['within_invocation_samples'] = trace
        if mode == 'F':
            item = finished[0]
            stdout, stderr = [bytes(c.data) for c in item['captures']]
            assert not any(c.truncated for c in item['captures']), 'wrapper output exceeded declared bound'
            if shape == 'single':
                child_stderr, metadata = stderr.rsplit(b'\nforkbudget ', 1)
                report = dict(part.split('=', 1) for part in metadata.decode().split())
                outputs = [(stdout, child_stderr)]
                result['execution_ms'] = [int(report['duration_ms'])]
                result['queue_wait_ms'] = [0]
                assert report['stdout_incomplete'] == report['stderr_incomplete'] == 'false'
                if kind != 'B6': assert report['outcome'] == 'success'
                else: assert report['outcome'] == 'cancelled' and int(report['cancel_signal']) == request
            else:
                assert stderr == b''
                report = json.loads(stdout)
                groups_batch.verify_summary(report, count)
                result['execution_ms'] = [j['execution_duration_ms'] for j in report['jobs']]
                result['queue_wait_ms'] = [j['queue_wait_ms'] for j in report['jobs']]
                result['supervisor_elapsed_ms'] = report['elapsed_ms']
                outputs = [(bytes.fromhex(j['stdout_hex']), bytes.fromhex(j['stderr_hex'])) for j in report['jobs']]
                if kind != 'B6':
                    assert report['successful_jobs'] == report['started_jobs'] == count
                    assert all(not j['stdout_incomplete'] and not j['stderr_incomplete'] for j in report['jobs'])
                    assert all(j['stdout_truncated'] == j['stderr_truncated'] == (kind == 'B4') for j in report['jobs'])
                else:
                    assert report['cancel_signal'] == request and report['cancelled_jobs'] == count
                    assert report['started_jobs'] == min(count, concurrency)
                    assert all(not (root / f'job-{i}/ready').exists() for i in range(concurrency, count))
            if kind == 'B6':
                assert cancel_at is not None and item['exit'] == 128 + request
                result['cancel_to_exit_ms'] = (exited_at-cancel_at)/1e6
                result['cancel_to_cleanup_ms'] = (clean_at-cancel_at)/1e6
            else:
                assert item['exit'] == 0
                for index, (out, err) in enumerate(outputs):
                    check_output(kind, out, err, index, expected)
                    if kind == 'B4': assert len(out) == len(err) == LIMIT
        else:
            result['queue_wait_ms'] = [finished[i]['admitted_ms'] for i in range(count)]
            result['execution_ms'] = [finished[i]['finished_ms'] - finished[i]['admitted_ms'] for i in range(count)]
            assert maximum_live <= concurrency
            for index, item in finished.items():
                assert item['exit'] == 0
                check_output(kind, *(bytes(c.data) for c in item['captures']), index, expected)
                if kind == 'B4': assert all(c.total == 262144 for c in item['captures'])
        if mode != 'F':
            outputs = [(bytes(finished[i]['captures'][0].data), bytes(finished[i]['captures'][1].data)) for i in range(count)]
        result['output_checks'] = [dict(job=index+1, stdout_bytes=len(out), stderr_bytes=len(err),
                                       stdout_sha256=hashlib.sha256(out).hexdigest(),
                                       stderr_sha256=hashlib.sha256(err).hexdigest(),
                                       small_stdout_hex=out.hex() if len(out) <= 128 else None)
                                   for index, (out, err) in enumerate(outputs)]
        for directory in root.glob('job-*'):
            if kind == 'B3': assert (directory / 'data.bin').read_bytes() == bytes(range(256)) * 256
            if kind == 'B4': assert (directory / 'produced.txt').read_text() == '262144 262144\n'
        return result
    finally:
        for item in live.values():
            process = item['process']
            if process.poll() is None: process.kill()
            process.wait(timeout=1)
            os.close(item['pidfd'])
            for pipe in [process.stdout, process.stderr]: pipe.close()
        selector.close()
        cleanup(root)


def metadata():
    files = ['benchmarks/qualify.py', 'benchmarks/fixture.c', 'benchmarks/test_qualify.py', 'src/main.rs', 'src/execution.rs', 'src/linux.rs', 'src/batch.rs', 'target/release/forkbudget', 'target/m14-fixture']
    return dict(kind='metadata', timestamp=time.strftime('%Y-%m-%dT%H:%M:%S%z'),
                revision=subprocess.check_output(['git','rev-parse','HEAD'], text=True).strip() if (ROOT / '.git').exists() else None,
                dirty_status=subprocess.check_output(['git','status','--porcelain'], text=True).splitlines() if (ROOT / '.git').exists() else None,
                rustc=subprocess.check_output(['rustc','--version'],text=True).strip(),
                python=sys.version, kernel=os.uname().release, affinity=sorted(os.sched_getaffinity(0)),
                scheduler_policy=os.sched_getscheduler(0), clock_tick_hz=os.sysconf('SC_CLK_TCK'),
                fixture_compiler=subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],
                fixture_cflags=['-O2','-std=c11','-Wall','-Wextra','-Werror'], rust_profile='release',
                seed=SEED, source_and_binary_sha256={p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in files},
                cpu_iterations=2000000, reference_checksum=reference(2000000),
                io_bytes_per_job=65536, output_bytes_per_stream=262144, output_retention=65536,
                cell_watchdog_s=12, fixture_alarm_s=5, sample_interval_ms=10,
                cache='fresh owned file names; ordinary warm host caches, no cache eviction/fsync/durability claim',
                environment_policy='same inherited environment/cwd/affinity across paired modes; stdin /dev/null; no shell',
                memory_policy='small fixed fixtures, no cgroup enforcement; stop below 2 GiB available', headroom=headroom())


def record(out, row):
    out.write(json.dumps(row, separators=(',', ':')) + '\n'); out.flush()


def invoke_cell(out, kind, shape, mode, expected, repetition, order, warmup=False, request=2):
    headroom()
    base = ROOT/'target/m14-tmp'; base.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='cell-', dir=base) as directory:
        command = ['/usr/bin/timeout', '--signal=KILL', '12s', sys.executable, __file__,
                   'cell', kind, shape, mode, directory, str(expected), str(request)]
        row = dict(kind='benchmark', workload=kind, shape=shape, mode=mode, repetition=repetition,
                   order=order, warmup=warmup, signal=request if kind == 'B6' else None, command=command)
        try:
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
            assert result.returncode == 0, (result.returncode, result.stderr.decode(errors='replace')[-4000:])
            row.update(json.loads(result.stdout)); row['valid'] = True
            record(out, row)
        except BaseException as error:
            row.update(valid=False, error=repr(error)); record(out, row)
            raise
        finally:
            cleanup(Path(directory))
    assert not list(base.iterdir()), 'temporary cell directory leak'


def reliability(out):
    cases = [('groups', 'normal'), ('batch', 'failure'), ('batch', 'timeout'), ('batch', 'cancel'),
             ('batch', 'term'), ('batch', 'race'), ('batch', 'truncation'), ('batch', 'capacity'),
             ('batch', 'input-contract'), ('groups', 'held'), ('groups', 'graceful'), ('groups', 'ignore')]
    initial_fds = len(list(Path('/proc/self/fd').iterdir()))
    for repetition in range(1, 21):
        headroom()
        for driver, scenario in cases:
            command = ['/usr/bin/timeout','--signal=KILL','15s',sys.executable,
                       str(ROOT/f'tests/support/{driver}.py'),scenario,str(BINARY)]
            started = time.perf_counter_ns()
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=17)
            row = dict(kind='reliability', driver=driver, scenario=scenario, repetition=repetition,
                       command=command, wall_ms=(time.perf_counter_ns()-started)/1e6,
                       exit=result.returncode, valid=result.returncode == 0,
                       stdout=result.stdout.decode(errors='replace'), stderr=result.stderr.decode(errors='replace'))
            record(out,row)
            assert row['valid'], row
        # Three missing executables in the same batch, independent of one success.
        with tempfile.TemporaryDirectory(prefix='forkbudget-m14-spawn-', dir=ROOT/'target/m14-tmp') as directory:
            manifest = Path(directory)/'manifest'
            groups_batch.write_manifest(manifest, [['/forkbudget-m14-no-such-program']]*3+[['/usr/bin/true']])
            command = ['/usr/bin/timeout','--signal=KILL','5s',str(BINARY),'batch','--jobs','4','--',str(manifest)]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=7)
            data = json.loads(result.stdout)
            groups_batch.verify_summary(data,4)
            valid = result.returncode == 1 and data['started_jobs'] == data['successful_jobs'] == 1 and data['failed_jobs'] == 3
            record(out,dict(kind='reliability',scenario='three-spawn-failures',repetition=repetition,command=command,valid=valid,result=data))
            assert valid
        own = sample(os.getpid())
        children = Path(f'/proc/self/task/{os.getpid()}/children').read_text().split()
        assert not children and own['fds'] == initial_fds
        record(out, dict(kind='reliability_resources', repetition=repetition, driver_sample=own,
                         direct_children=children, valid=True))
        print(f'reliability round {repetition}/20 passed', flush=True)


def summarize(path):
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    assert all(row.get('valid', True) for row in rows), 'failed observations exist; inspect raw data'
    data = defaultdict(list)
    for row in rows:
        if row['kind'] == 'benchmark' and row.get('valid') and not row['warmup']:
            data[(row['workload'],row['shape'],row['mode'],row['signal'])].append(row)
    assert len(data) == 68, 'incomplete or unexpected benchmark cell set'
    assert all(len(values) == 5 and len({r['repetition'] for r in values}) == 5 for values in data.values()), 'need five distinct repetitions per cell; do not pool repeated benchmark phases'
    summary = []
    for key, values in sorted(data.items()):
        fields = ['wall_ms','aggregate_user_s','aggregate_system_s','sampled_peak_per_process_rss_kib',
                  'sampled_peak_per_process_pss_kib','sampled_supervisor_cpu_s','sampled_fd_max','correct_jobs_per_s',
                  'cancel_to_exit_ms','cancel_to_cleanup_ms']
        entry = dict(workload=key[0],shape=key[1],mode=key[2],signal=key[3])
        entry['metrics'] = {field:stats([r[field] for r in values if r.get(field) is not None])
                            for field in fields if any(r.get(field) is not None for r in values)}
        if key[2] == 'F' and key[0] != 'B6':
            for baseline in ['A','B']:
                pairs = paired(data[(key[0],key[1],baseline,None)],values)
                entry['paired_vs_'+baseline] = {field:stats(numbers) for field,numbers in pairs.items()}
        summary.append(entry)
    print(json.dumps(summary,indent=2))


def main():
    os.chdir(ROOT)
    if sys.argv[1] == 'cell':
        kind, shape, mode, directory, expected, request = sys.argv[2:]
        print(json.dumps(cell(kind,shape,mode,Path(directory),int(expected),int(request))))
        return
    if sys.argv[1] == 'summary': summarize(Path(sys.argv[2])); return
    parser = argparse.ArgumentParser()
    parser.add_argument('run')
    parser.add_argument('--phase',choices=['smoke','reliability','benchmark'],required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    assert 2 <= len(os.sched_getaffinity(0)) <= 4, 'run under taskset with 2–4 allowed CPUs'
    groups.become_test_subreaper()
    (ROOT/'target/m14-tmp').mkdir(exist_ok=True)
    info=metadata()
    with args.output.open('a') as out:
        info['phase']=args.phase;record(out,info)
        expected=info['reference_checksum']
        if args.phase == 'reliability': reliability(out); return
        if args.phase == 'smoke':
            for kind in ['B1','B2','B3','B4','B5']:
                for mode in ['A','B','F']:invoke_cell(out,kind,'2',mode,expected,0,0,True)
            invoke_cell(out,'B6','2','F',expected,0,0,True)
            invoke_cell(out,'B4','probe','F',expected,0,0,True)
            print('smoke and 32-job resource probe passed',flush=True);return
        rng=random.Random(SEED)
        order=0
        for kind in ['B1','B2','B3','B4','B5']:
            for shape in ['single','1','2','4']:
                for repetition in range(6):
                    modes=['A','B','F'];rng.shuffle(modes)
                    for mode in modes:
                        order+=1
                        invoke_cell(out,kind,shape,mode,expected,repetition,order,repetition==0)
                print(f'benchmark {kind} shape {shape}: warm-up + five measured paired repetitions passed',flush=True)
        for request in [2,15]:
            for shape in ['single','1','2','4']:
                for repetition in range(6):
                    order+=1
                    invoke_cell(out,'B6',shape,'F',expected,repetition,order,repetition==0,request)
                print(f'cancellation signal {request} shape {shape}: five measured repetitions passed',flush=True)


if __name__ == '__main__': main()
