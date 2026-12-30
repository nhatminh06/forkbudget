"""M2.2 host-only runner. --plan is read-only; --live-approved requires approval."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / 'target/debug/forkbudget'
FIXTURE = ROOT / 'target/m22-resources'
CASES = ['cpu-baseline', 'cpu', 'memory-low', 'memory-over', 'pids', 'combined',
         'nonzero', 'exec-error', 'timeout', 'cancel-int', 'cancel-term', 'descendant']


def reference(n=100000000):
    # Independent O(log n) affine composition modulo 2**64, rather than the
    # fixture's iterative loop. This is a simple integer exercise, not crypto.
    mask=(1<<64)-1
    multiplier=6364136223846793005
    increment=1442695040888963407
    a,b=1,0
    while n:
        if n&1: a,b=(multiplier*a)&mask,(multiplier*b+increment)&mask
        multiplier,increment=(multiplier*multiplier)&mask,(increment*(multiplier+1))&mask
        n >>= 1
    return (a*0x123456789abcdef+b)&mask


def headroom():
    memory=dict(line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines())
    available=int(memory['MemAvailable'].split()[0])*1024
    assert available>=2*1024**3, 'stop: less than 2 GiB host headroom'
    for kind in ['memory','io']:
        text=Path('/proc/pressure/'+kind).read_text()
        line=next(l for l in text.splitlines() if l.startswith('full '))
        avg10=float(dict(p.split('=') for p in line.split()[1:])['avg10'])
        assert avg10<=1.0, f'stop: host {kind} PSI full avg10={avg10} exceeds 1%'
    assert 0 in os.sched_getaffinity(0) and 1 in os.sched_getaffinity(0), 'CPUs 0,1 must be allowed'
    return available


def arguments(case,scope):
    if case == 'cpu-baseline': return ['run','--',str(FIXTURE),'cpu']
    argv={
        'cpu':[str(FIXTURE),'cpu'], 'memory-low':[str(FIXTURE),'memory-low'],
        'memory-over':[str(FIXTURE),'memory-over'], 'pids':[str(FIXTURE),'pids'],
        'combined':[str(FIXTURE),'combined'], 'nonzero':['/usr/bin/sh','-c','exit 7'],
        'exec-error':['/forkbudget-m22-no-such-program'],
        'timeout':['/usr/bin/sleep','3'], 'cancel-int':['/usr/bin/sleep','3'],
        'cancel-term':['/usr/bin/sleep','3'], 'descendant':[str(FIXTURE),'descendant'],
    }[case]
    args=['constrained','--scope',scope,'--cpu-max','50000/100000','--memory-max','67108864','--pids-max','16']
    if case=='combined': args += ['--memory-high','33554432']
    return args+['--',*argv]


def run(case,scope):
    available=headroom()
    # Watchdog is OUTSIDE the scope. The scope root must contain only the
    # supervisor; it explicitly refuses to move any unrelated/root peer PID.
    command=['/usr/bin/timeout','--foreground','--signal=TERM','--kill-after=2s','10s',
             'systemd-run','--user','--scope','--collect','--unit='+scope,'--property=Delegate=yes',
             '/usr/bin/taskset','-c','0,1','/usr/bin/env','FORKBUDGET_LIMITS_LIVE=1',str(BINARY),*arguments(case,scope)]
    started=time.monotonic_ns()
    child=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    prefix=b''
    pidfd=None
    try:
        if case.startswith('cancel-'):
            while True:
                line=child.stderr.readline()
                assert line, 'supervisor exited before admitted marker: '+prefix.decode(errors='replace')
                prefix+=line
                assert len(prefix)<32768, 'startup diagnostic bound'
                if b'constrained admitted supervisor_pid=' in line:
                    fields=dict(item.split('=',1) for item in line.decode().split() if '=' in item)
                    pid=int(fields['supervisor_pid'])
                    pidfd=os.pidfd_open(pid)
                    membership=Path(f'/proc/{pid}/cgroup').read_text()
                    cmdline=Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
                    assert f'/{scope}/supervisor-' in membership
                    assert cmdline[0]==os.fsencode(BINARY)
                    signal.pidfd_send_signal(pidfd,signal.SIGINT if case=='cancel-int' else signal.SIGTERM)
                    break
        stdout,stderr=child.communicate(timeout=14)
    finally:
        if child.poll() is None:
            # Only our watchdog-owned child. Scope processes have their own
            # timeout/fixture bounds; never perform host-wide cleanup.
            child.terminate()
            try: child.wait(timeout=2)
            except subprocess.TimeoutExpired: child.kill();child.wait(timeout=1)
        if pidfd is not None:os.close(pidfd)
    elapsed=(time.monotonic_ns()-started)/1e6
    stderr=prefix+stderr
    query=subprocess.run(['systemctl','--user','show',scope,'-p','LoadState','-p','ActiveState','-p','SubState','-p','ControlGroup'],capture_output=True,timeout=3)
    state={}
    for line in query.stdout.decode().splitlines():
        if '=' in line:
            k,v=line.split('=',1);state[k]=v
    raw=dict(case=case,scope=scope,command=command,exit=child.returncode,wall_ms=elapsed,
             available_before_bytes=available,stdout=stdout.decode(errors='replace'),stderr=stderr.decode(errors='replace'),scope_state=state,scope_query_stderr=query.stderr.decode(errors='replace'))
    return raw


def validate(row):
    case=row['case']
    if case=='cpu-baseline':
        assert row['exit']==0
        fields=dict(p.split('=',1) for p in row['stdout'].split())
        assert int(fields['checksum'])==reference()
        row['fixture']=fields
    else:
        report=json.loads(row['stdout'])
        row['report']=report
        assert report['limits_readback_verified'] and report['membership_verified_before_release'] and report['cleanup_verified']
        assert report['cpu_quota_us']==50000 and report['cpu_period_us']==100000
        assert report['memory_max_bytes']==67108864 and report['memory_swap_max_bytes']==0 and report['pids_max']==16
        assert report['aggregate_memory_max_bytes']==268435456 and report['aggregate_pids_max']==32
        assert report['pids_current']==0 and report['memory_swap_current_bytes']==0
        assert not report['stdout_incomplete'] and not report['stderr_incomplete']
        decoded=bytes.fromhex(report['stdout_hex']).decode()
        fields=dict(p.split('=',1) for p in decoded.split())
        row['fixture']=fields
        if fields and 'cgroup' in fields:
            assert f"/{row['scope']}/workloads-" in fields['cgroup'] and fields['cgroup'].endswith('/job-1')
        if case in ['cpu','combined']:
            assert int(fields['checksum'])==reference()
        if case in ['memory-low','combined']:
            assert int(fields['bytes'])==8388608 and int(fields['sum'])==261120
        if case=='cpu': row['cpu_throttling_qualified']=report['cpu_throttling_observed']
        if case=='memory-over':
            assert row['exit']==137 and report['oom_kill_events_observed'] and report['event_deltas']['memory']['oom_kill']>0
        elif case=='pids':
            assert row['exit']==0 and report['pid_rejection_observed']
            assert int(fields['attempts'])==24 and int(fields['rejected'])>0 and int(fields['created'])==int(fields['reaped']) and int(fields['bad'])==0
        elif case=='nonzero': assert row['exit']==7 and report['outcome']=='nonzero_exit'
        elif case=='exec-error': assert row['exit']==127 and report['exec_errno']==2 and report['outcome']=='exec_error'
        elif case=='timeout': assert row['exit']==124 and report['outcome']=='timeout'
        elif case.startswith('cancel-'):assert row['exit']==(130 if case=='cancel-int' else 143) and report['outcome']=='cancelled'
        else: assert row['exit']==0 and report['outcome']=='success'
        if case=='descendant': assert fields['descendant_membership_match']=='1'
        scope_path=Path(os.fsdecode(bytes.fromhex(report['scope_path_hex'])))
        assert scope_path.name==row['scope'] and not scope_path.exists(), 'scope cgroup persists'
    state=row['scope_state']
    assert state.get('ActiveState')=='inactive' and state.get('ControlGroup','')=='', state
    row['valid']=True


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan',action='store_true')
    parser.add_argument('--live-approved',action='store_true')
    parser.add_argument('--output',type=Path,default=ROOT/'target/m22-host.jsonl')
    args=parser.parse_args()
    if args.plan:
        print(json.dumps(dict(cases=CASES,cpu='0.5 CPU (50000/100000 us)',memory='64 MiB max, swap.max=0; optional high 32 MiB',pids=16,
                             aggregate='one workload: 1 CPU, 256 MiB, zero swap, 32 tasks',
                             fixture_bounds='CPU 100 million fixed iterations; memory 8 MiB and at most 96 MiB touched; 24 fork attempts; four-second fixture alarm',
                             startup='readback and membership verified before G release; no arbitrary execution first',
                             cleanup='M1 process groups then owned cgroups/controllers restored; no cgroup.kill',
                             watchdog='10s per scope with 2s escalation; headroom >=2 GiB; PSI memory/io full avg10<=1%',
                             scope='fresh dedicated transient user scope per case; only own supervisor moved; watchdog outside',
                             command_example=['/usr/bin/timeout','--foreground','--signal=TERM','--kill-after=2s','10s','systemd-run','--user','--scope','--collect','--unit=forkbudget-m22-<timestamp>.scope','--property=Delegate=yes','/usr/bin/taskset','-c','0,1','/usr/bin/env','FORKBUDGET_LIMITS_LIVE=1',str(BINARY),*arguments('cpu','forkbudget-m22-<timestamp>.scope')]),indent=2));return
    if not args.live_approved or os.environ.get('FORKBUDGET_M22_APPROVED')!='1':parser.error('exact live plan approval and explicit opt-in required')
    with args.output.open('x') as out:
        try:
            assert BINARY.is_file() and FIXTURE.is_file(), 'build diagnostic and native fixture first'
            headroom()
            metadata=dict(kind='metadata',timestamp=time.strftime('%Y-%m-%dT%H:%M:%S%z'),kernel=os.uname().release,uid=os.getuid(),scheduler_policy=os.sched_getscheduler(0),affinity=sorted(os.sched_getaffinity(0)),cpu_reference=reference(),
                          sha256={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [BINARY,FIXTURE,Path(__file__)]})
        except BaseException as failure:
            pressures={}
            for kind in ['cpu','memory','io']:
                try:pressures[kind]=Path('/proc/pressure/'+kind).read_text().strip()
                except OSError as error:pressures[kind]=repr(error)
            blocked=dict(kind='preflight',valid=False,scope_started=False,error=repr(failure),psi=pressures,
                         stop_policy='available>=2GiB; memory/io full avg10<=1%; unchanged approved plan')
            out.write(json.dumps(blocked)+'\n');out.flush();print(json.dumps(blocked),flush=True)
            raise
        out.write(json.dumps(metadata)+'\n');out.flush();print(json.dumps(metadata),flush=True)
        for case in CASES:
            scope=f'forkbudget-m22-{time.time_ns()}.scope'
            row=None
            try:
                row=run(case,scope)
                validate(row)
            except BaseException as failure:
                row={**(row or dict(case=case,scope=scope)),'valid':False,'error':repr(failure)}
                out.write(json.dumps(row)+'\n');out.flush();print(json.dumps(row),flush=True)
                raise
            out.write(json.dumps(row)+'\n');out.flush()
            print(json.dumps({k:v for k,v in row.items() if k not in ['command','stdout','stderr','scope_query_stderr']}),flush=True)
        print('PASS: bounded M2.2 host plan completed; inspect CPU throttling qualification separately. No batch enforcement or M2.3 claim.',flush=True)


if __name__=='__main__':main()
