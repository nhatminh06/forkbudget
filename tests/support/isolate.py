"""M2.3 opt-in host qualification. --plan does not create scopes or namespaces."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time
from enforcement import headroom

ROOT=Path(__file__).resolve().parents[2]
BINARY=ROOT/'target/debug/forkbudget'
FIXTURE=ROOT/'target/m23-fixture'
CASES=['workspace-a','workspace-b','nonzero','exec-error','timeout','cancel-int','cancel-term','descendant']
PLAN=dict(cases=CASES,profile='user-mount; one self UID/GID map; no PID/network/UTS/IPC namespace',
          mounts='private propagation before any mount; readonly fixture root; 8 MiB tmpfs /work, 64 inodes, nodev/nosuid/noexec; pivot_root then detach old root; no procfs',
          bounds='two CPUs; job 0.5 CPU, 64 MiB, zero swap, 16 tasks; aggregate 1 CPU, 256 MiB, zero swap, 32 tasks',
          headroom='unchanged: available >=2 GiB; memory/io full PSI avg10 <=1%',
          lifecycle='eight fresh sequential delegated user scopes, 10s outer watchdog with 2s escalation, existing 2s job deadline, 4s fixture alarm; no cgroup.kill',
          authority='unprivileged host terminal only after approval; no host namespace mounts, routes or persistent configuration changes',
          cleanup='only owned fixed fixture files/directories; no recursive cleanup; refuse unexpected contents')

def pressures():return {k:Path('/proc/pressure/'+k).read_text().strip() for k in ['cpu','memory','io']}

def fields(report):return dict(s.split('=',1) for s in bytes.fromhex(report['stdout_hex']).decode().split())

def validate(row,base):
    assert row['stdout'].strip(), f"no job report: exit={row.get('exit')} stderr={row.get('stderr','')[:32768]}"
    q=json.loads(row['stdout']);row['report']=q
    assert q['isolation_requested']=='user-mount' and q['isolation_established'] is True
    assert not q['pid_namespace'] and not q['network_namespace']
    assert all(q[k] for k in ['workspace_cleanup_verified','cleanup_verified','membership_verified_before_release','limits_readback_verified'])
    assert (q['cpu_quota_us'],q['cpu_period_us'],q['memory_max_bytes'],q['memory_swap_max_bytes'],q['pids_max'])==(50000,100000,67108864,0,16)
    assert (q['aggregate_memory_max_bytes'],q['aggregate_pids_max'])==(268435456,32)
    assert q['pids_current']==0 and q['memory_swap_current_bytes']==0
    assert not any(q[k] for k in ['stdout_truncated','stderr_truncated','stdout_incomplete','stderr_incomplete'])
    workspace=Path(os.fsdecode(bytes.fromhex(q['workspace_path_hex'])))
    assert workspace.parent==base/'workspaces' and workspace.name.startswith('job-') and not workspace.exists()
    assert not list((base/'workspaces').iterdir())
    scope=Path(os.fsdecode(bytes.fromhex(q['scope_path_hex'])))
    assert scope.name==row['scope'] and not scope.exists()
    assert row['scope_state'].get('ActiveState')=='inactive' and row['scope_state'].get('ControlGroup','')==''
    assert all(('isolated_namespace='+n) in row['stderr'] for n in ['user','mnt'])
    case=row['case']
    expected = {
        'nonzero': (7, 'nonzero_exit'), 'timeout': (124, 'timeout'),
        'cancel-int': (130, 'cancelled'), 'cancel-term': (143, 'cancelled'),
    }.get(case, (0, 'success'))
    if case == 'exec-error':
        # The invalid fixture can fail format recognition or interpreter lookup.
        status = {errno.ENOEXEC: 126, errno.ENOENT: 127}.get(q['exec_errno'])
        assert status is not None and q['stdout_hex'] == '', q['exec_errno']
        expected = (status, 'exec_error')
    actual = (row['exit'], q['outcome'])
    assert actual == expected and q['exit_code'] == row['exit'], (actual, expected, q['exit_code'])
    if case != 'exec-error':
        f=fields(q);row['fixture']=f
        for k in ['host_canary_hidden','root_readonly','fds_closed','nnp','caps_zero']:assert f[k]=='1'
        assert f['uid']==f['gid']=='0'
        assert f['state']==('beta' if case=='workspace-b' else 'alpha')
        assert f['workspace_bytes']=='8388608' and f['workspace_inodes']=='64'
        if case=='descendant':assert int(f['descendant_pid'])>0
    row['valid']=True

def run(case,base,*,binary=BINARY,telemetry=None,branch=None,backend=None):
    available=headroom()
    scope=f'forkbudget-m23-{time.time_ns()}.scope'
    fixture=base/'invalid-exec' if case=='exec-error' else FIXTURE
    argv=['constrained','--scope',scope,'--cpu-max','50000/100000','--memory-max','67108864','--pids-max','16',
          '--isolation','user-mount','--workspace-root',str(base/'workspaces'),'--fixture',str(fixture),'--input','beta' if case=='workspace-b' else 'alpha',
          '--','/fixture',case,str(base/'peer/state')]
    if branch is not None:
        store,name,fixture=branch
        argv[argv.index('--fixture')+1]=str(fixture)
        argv[1:1]=['--store',str(store),'--branch',name]
    if backend is not None:
        if branch is None or backend not in ('full-copy','overlay'):
            raise ValueError('explicit approved branch backend required')
        argv[1:1]=['--backend',backend]
    if telemetry is not None:
        argv[1:1] = ['--telemetry', telemetry]
    command=['/usr/bin/timeout','--foreground','--signal=TERM','--kill-after=2s','10s','systemd-run','--user','--scope','--collect','--unit='+scope,'--property=Delegate=yes',
             '/usr/bin/taskset','-c','0,1','/usr/bin/env','FORKBUDGET_LIMITS_LIVE=1','FORKBUDGET_ISOLATION_LIVE=1',str(binary),*argv]
    if backend=='overlay':
        command.insert(command.index(str(binary)), 'FORKBUDGET_OVERLAY_LIVE=1')
    row=dict(case=case,scope=scope,command=command,available_before_bytes=available,
             stdout='',stderr='',scope_state={},scope_started='unverified')
    child=None;prefix=b'';pidfd=None
    started=time.monotonic_ns()
    try:
        child=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        if case.startswith('cancel-'):
            while True:
                line=child.stderr.readline();assert line,'exited before isolated admission: '+prefix.decode(errors='replace')
                prefix+=line;assert len(prefix)<32768
                if b'constrained admitted supervisor_pid=' in line:
                    data=dict(s.split('=',1) for s in line.decode().split() if '=' in s)
                    pid=int(data['supervisor_pid']);pidfd=os.pidfd_open(pid)
                    assert f'/{scope}/supervisor-' in Path(f'/proc/{pid}/cgroup').read_text()
                    assert Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')[0]==os.fsencode(binary)
                    job=int(data['job_pid']);deadline=time.monotonic()+1
                    while not Path(f'/proc/{job}/root/work/ready').exists():
                        assert time.monotonic()<deadline, 'controlled fixture did not publish readiness'
                        time.sleep(0.005)
                    cancel_at = time.monotonic_ns()
                    signal.pidfd_send_signal(pidfd,signal.SIGINT if case=='cancel-int' else signal.SIGTERM);break
        stdout,stderr=child.communicate(timeout=14)
        exited = time.monotonic_ns()
        row['wall_ms']=(exited-started)/1e6
        if case.startswith('cancel-'):
            row['cancel_to_exit_ms']=(exited-cancel_at)/1e6
        row.update(stdout=stdout.decode(errors='replace'),stderr=(prefix+stderr).decode(errors='replace'),exit=child.returncode)
    except BaseException as error:
        row['error']=repr(error);row['valid']=False
    finally:
        if child is not None:
            try:
                if child.poll() is None:
                    child.terminate()
                    try:child.wait(timeout=2)
                    except subprocess.TimeoutExpired:child.kill();child.wait(timeout=1)
                if 'error' in row:
                    stdout,stderr=child.communicate(timeout=2)
                    row.update(stdout=stdout.decode(errors='replace'),stderr=(prefix+stderr).decode(errors='replace'),exit=child.returncode)
            except BaseException as error:row.update(drain_error=repr(error),stderr=prefix.decode(errors='replace'))
        if pidfd is not None:os.close(pidfd)
        try:
            query=subprocess.run(['systemctl','--user','show',scope,'-p','LoadState','-p','ActiveState','-p','SubState','-p','ControlGroup'],capture_output=True,timeout=3)
            row['scope_state']=dict(l.split('=',1) for l in query.stdout.decode().splitlines() if '=' in l)
            row['scope_query_stderr']=query.stderr.decode(errors='replace')
        except BaseException as error:row['scope_query_error']=repr(error)
    if 'cancel_to_exit_ms' in row:
        row['cancel_to_cleanup_ms']=(time.monotonic_ns()-cancel_at)/1e6
    return row

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--plan',action='store_true');parser.add_argument('--live-approved',action='store_true');parser.add_argument('--output',type=Path,default=ROOT/'target/m23-host.jsonl');args=parser.parse_args()
    if args.plan:print(json.dumps(PLAN,indent=2));return
    if not args.live_approved or os.environ.get('FORKBUDGET_M23_APPROVED')!='1':parser.error('separate exact namespace/mount plan approval required')
    with args.output.open('x') as log:
        def record(row):log.write(json.dumps(row)+'\n');log.flush();print(json.dumps(row),flush=True)
        base=ROOT/'target'/f'm23-owned-{time.time_ns()}'
        try:
            available=headroom()
            assert BINARY.is_file() and FIXTURE.is_file() and FIXTURE.stat().st_size<=1024*1024
            elf=subprocess.run(['readelf','-l',str(FIXTURE)],capture_output=True,text=True,check=True).stdout
            assert 'INTERP' not in elf and 'DYNAMIC' not in elf, 'fixture must be static'
            record(dict(kind='metadata',timestamp=time.strftime('%Y-%m-%dT%H:%M:%S%z'),kernel=os.uname().release,uid=os.getuid(),gid=os.getgid(),affinity=sorted(os.sched_getaffinity(0)),available_bytes=available,psi=pressures(),plan=PLAN,sha256={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [BINARY,FIXTURE,Path(__file__),ROOT/'tests/support/enforcement.py']}))
        except BaseException as error:record(dict(kind='preflight',valid=False,scope_started=False,error=repr(error),psi=pressures()));raise
        try:
            base.mkdir(mode=0o700);(base/'workspaces').mkdir(mode=0o700);(base/'peer').mkdir(mode=0o700)
            (base/'peer/state').write_text('controlled excluded fixture');(base/'invalid-exec').write_bytes(b'\x7fELF-invalid')
            record(dict(kind='owned-fixtures',path=str(base),scope_started=False))
        except BaseException as error:
            record(dict(kind='owned-fixture-setup',valid=False,scope_started=False,error=repr(error),path=str(base),cleanup='partial fixture setup retained; no scopes started'))
            raise
        completed=False
        try:
            for case in CASES:
                row=None
                try:
                    row=run(case,base)
                    assert 'error' not in row, row.get('error')
                    validate(row,base)
                except BaseException as error:record({**(row or dict(case=case)), 'valid':False,'error':repr(error)});raise
                record(row)
            completed=True
        finally:
            # Fixed entries only. A nonempty workspace parent is preserved for
            # diagnosis, never recursively deleted or detached from the host.
            try:
                assert not list((base/'workspaces').iterdir()), 'owned workspaces remain; preserve for diagnosis'
                (base/'peer/state').unlink();(base/'peer').rmdir();(base/'invalid-exec').unlink();(base/'workspaces').rmdir();base.rmdir()
                record(dict(kind='fixture-cleanup',valid=True,owned_root_absent=not base.exists()))
            except BaseException as error:record(dict(kind='fixture-cleanup',valid=False,error=repr(error),path=str(base)));raise
        if completed:print('PASS: bounded M2.3 user/mount namespace and workspace plan completed. No PID/network namespace or M2.4 claim.',flush=True)

if __name__=='__main__':main()
