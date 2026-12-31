"""v0.2 release audit, non-live demonstration and explicit source export.
No live cgroup operation is performed by this module.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
BINARY=ROOT/'target/release/forkbudget'
START='<!-- PUBLIC_RELEASE_START -->'
END='<!-- PUBLIC_RELEASE_END -->'

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def require(ok,message):
    if not ok:raise ValueError(message)
def records(path):return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]

def select_sources(root):
    files=[root/name for name in ('Cargo.toml','Cargo.lock','LICENSE','NOTICE','.gitignore')]
    for name in ('src','tests','benchmarks','workloads'):
        folder=root/name
        require(not folder.is_symlink(),'symlink source root')
        for p in sorted(folder.rglob('*')):
            require(not p.is_symlink(),'symlink source entry')
            if p.is_file() and p.suffix in ('.rs','.py','.c') and '__pycache__' not in p.parts:
                files.append(p)
    require(all(p.is_file() and not p.is_symlink() for p in files),'missing/symlink root input')
    return files

def snapshot(source,destination,measurements):
    files=select_sources(source)
    destination.mkdir(mode=0o700)
    guide=(source/'README.md').read_text()
    require(guide.count(START)==1 and guide.count(END)==1,'public README markers missing')
    guide=guide.split(START)[1].split(END)[0].strip()+'\n'
    for p in files:
        dest=destination/p.relative_to(source);dest.parent.mkdir(parents=True,exist_ok=True)
        data=p.read_bytes()
        # Historical private replay filenames are optional test inputs, not export data.
        if p.name=='test_m34.py':
            data=data.replace(b'm34-host-1798678704557670556.jsonl',b'm34-prefix-a.jsonl').replace(b'm34-host-1798679364564184967.jsonl',b'm34-prefix-b.jsonl')
        if p.name=='test_isolate.py':data=data.replace(b'forkbudget-m23-1798602563591049797.scope',b'forkbudget-m23-1800000000000000000.scope')
        dest.write_bytes(data)
    (destination/'README.md').write_text(guide)
    (destination/'evidence').mkdir()
    (destination/'evidence/release-measurements.json').write_text(json.dumps(measurements,indent=2)+'\n')
    provenance=dict(version='0.2.0',source_hashes={str(p.relative_to(source)):sha(p) for p in files},readme_source_sha256=sha(source/'README.md'),
      measurement_sources=measurements.get('sources',[]),
      excluded=['Git metadata','private roadmap and agent instructions','raw private logs','research extension','build products'],
      transformations=['public README section only','two optional replay fixture basenames and one synthetic test scope renamed',
                       'measurement fields projected; original files remain private and unchanged'],
      optional_test='one original-private M3.4 replay test skips when its private historical files are absent; all generated worker/oracle tests remain active')
    (destination/'PROVENANCE.json').write_text(json.dumps(provenance,indent=2)+'\n')
    for p in destination.rglob('*'):
        if p.is_file():
            data=p.read_text()
            home_pattern='/'+'home/'+r'[^/\s]+'
            require(not re.search(home_pattern+r'|BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY|(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{30,}',data),'private identifier/credential pattern in export')
            account=os.environ.get('USER','')
            require(len(account)<5 or account not in data,'private account identifier in export')
    entries=sorted(p for p in destination.rglob('*') if p.is_file())
    (destination/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.relative_to(destination).as_posix()}\n' for p in entries))
    verify_snapshot(destination)

def verify_snapshot(root):
    expected={}
    for line in (root/'SHA256SUMS').read_text().splitlines():
        digest,name=line.split('  ',1);rel=Path(name)
        require(not rel.is_absolute() and '..' not in rel.parts and name not in expected,'unsafe manifest path')
        expected[name]=digest
    actual={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() and p.name!='SHA256SUMS'}
    require(actual==set(expected),'manifest inventory differs')
    for name,h in expected.items():
        p=root/name;require(not p.is_symlink() and sha(p)==h,'manifest digest differs')
    return dict(files=len(expected)+1,logical_bytes=sum(p.stat().st_size for p in root.rglob('*') if p.is_file()),manifest_sha256=sha(root/'SHA256SUMS'))

def audit():
    import m32,m34,m35
    sources=[]; observations=[]; summaries={}
    def load(role,name):
        path=ROOT/'evidence'/name
        sources.append(dict(role=role,sha256=sha(path),rows=len(records(path))))
        return records(path)
    r=load('M3.1','m31-qualified.jsonl');rows=r[1:]
    require(len(rows)==45 and all(x['valid'] for x in rows),'M3.1 rows')
    for x in rows:
        require(x['base']['digest']==x['base']['parent'] or x['base']['parent']=='-','base lineage')
        require(all(c['digest']==x['base']['digest']==c['parent'] for c in x['copies']),'copy lineage')
        for c in x['copies']:
            require(c['logical_bytes']==x['base']['logical_bytes'],'copy size')
        observations.append(dict(milestone='M3.1',cell=x['cell'],rep=x['rep'],seed=x['seed'],
          import_ns=x['import_ns'],branch_ns=[c['branch_ns'] for c in x['copies']],
          logical_bytes=x['base']['logical_bytes'],allocated_bytes=[c['allocated_bytes'] for c in x['copies']]))
    summaries['M3.1']=dict(valid_cells=45,median_import_ns=statistics.median(x['import_ns'] for x in rows),median_branch_ns=statistics.median(c['branch_ns'] for x in rows for c in x['copies']))
    print('M3.1 recorded invariants PASS',flush=True)
    r=load('M3.2','m32-qualification.jsonl');scopes=[x for x in r if x.get('kind')=='scope-observation']
    require(len(scopes)==28 and all(x['audit_valid'] for x in scopes),'M3.2 audit rows')
    paired=[];ids=set()
    for wrapper in scopes:
        x=wrapper['observation'];raw=x['raw'];report=raw['report']
        require(raw['scope'] not in ids,'duplicate scope');ids.add(raw['scope'])
        require(raw['scope_state'].get('ControlGroup','')=='' and raw['scope_state']['ActiveState']=='inactive','scope cleanup')
        require(all(report[k] for k in ('cleanup_verified','membership_verified_before_release','limits_readback_verified','workspace_cleanup_verified','isolation_established')),'report gates')
        require(report['pids_current']==0,'remaining tasks')
        kv=m32.metrics(raw['stderr']+'\n'+bytes.fromhex(report['stderr_hex']).decode())
        require(kv['backend_actual']==kv['backend_requested']==x['backend'],'backend')
        require(kv['setup']=='verified' and kv['cleanup']=='empty-and-pins-released','backend lifecycle')
        if x['case'] in ('nonzero','exec-error','timeout','cancel-term'):
            require(kv['publication']=='discarded' and kv['branch_published']=='false','failed publication')
        item=dict(milestone='M3.2',case=x['case'],backend=x['backend'],rep=x['rep'],seed=x['seed'],
          upper_bytes=int(kv.get('upper_bytes',0)),whiteouts=int(kv.get('whiteouts',0)),publication=kv['publication'])
        if x['rep'] is not None:
            fixture=dict(part.split('=',1) for part in bytes.fromhex(report['stdout_hex']).decode().split() if '=' in part)
            calculated=dict(total_ns=x['create_ns']+round(raw['wall_ms']*1e6),create_ns=x['create_ns'],
              op_ns=int(fixture.get('op_ns',0)),publish_ns=int(kv['publication_ns']),cleanup_us=report['cleanup_us'],
              cpu_us=report['events_after']['cpu']['usage_usec']-report['events_before']['cpu']['usage_usec'])
            require(all(x[k]==v for k,v in calculated.items() if k in x),'recorded timing disagrees with raw report')
            require('final' not in x or x['final']['digest']==kv['merged_digest'],'published digest')
            fixed=dict(x,**{k:v for k,v in calculated.items() if k not in x},valid=True)
            fixed['final']=dict(digest=kv['merged_digest']);paired.append(fixed)
            item.update(calculated)
        observations.append(item)
    stats=m32.summary(paired)
    summaries['M3.2']={k:dict(full_total_ns=v['total_ns']['full'],overlay_total_ns=v['total_ns']['overlay'],
       paired_median_overlay_minus_full_ns=statistics.median(v['total_ns']['differences'])) for k,v in stats.items()}
    ones=[x for x in observations if x['milestone']=='M3.2' and x['case']=='one' and x['backend']=='overlay']
    require(len(ones)==5 and all(x['upper_bytes']==262144 for x in ones),'whole-file copy-up')
    require(all(x['whiteouts']==2 for x in observations if x['milestone']=='M3.2' and x['case'] in ('workspace-a','workspace-b')),'whiteouts')
    print('M3.2 recorded reports and 10 pairs PASS',flush=True)
    r=load('M3.3','m33-pilot-qualified.jsonl');rows=r[1:]
    require(len(rows)==75 and all(x['valid'] for x in rows),'M3.3 cells')
    require(len({(x['size_mib'],x['scenario'],x['rep']) for x in rows})==75,'checkpoint plan')
    for x in rows:
        observations.append(dict(milestone='M3.3',**{k:v for k,v in x.items() if k in ('size_mib','scenario','seed','rep','checkpoint_a_ns','restore_a_ns','checkpoint_b_ns','restore_b_ns','recovery_scan_ns','copy_only_ns','copy_only_durability','logical_bytes_stored','observed_allocated_bytes')}))
    summaries['M3.3']=dict(valid_cells=75,median_checkpoint_a_ns=statistics.median(x['checkpoint_a_ns'] for x in rows),median_restore_a_ns=statistics.median(x['restore_a_ns'] for x in rows))
    print('M3.3 recorded 75-cell matrix PASS',flush=True)
    names=['m34-host-1798678704557670556.jsonl','m34-host-1798679364564184967.jsonl','m34-host-1798680278448581997.jsonl']
    for name in names:load('M3.4',name)
    meta=records(ROOT/'evidence'/names[0])[0]
    prefix=m34.validate_preserved_prefix([ROOT/'evidence'/n for n in names],meta['sha256']['forkbudget'],meta['sha256']['worker'],meta['page_size'],meta['sha256']['source'])
    require(prefix['verified_scopes']==15,'M3.4 scopes')
    for name in names:
        for x in records(ROOT/'evidence'/name):
            if x.get('kind')=='pilot':
                worker=json.loads(bytes.fromhex(json.loads(x['stdout'])['stdout_hex']))
                for phase in worker['observations']:
                    dirty=[p['target_mapping'].get('private_dirty_kib') for p in phase['processes'] if p['target_mapping'].get('available')]
                    observations.append(dict(milestone='M3.4',case=x['case'],mode=x['mode'],rep=x['rep'],seed=x['seed'],phase=phase['phase'],
                      family_pss_kib=phase['family_pss_kib'],memory_current_bytes=phase['cgroup'].get('memory_current_bytes'),
                      target_private_dirty_kib=sum(dirty) if dirty and all(v is not None for v in dirty) else None))
    summaries['M3.4']=dict(valid_scopes=15)
    print('M3.4 complete deep replay PASS',flush=True)
    path=ROOT/'evidence/m35-host-1798694968633813481.jsonl';load('M3.5',path.name)
    result=m35.analyze([path],ROOT/'target/m37-audit-m35')
    require(result['pairs']['valid_pairs']==50 and len(result['observations'])==100,'M3.5 pairs')
    # These fields are measurement data, not host identifiers or opaque payloads.
    templates={(x['pair_id'],x['mode']):x for x in records(path)[0]['plan']}
    for x in result['observations']:
        template=templates[x['pair_id'],x['mode']]
        observations.append(dict(milestone='M3.5',seed=template['seed'],cell=template['cell'],rep=template['rep'],write_ops=template['write_ops'],
          **{k:v for k,v in x.items() if k not in ('run_id','pair_id','scope','events_written')}))
    summaries['M3.5']=dict(valid_scopes=100,valid_pairs=50,direction='independent minus prefork',duration_difference_stats_ns=result['pairs']['duration_difference_stats_ns'])
    print('M3.5 100 observations and 50 pairs PASS',flush=True)
    return enrich(dict(schema=1,kind='validated historical measurement replay; not new v0.2 kernel execution',sources=sources,summaries=summaries,observations=observations,
       limitations=['original workload/checkpoint fixtures are no longer present; recorded invariants are revalidated',
                    'snapshot omits host identifiers and raw reports; projections retain named measurement values',
                    'no universal speedup, arbitrary process cloning, hostile-code containment or complete crash-durability claim']))

def enrich(data):
    rows=[x for x in data['observations'] if x['milestone']=='M3.5']
    divergence=[]
    for mode in ('prefork','independent'):
        for dirty in (0,41,1024,4096):
            group=[x for x in rows if x['mode']==mode and x['size_mib']==16 and x['branches']==2 and x['pattern']=='scattered' and x['write_pages']==dirty]
            divergence.append(dict(mode=mode,distinct_pages_per_child=dirty,n=len(group),
               median_current_bytes=statistics.median(x['written_current_bytes'] for x in group),
               median_target_pss_kib=statistics.median(x['target_mapping_pss_written_kib'] for x in group),
               median_private_growth_kib=statistics.median(x['target_private_dirty_growth_kib'] for x in group),
               median_duration_ns=statistics.median(x['duration_ns'] for x in group)))
    data['summaries']['M3.5']['divergence']=divergence
    return data

def demo():
    require(BINARY.is_file(),'build release binary first')
    def run(*args):
        return subprocess.run([str(BINARY),*map(str,args)],capture_output=True,text=True,check=True,timeout=12)
    print('CURRENT native:',run('run','--','/usr/bin/printf','%s','hello').stdout)
    (ROOT/'target').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/'target',prefix='m37-demo-') as d:
        root=Path(d);source=root/'source';source.mkdir();(source/'seed').write_text('initial')
        store=root/'store'
        def ws(action,*args):
            r=run('workspace',action,store,*args)
            return json.loads(r.stdout) if r.stdout else None
        base=ws('import',source)
        ws('branch','left');ws('branch','right');ws('branch','layer','--backend','overlay')
        ws('checkpoint','left','original');(source/'seed').write_text('modified')
        ws('update','left',source)
        require(ws('inspect','left')['digest']!=base['digest'],'update publication')
        require(ws('inspect','right')['digest']==base['digest'],'independent sibling')
        ws('restore','original','left');require(ws('inspect','left')['digest']==base['digest'],'checkpoint restore')
        ws('recover')
        print('CURRENT workspace: full-copy update and publication, checkpoint/restore and sibling integrity PASS')
        print('PREPARATION ONLY: OverlayFS branch metadata; no OverlayFS mount in this demo')
        ws('remove-checkpoint','original')
        for name in ('left','right','layer','base'):ws('remove',name)
        require(not store.exists(),'store cleanup')
    print('CURRENT owned demo fixtures cleaned')
    replay=ROOT/'evidence/release-measurements.json'
    if not replay.exists():replay=ROOT/'evidence/m37-measurements.json'
    data=json.loads(replay.read_text())
    print('REPLAY ONLY: historical OverlayFS mounts, rollback, prefork sharing, telemetry and owned cgroup cleanup')
    print(json.dumps(data['summaries'],indent=2))

def smoke_plan():
    result=dict(status='PROPOSED; requires separate exact live approval',scopes=4,cpus=[0,1],cpu_max='100000/100000',memory_bytes=134217728,swap_bytes=0,pids=16,
      preflight=dict(available_bytes_min=2147483648,full_psi_avg10_max=1.0,target_free_bytes_min=1073741824,project_bytes_max=12884901888),
      watchdog_seconds=dict(worker=10,scope=25,escalation=3,runner=32,whole=180),
      cases=['combined resource fixture with telemetry','one OverlayFS workspace edit/publication','one full-copy workspace edit/publication','1 MiB controlled prefork read-only: two children, zero dirty pages, seed 340400'],
      cleanup='exact owned scope inactive/empty plus owned fixture and store cleanup',stop_on_first_failure=True,retry=False)
    fixtures={'resources':ROOT/'target/m37-checks/resources-strict',
              'overlay':ROOT/'target/m37-checks/overlay-static',
              'prefork':ROOT/'target/m37-checks/prefork-strict'}
    result['executable_sha256']={str(p.relative_to(ROOT)):sha(p) for p in [BINARY,*fixtures.values()]}
    result['fixture_preparation']=dict(seed=370701,source_files=['f00','f01','f02','f03'],bytes_per_file=262144,
      generator='m31.fixture(source,(1024,4,1,"even",1,0),370701); require f00 first byte not X or Y',
      empty_directory='input/empty',owned_root='fresh project target/m37-smoke-owned-* directory, owner UID, mode 0700',
      peer_state='peer/state containing invalid',store='import base once; branch layer with --backend overlay; branch copy with full-copy',
      workspaces='empty owned workspaces directory, mode 0700')
    commands=[]
    for index,kind in enumerate(('combined','overlay','full-copy','prefork')):
        prefix='m23' if kind in ('overlay','full-copy') else 'm34' if kind=='prefork' else 'm22'
        scope=f'forkbudget-{prefix}-<fresh_ns>.scope'
        env=['FORKBUDGET_LIMITS_LIVE=1']
        args=['constrained','--scope',scope,'--cpu-max','100000/100000',
              '--memory-max','134217728','--pids-max','16','--telemetry','50']
        if kind in ('overlay','full-copy'):
            env+=['FORKBUDGET_ISOLATION_LIVE=1']
            if kind=='overlay':env+=['FORKBUDGET_OVERLAY_LIVE=1']
            args+=['--isolation','user-mount','--workspace-root','<owned>/workspaces',
                   '--fixture',str(fixtures['overlay']),'--store','<owned>/store',
                   '--branch','layer' if kind=='overlay' else 'copy','--backend',kind,
                   '--input','alpha' if kind=='overlay' else 'beta','--','/fixture',
                   'workspace-a' if kind=='overlay' else 'workspace-b','<owned>/peer/state']
        elif kind=='combined':args+=['--',str(fixtures['resources']),'combined']
        else:args+=['--',str(fixtures['prefork']),'--mode','prefork','--size-mib','1',
                    '--branches','2','--write-pages','0','--seed','340400']
        command=['/usr/bin/timeout','--foreground','--signal=TERM','--kill-after=3s','25s',
          '/usr/bin/systemd-run','--user','--scope','--collect','--unit='+scope,'--property=Delegate=yes',
          '/usr/bin/taskset','-c','0,1','/usr/bin/env',*env,str(BINARY),*args]
        commands.append(dict(index=index,case=kind,scope_template=scope,command_template=command))
    result['commands']=commands
    result['verification']=['exact binary and fixture hashes','fresh preflight before each scope',
      'membership and limits verified, zero swap and no OOM/PID rejection','actual overlay mount and upper/whiteout metrics',
      'independent successful publications and unchanged base digest','checkpoint edited layer, restore baseline then edited version, verify digests',
      'prefork checksums, target sharing and child reaping','all owned scopes inactive/empty; workspaces absent',
      'remove owned checkpoints, branches, base and exact known fixtures only']
    result['execution_gate']='This module only prints the proposal; it has no live execution mode. Review and approve this exact plan before a host runner is invoked.'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit',action='store_true');parser.add_argument('--demo',action='store_true')
    parser.add_argument('--snapshot',type=Path);parser.add_argument('--verify-snapshot',type=Path)
    parser.add_argument('--smoke-plan',action='store_true')
    args=parser.parse_args()
    if args.audit:
        data=audit();(ROOT/'evidence/m37-measurements.json').write_text(json.dumps(data,indent=2)+'\n')
    elif args.demo:demo()
    elif args.snapshot:
        data=json.loads((ROOT/'evidence/m37-measurements.json').read_text());snapshot(ROOT,args.snapshot,data)
        print(json.dumps(verify_snapshot(args.snapshot),indent=2))
    elif args.verify_snapshot:print(json.dumps(verify_snapshot(args.verify_snapshot),indent=2))
    elif args.smoke_plan:print(json.dumps(smoke_plan(),indent=2))
    else:parser.error('choose an explicit non-live operation')

if __name__=='__main__':main()
