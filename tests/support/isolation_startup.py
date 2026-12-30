"""Only pre-release barriers: NEVER releases G or performs a namespace syscall."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

def main(binary):
    for mode in ['cancel', 'refuse']:
        with tempfile.TemporaryDirectory(prefix='fb-m23-barrier-') as root:
            directory=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            reader,writer=os.pipe()
            child=subprocess.Popen([binary,'__limit_start',str(writer),'--isolate',str(directory),'--','/fixture'],
                                   stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                   pass_fds=(writer,directory),env={'FORKBUDGET_LIMIT_HELPER':'1','FORKBUDGET_ISOLATION_LIVE':'1'})
            os.close(writer)
            try:
                assert os.read(reader,1)==b'R'
                for name in ['user','mnt']:
                    assert os.readlink(f'/proc/{child.pid}/ns/{name}')==os.readlink(f'/proc/self/ns/{name}')
                if mode=='cancel':child.terminate()
                child.stdin.close();child.stdin=None
                out,err=child.communicate(timeout=3)
                assert child.returncode==(-signal.SIGTERM if mode=='cancel' else 126)
                assert not out and b'isolation_setup' not in err
                assert list(Path(root).iterdir())==[]
            finally:
                if child.poll() is None:child.kill()
                child.wait(timeout=1);os.close(reader);os.close(directory)
    print('PASS: cancellation/refusal before G; no namespace mutation')

if __name__=='__main__':main(sys.argv[1])
