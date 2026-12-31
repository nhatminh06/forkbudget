"""Controlled private-startup-channel tests; never accesses cgroups."""
import errno
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile


def scenario(mode, binary):
    with tempfile.TemporaryDirectory(prefix='forkbudget-startup-') as directory:
        marker = Path(directory) / 'ran'
        if mode == 'exec-error':
            argv = ['/forkbudget-m22-no-such-program']
        elif mode == 'literal':
            argv = [b'/usr/bin/printf', b'<%s>', b'a b', b'', b'*', b'$HOME', b'\xff']
        elif mode == 'fds':
            argv = [sys.executable, '-c', 'import os,sys; fd=int(sys.argv[1]); assert sys.stdin.read()=="";\ntry: os.fstat(fd)\nexcept OSError as e: assert e.errno==9\nelse: raise AssertionError("status fd leaked")', 'FD']
        elif mode == 'overlay-fd-failure':
            argv = []
        else:
            argv = [sys.executable, '-c', 'from pathlib import Path; import sys; Path(sys.argv[1]).write_text("ran")', str(marker)]
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb", buffering=0) as reader, os.fdopen(write_fd,"wb",buffering=0) as writer:
            fd = writer.fileno()
            if mode == 'fds': argv[-1] = str(fd)
            pass_fds = (fd,)
            extra_env = {}
            if mode == 'overlay-fd-failure':
                root_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                pass_fds = (fd, root_fd)
                command = [binary, '__limit_start', str(fd), '--isolate', str(root_fd),
                           '--overlay', '2147483647', '--', '/usr/bin/true']
                extra_env = {'FORKBUDGET_ISOLATION_LIVE':'1','FORKBUDGET_OVERLAY_LIVE':'1'}
            else:
                command = [binary, '__limit_start', str(fd), '--', *argv]
            child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     pass_fds=pass_fds, env={**os.environ, 'FORKBUDGET_LIMIT_HELPER':'1', **extra_env})
            writer.close()
            if mode == 'overlay-fd-failure': os.close(root_fd)
            try:
                if mode == 'overlay-fd-failure':
                    status = reader.read(6)
                    stdout, stderr = child.communicate(timeout=3)
                    assert status[:2] == b'X\x07' and len(status) == 6, status
                    assert int.from_bytes(status[2:], sys.byteorder, signed=True) == errno.EBADF
                    assert child.returncode == 126 and not stdout and not marker.exists()
                    print(mode, 'PASS', 'exit',child.returncode,'status_bytes',len(status))
                    return
                assert reader.read(1) == b'R', 'helper did not reach private readiness barrier'
                assert not marker.exists()
                assert child.poll() is None
                if mode == 'cancel':
                    child.terminate()
                    child.stdin.close()
                elif mode == 'attachment-failure':
                    child.stdin.close()  # Parent refuses release: EOF must prevent arbitrary exec.
                else:
                    child.stdin.write(b'G')
                    child.stdin.close()
                child.stdin = None
                stdout, stderr = child.communicate(timeout=3)
                status = b''
                while len(status) < 5:
                    data = reader.read(5-len(status))
                    if not data: break
                    status += data
                if mode == 'attachment-failure':
                    assert child.returncode == 126 and len(status) == 4 and not marker.exists()
                elif mode == 'cancel':
                    assert child.returncode == -signal.SIGTERM and not marker.exists()
                elif mode == 'exec-error':
                    assert child.returncode == 127 and int.from_bytes(status,sys.byteorder,signed=True)==errno.ENOENT
                else:
                    assert child.returncode == 0 and not status and not stderr, (child.returncode,stderr,status)
                    if mode == 'literal': assert stdout == b'<a b><><*><$HOME><\xff>'
                    elif mode != 'fds': assert marker.read_text() == 'ran'
                print(mode, 'PASS', 'exit',child.returncode,'status_bytes',len(status))
            finally:
                if child.poll() is None: child.kill()
                child.wait(timeout=1)
                for stream in [child.stdin,child.stdout,child.stderr]:
                    if stream: stream.close()


if __name__ == '__main__': scenario(sys.argv[1],sys.argv[2])
