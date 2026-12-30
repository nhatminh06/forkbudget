"""Bounded Linux fixtures and an independent, test-only subreaper driver."""

import ctypes
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time


def identity(pid):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
        return {"pid": pid, "state": fields[0], "ppid": int(fields[1]),
                "pgid": int(fields[2]), "sid": int(fields[3]), "start": fields[19]}
    except FileNotFoundError:
        return None


def record(root):
    item = identity(os.getpid())
    temporary = root / f"{os.getpid()}.tmp"
    temporary.write_text(json.dumps(item))
    temporary.rename(root / f"{os.getpid()}.json")


def publish_ready(root, pid):
    temporary = root / "ready.tmp"
    temporary.write_text(str(pid))
    temporary.rename(root / "ready")


def fixture(mode, root):
    # Independent fallback: every fixture process self-terminates in four seconds.
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.alarm(4)

    def graceful(_number, _frame):
        (root / f"{os.getpid()}.term").write_text("SIGTERM handled")
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, signal.SIG_IGN if mode in {"ignore", "held"} else graceful)
    record(root)
    if mode != "normal":
        for _ in range(2):
            if os.fork() == 0:
                signal.alarm(4)
                record(root)
                print(f"child-out:{os.getpid()}", flush=True)
                print(f"child-err:{os.getpid()}", file=sys.stderr, flush=True)
                while True:
                    time.sleep(0.02)
        deadline = time.monotonic() + 1
        while len(list(root.glob("*.json"))) != 3:
            assert time.monotonic() < deadline, "fixture children did not register"
            time.sleep(0.005)
    publish_ready(root, os.getpid())
    if mode in {"normal", "fast", "held"}:
        return
    while True:
        time.sleep(0.02)


def become_test_subreaper():
    # Read the installed UAPI definition instead of guessing the prctl constant.
    header = Path("/usr/include/linux/prctl.h").read_text()
    option = int(re.search(r"^#define\s+PR_SET_CHILD_SUBREAPER\s+(\d+)", header, re.M)[1])
    library = ctypes.CDLL(None, use_errno=True)
    library.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    library.prctl.restype = ctypes.c_int
    if library.prctl(option, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "test-only subreaper unavailable")


def records(root):
    return [json.loads(path.read_text()) for path in root.glob("*.json")]


def running(item):
    now = identity(item["pid"])
    return now is not None and now["start"] == item["start"] and now["state"] not in {"Z", "X"}


def present(item):
    now = identity(item["pid"])
    return now is not None and now["start"] == item["start"]


def reap_adopted(items):
    # Only exact recorded fixture identities; never a host-wide process selection.
    for item in items:
        now = identity(item["pid"])
        if now is not None and now["start"] == item["start"]:
            try:
                os.waitpid(item["pid"], os.WNOHANG)
            except ChildProcessError:
                pass


def drive(scenario, binary):
    become_test_subreaper()
    mode = {"normal": "normal", "descendants": "fast", "fast": "fast",
            "held": "held", "timeout": "graceful", "graceful": "graceful",
            "ignore": "ignore", "int": "graceful", "term": "graceful",
            "race": "fast"}[scenario]
    with tempfile.TemporaryDirectory(prefix="forkbudget-m12-") as directory:
        root = Path(directory)
        started = time.monotonic()
        child = subprocess.Popen([binary, "run", "--", sys.executable, __file__,
                                  "fixture", mode, directory],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        pidfd = None
        try:
            pidfd = os.pidfd_open(child.pid)
            ready_deadline = started + 1.5
            while not (root / "ready").exists():
                assert time.monotonic() < ready_deadline, "fixture readiness timeout"
                time.sleep(0.005)
            leader = int((root / "ready").read_text())
            items = records(root)
            leader_record = next(item for item in items if item["pid"] == leader)
            assert leader_record["ppid"] == child.pid, "fixture is not owned by this supervisor"
            assert all(item["pgid"] == leader for item in items), items
            if scenario in {"int", "term", "race"}:
                request = signal.SIGINT if scenario in {"int", "race"} else signal.SIGTERM
                try:
                    signal.pidfd_send_signal(pidfd, request)
                except ProcessLookupError:
                    assert scenario == "race", "supervisor exited before cancellation"
            stdout, stderr = child.communicate(timeout=4.5)
            lines = [line for line in stderr.decode().splitlines()
                     if line.startswith("forkbudget run_id=")]
            assert lines, stderr
            report = dict(part.split("=", 1) for part in lines[-1].split()[1:])
            assert report["pgid"] == str(leader), report
            assert len({item["sid"] for item in items}) == 1
            if scenario in {"int", "term"}:
                request = signal.SIGINT if scenario == "int" else signal.SIGTERM
                assert child.returncode == 128 + request, (child.returncode, report)
                assert report["outcome"] == "cancelled", report
                assert report["cancel_signal"] == str(request), report
            elif scenario == "race":
                assert report["outcome"] in {"success", "cancelled"}, report
                assert child.returncode in {0, 130}, child.returncode
            elif scenario in {"timeout", "graceful", "ignore"}:
                assert child.returncode == 124, (child.returncode, report)
                assert report["outcome"] == "timeout", report
            else:
                assert child.returncode == 0, (child.returncode, report)
                assert report["outcome"] == "success", report
            if scenario == "ignore":
                assert report["signal"] == "9" and report["leader_exited_before_kill"] == "false", report
            if scenario in {"graceful", "int", "term"}:
                assert report["code"] == "0" and report["leader_exited_before_kill"] == "true", report
                assert (root / f"{leader}.term").exists(), "graceful handler did not run"
            assert report["stdout_incomplete"] == report["stderr_incomplete"] == "false", report
            assert len(stdout) <= 65536 and len(stderr) < 66560
            if mode != "normal":
                assert b"child-out:" in stdout and b"child-err:" in stderr
            cleanup_deadline = time.monotonic() + 0.5
            while any(running(item) for item in items) and time.monotonic() < cleanup_deadline:
                time.sleep(0.005)
            states = {str(item["pid"]): identity(item["pid"]) for item in items}
            assert not any(running(item) for item in items), states
            current_leader = identity(leader)
            assert current_leader is None or current_leader["start"] != leader_record["start"], "direct child was not reaped"
            print(json.dumps({"scenario": scenario, "exit": child.returncode,
                              "report": report, "owned_states_before_test_reap": states}, sort_keys=True))
        finally:
            # pidfd identifies only our supervisor, never an arbitrary numeric group.
            if child.returncode is None:
                if pidfd is None:
                    child.kill()  # Exact unreaped Popen-owned child if pidfd setup failed.
                else:
                    try:
                        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                child.communicate(timeout=1)
            if pidfd is not None:
                os.close(pidfd)
            # On a failed assertion, bounded fixtures expire independently via alarm.
            cleanup_deadline = started + 6.5
            while True:
                items = records(root)
                reap_adopted(items)
                if not any(present(item) for item in items):
                    break
                assert time.monotonic() < cleanup_deadline, "independent fixture cleanup failed"
                time.sleep(0.01)


def check_ready_publication():
    with tempfile.TemporaryDirectory(prefix="forkbudget-ready-") as directory:
        root = Path(directory)
        original = Path.write_text
        def interrupted_write(path, value):
            with path.open("w") as stream:
                assert not (root / "ready").exists(), "ready visible before contents complete"
                return stream.write(value)
        Path.write_text = interrupted_write
        try:
            publish_ready(root, 123)
        finally:
            Path.write_text = original
        assert (root / "ready").read_text() == "123"
        print("PASS: ready publication is atomic")


if __name__ == "__main__":
    if sys.argv[1] == "ready-publication":
        check_ready_publication()
    elif sys.argv[1] == "fixture":
        fixture(sys.argv[2], Path(sys.argv[3]))
    else:
        drive(sys.argv[1], sys.argv[2])
