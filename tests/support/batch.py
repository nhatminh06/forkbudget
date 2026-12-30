"""Real bounded batch fixtures; reuse the qualified owned-process test cleanup."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
import groups


def write_manifest(path, commands):
    data = bytearray()
    for command in commands:
        data.extend(str(len(command)).encode() + b"\0")
        for argument in command:
            data.extend(os.fsencode(argument) + b"\0")
    path.write_bytes(data)


def event(root, index, phase):
    return root / f"job-{index}.{phase}"


def fixture(mode, root, index, width, total):
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.alarm(4)

    def terminate(_number, _frame):
        event(root, index, "term").write_text(str(time.monotonic_ns()))
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, terminate)
    groups.record(root)
    if mode == "cancel":
        if os.fork() == 0:
            signal.alarm(4)
            groups.record(root)
            (root / f"worker-{os.getppid()}.ready").write_text("ready")
            while True:
                time.sleep(0.01)
        until = time.monotonic() + 1
        while not (root / f"worker-{os.getpid()}.ready").exists():
            assert time.monotonic() < until
            time.sleep(0.005)
    item = groups.identity(os.getpid())
    item["time_ns"] = time.monotonic_ns()
    event(root, index, "start").write_text(json.dumps(item))
    if mode in {"cancel", "timeout"}:
        while True:
            time.sleep(0.01)
    if mode in {"barrier", "truncate", "race"}:
        first = index // width * width
        peers = range(first, min(first + width, total))
        until = time.monotonic() + 1.5
        while not all(event(root, peer, "start").exists() for peer in peers):
            assert time.monotonic() < until, "concurrency barrier did not open"
            time.sleep(0.005)
    if mode == "truncate":
        for _ in range(64):
            os.write(1, bytes([65 + index]) * 4096)
            os.write(2, bytes([97 + index]) * 4096)
    else:
        os.write(1, f"job:{index}".encode())
    event(root, index, "finish").write_text(str(time.monotonic_ns()))


def verify_summary(report, count):
    assert report["accepted_jobs"] == count, report
    jobs = report["jobs"]
    assert len(jobs) == count and [job["id"] for job in jobs] == list(range(1, count + 1))
    categories = {"Succeeded": "successful_jobs", "Failed": "failed_jobs",
                  "TimedOut": "timed_out_jobs", "Cancelled": "cancelled_jobs"}
    assert all(job["state"] in categories for job in jobs)
    for state, key in categories.items():
        assert sum(job["state"] == state for job in jobs) == report[key]
    assert sum(report[key] for key in categories.values()) == count
    assert sum(job["started"] for job in jobs) == report["started_jobs"]
    assert report["max_concurrent_jobs"] <= report["concurrency"] <= 4
    assert report["elapsed_ms"] >= 0
    for job in jobs:
        assert job["queue_wait_ms"] >= 0
        if not job["started"]:
            assert job["execution_duration_ms"] is None
        for stream in ["stdout", "stderr"]:
            assert len(bytes.fromhex(job[stream + "_hex"])) <= 65536


def validation_cases(binary):
    groups.become_test_subreaper()
    with tempfile.TemporaryDirectory(prefix="forkbudget-m13-input-") as directory:
        root = Path(directory)
        manifest = root / "batch.bin"
        command = [sys.executable, __file__, "fixture", "quick", directory, "0", "1", "1"]
        write_manifest(manifest, [command])
        valid = manifest.read_bytes()

        def invoke(options=(), path=manifest, accepted=False):
            result = subprocess.run([binary, "batch", *options, "--", str(path)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=3)
            if accepted:
                assert result.returncode == 0 and result.stderr == b"", (result.returncode, result.stderr)
                data = json.loads(result.stdout)
                verify_summary(data, 1)
                assert data["successful_jobs"] == 1
            else:
                assert result.returncode == 2 and not result.stdout, (result.returncode, result.stdout, result.stderr)
                assert not list(root.glob("*.start")), "rejected input spawned a fixture"

        try:
            configurations = [["--jobs", value] for value in ["0", "-1", "5", "999999999", "", b"\xff"]]
            configurations += [["--queue-capacity", value] for value in ["0", "33", "-1"]]
            configurations += [["--jobs", "1", "--jobs", "2"], ["--queue-capacity", "1", "--queue-capacity", "2"],
                               ["--unknown", "1"], ["--jobs"]]
            for options in configurations: invoke(options)
            malformed = [b"", b"0\0", b"65\0", b"+1\0/usr/bin/true\0", b"1\0\0",
                         b"1\0/usr/bin/true", valid + b"\0", valid + b"2\0/usr/bin/true\0",
                         valid + b"2\0/usr/bin/true\0" + b"x" * 16385 + b"\0", b"x" * 131073]
            for data in malformed:
                manifest.write_bytes(data)
                invoke()
            manifest.write_bytes(valid)
            link = root / "link"
            link.symlink_to(manifest)
            invoke(path=link)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            invoke(path=fifo)
            write_manifest(manifest, [["/usr/bin/true"] + [""] * 63])
            invoke(accepted=True)
            write_manifest(manifest, [["/usr/bin/printf", "%s", "x" * 16384]])
            invoke(accepted=True)
            prefix = b"9\0/usr/bin/true\0" + (b"x" * 16384 + b"\0") * 7
            tail = 131072 - len(prefix) - 1
            assert 0 <= tail <= 16384
            manifest.write_bytes(prefix + b"x" * tail + b"\0")
            assert manifest.stat().st_size == 131072
            invoke(accepted=True)
            print(json.dumps({"scenario": "input-contract", "rejected_options": len(configurations),
                              "rejected_manifests": len(malformed), "nonregular_rejected": 2,
                              "accepted_argc_boundary": 64, "accepted_argument_bytes": 16384,
                              "accepted_manifest_bytes": 131072}))
        finally:
            until = time.monotonic() + 5
            while True:
                items = groups.records(root)
                groups.reap_adopted(items)
                if not any(groups.present(item) for item in items): break
                assert time.monotonic() < until, "input fixture cleanup failed"
                time.sleep(0.01)


def drive(scenario, binary):
    groups.become_test_subreaper()
    with tempfile.TemporaryDirectory(prefix="forkbudget-m13-") as directory:
        root = Path(directory)
        manifest = root / "batch.bin"
        width = {"one": 1, "four": 4, "capacity": 4, "fifo": 1}.get(scenario, 2)
        count = 32 if scenario == "capacity" else 4
        mode = "barrier"
        if scenario in {"cancel", "term"}: mode = "cancel"
        if scenario == "race": mode = "race"
        if scenario == "truncation": mode = "truncate"
        if scenario in {"capacity", "failure", "spawn", "timeout", "validation", "bytes"}: mode = "quick"

        def command(index, kind=mode):
            return [sys.executable, __file__, "fixture", kind, directory,
                    str(index), str(width), str(count)]

        commands = [command(index) for index in range(count)]
        if scenario == "failure": commands[1] = ["/usr/bin/sh", "-c", "exit 7"]
        if scenario == "spawn": commands[1] = ["/forkbudget-m13-no-such-program"]
        if scenario == "timeout":
            count = 3
            commands = [command(0, "timeout"), command(1, "quick"), command(2, "timeout")]
        if scenario == "bytes":
            commands = [[b"/usr/bin/printf", b"<%s>", b"a b", b"", b"*", b"$HOME", b"\xff"]]
            count = 1
        write_manifest(manifest, commands)
        options = [] if scenario == "default" else ["--jobs", str(width)]
        rejected = scenario in {"invalid", "overfull", "queue", "validation"}
        if scenario == "overfull": write_manifest(manifest, commands * 9)
        if scenario == "queue": options += ["--queue-capacity", "1"]
        if scenario == "invalid": options = ["--jobs", "5"]
        if scenario == "validation": manifest.write_bytes(manifest.read_bytes() + b"2\0/usr/bin/true\0")
        started = time.monotonic()
        child = subprocess.Popen([binary, "batch", *options, "--", str(manifest)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        pidfd = None
        try:
            pidfd = os.pidfd_open(child.pid)
            if scenario in {"cancel", "term", "race"}:
                until = started + 1.5
                while not all(event(root, index, "start").exists() for index in range(width)):
                    observed = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    assert observed is None, "batch exited before the controlled start barrier"
                    assert time.monotonic() < until, "batch start barrier timeout"
                    time.sleep(0.005)
                try:
                    signal.pidfd_send_signal(pidfd, signal.SIGTERM if scenario == "term" else signal.SIGINT)
                except ProcessLookupError:
                    assert scenario == "race"
            stdout, stderr = child.communicate(timeout=9)
            if rejected:
                assert child.returncode == 2 and not stdout, (child.returncode, stdout, stderr)
                assert not list(root.glob("*.start")), "invalid batch started a job"
                print(json.dumps({"scenario": scenario, "exit": 2, "started_fixtures": 0}))
                return
            assert stderr == b"", stderr
            assert len(stdout) < 9 * 1024 * 1024, "summary bound exceeded"
            report = json.loads(stdout)
            verify_summary(report, count)
            jobs = report["jobs"]
            if scenario in {"cancel", "term"}:
                request = signal.SIGTERM if scenario == "term" else signal.SIGINT
                assert child.returncode == 128 + request
                assert report["started_jobs"] == width and report["cancelled_jobs"] == count
                assert all(not job["started"] for job in jobs[width:])
                assert all(not event(root, index, "start").exists() for index in range(width, count))
            elif scenario == "race":
                assert child.returncode in {0, 130}
            elif scenario in {"failure", "spawn", "timeout"}:
                assert child.returncode == 1, (child.returncode, report)
                if scenario == "timeout":
                    assert report["timed_out_jobs"] == 2 and report["successful_jobs"] == 1
                    short_finish = int(event(root, 1, "finish").read_text())
                    for index in [0, 2]:
                        assert short_finish < int(event(root, index, "term").read_text())
                        assert jobs[index]["execution_duration_ms"] >= 1900
                else:
                    assert report["failed_jobs"] == 1 and report["successful_jobs"] == count - 1
                    assert jobs[1]["outcome"] == ("spawn_error" if scenario == "spawn" else "nonzero_exit")
                    assert report["started_jobs"] == count - (scenario == "spawn")
            else:
                assert child.returncode == 0 and report["successful_jobs"] == count, (child.returncode, report)
            if scenario in {"default", "one", "two", "four", "fifo"}:
                assert report["max_concurrent_jobs"] == width
                events = []
                for index in range(count):
                    item = json.loads(event(root, index, "start").read_text())
                    events += [(item["time_ns"], 1), (int(event(root, index, "finish").read_text()), -1)]
                live = maximum = 0
                for _, change in sorted(events):
                    live += change
                    maximum = max(maximum, live)
                assert maximum == width, (maximum, width)
                assert [job["admission_order"] for job in jobs] == list(range(1, count + 1))
                if width == 1:
                    order = sorted(range(count), key=lambda index: json.loads(event(root, index, "start").read_text())["time_ns"])
                    assert order == list(range(count)), order
            if scenario == "truncation":
                for index, job in enumerate(jobs):
                    assert bytes.fromhex(job["stdout_hex"]) == bytes([65 + index]) * 65536
                    assert bytes.fromhex(job["stderr_hex"]) == bytes([97 + index]) * 65536
                    assert job["stdout_truncated"] and job["stderr_truncated"]
            if scenario == "bytes":
                assert bytes.fromhex(jobs[0]["stdout_hex"]) == b"<a b><><*><$HOME><\xff>"
            items = groups.records(root)
            until = time.monotonic() + 0.5
            while any(groups.running(item) for item in items) and time.monotonic() < until:
                time.sleep(0.005)
            assert not any(groups.running(item) for item in items), items
            print(json.dumps({"scenario": scenario, "exit": child.returncode,
                              "totals": {key: value for key, value in report.items() if key != "jobs"},
                              "states": [job["state"] for job in jobs],
                              "queue_wait_ms": [job["queue_wait_ms"] for job in jobs]}))
        finally:
            if child.returncode is None:
                if pidfd is None: child.kill()
                else:
                    try: signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                    except ProcessLookupError: pass
                child.communicate(timeout=1)
            if pidfd is not None: os.close(pidfd)
            until = started + 13.5
            while True:
                items = groups.records(root)
                groups.reap_adopted(items)
                if not any(groups.present(item) for item in items): break
                assert time.monotonic() < until, "independent batch fixture cleanup failed"
                time.sleep(0.01)


if __name__ == "__main__":
    if sys.argv[1] == "fixture":
        fixture(sys.argv[2], Path(sys.argv[3]), *map(int, sys.argv[4:7]))
    elif sys.argv[1] == "input-contract":
        validation_cases(sys.argv[2])
    else:
        drive(sys.argv[1], sys.argv[2])
