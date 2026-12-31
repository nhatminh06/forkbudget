"""Bounded checkpoint pilot; run from the repository root on two CPUs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import resource
import shutil
import subprocess
import tempfile
import threading
import time
import uuid

BINARY = Path("target/release/forkbudget")
SIZES_MIB = (1, 2, 4)  # Existing per-tree limit is 4 MiB.
SCENARIOS = ("unchanged", "single-file", "multiple-files", "deletion", "retained-versions")
REPETITIONS = 5
SEED = 33001


def sha(data):
    return hashlib.sha256(data).hexdigest()


def preflight():
    memory = int(next(x.split()[1] for x in Path("/proc/meminfo").read_text().splitlines()
                      if x.startswith("MemAvailable:"))) * 1024
    full = {kind: float(next(x for x in Path("/proc/pressure", kind).read_text().splitlines()
                             if x.startswith("full ")).split()[1].split("=")[1])
            for kind in ("memory", "io")}
    free = shutil.disk_usage("target").free
    project = int(subprocess.check_output(["du", "-sb", "target"], text=True).split()[0])
    if memory < 2**31 or max(full.values()) > 1 or free < 2**30 or project > 12 * 1024**3:
        raise RuntimeError(f"preflight stop: available={memory} full_avg10={full} disk_free={free} target_bytes={project}")
    return dict(available_bytes=memory, full_avg10=full, target_free_bytes=free, target_bytes=project)


def workspace(action, store, *args):
    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3, 4 * 1024**3))
    begin = time.perf_counter_ns()
    result = subprocess.run([BINARY, "workspace", action, str(store), *args],
                            capture_output=True, text=True, timeout=20, check=False,
                            preexec_fn=limits)
    elapsed = time.perf_counter_ns() - begin
    if result.returncode:
        raise RuntimeError(f"{action} exit={result.returncode}: {result.stderr[:512]}")
    value = json.loads(result.stdout) if result.stdout.strip().startswith("{") else None
    phases = {}
    for line in result.stderr.splitlines():
        if line.startswith("forkbudget checkpoint "):
            phases = {k: int(v) for k, v in (token.split("=", 1) for token in line.split()[2:])
                      if k.endswith("_ns")}
    return elapsed, value, phases


def allocated(root):
    total = root.lstat().st_blocks * 512
    for path in root.rglob("*"):
        total += path.lstat().st_blocks * 512
    return total


class StagePeak:
    def __init__(self, store):
        self.path = store / ".checkpoint-building"
        self.stop = threading.Event()
        self.bytes = 0
        self.thread = threading.Thread(target=self.sample, daemon=True)

    def sample(self):
        while not self.stop.is_set():
            if self.path.exists():
                try:
                    self.bytes = max(self.bytes, allocated(self.path))
                except FileNotFoundError:
                    pass
            self.stop.wait(0.0005)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join()


def fixture(root, size_mib, seed):
    source = root / "source"
    source.mkdir(mode=0o700)
    rng = random.Random(seed)
    each = size_mib * 1024 * 1024 // 4
    for index in range(4):
        (source / f"file{index}").write_bytes(rng.randbytes(each))
    return source


def validate_tree(path, expected):
    actual = {item.name: item.read_bytes() for item in path.iterdir() if item.is_file()}
    assert actual == expected
    return sha(b"".join(f"f 0600 {len(actual[k])} {sha(actual[k])} {k}\n".encode()
                      for k in sorted(actual)))


def cell(root, size_mib, scenario, seed):
    source = fixture(root, size_mib, seed)
    store = root / "store"
    usage0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    import_ns, base, _ = workspace("import", store, source)
    branch_ns, branch, _ = workspace("branch", store, "work")
    initial = {p.name: p.read_bytes() for p in source.iterdir()}
    assert base["digest"] == branch["digest"]
    cp_a_ns = inspect_ns = restore_a_ns = cp_b_ns = restore_b_ns = 0
    phases_a = phases_b = {}
    peak = 0

    with StagePeak(store) as watch:
        cp_a_ns, cp_a, phases_a = workspace("checkpoint", store, "work", "A")
    peak = max(peak, watch.bytes)
    inspect_ns, inspected, _ = workspace("inspect-checkpoint", store, "A")
    assert inspected["digest"] == cp_a["digest"] == base["digest"]
    restore_a_ns, restored_a, _ = workspace("restore", store, "A", "work")
    assert restored_a["digest"] == cp_a["digest"]

    expected_b = dict(initial)
    if scenario == "single-file":
        expected_b["file0"] = bytes([expected_b["file0"][0] ^ 255]) + expected_b["file0"][1:]
    elif scenario == "multiple-files":
        for name in expected_b:
            expected_b[name] = bytes([expected_b[name][0] ^ 255]) + expected_b[name][1:]
    elif scenario == "deletion":
        expected_b.pop("file3")
    elif scenario == "retained-versions":
        expected_b["file0"] = b"retained version edit" + expected_b["file0"][21:]

    if scenario != "unchanged":
        for name, contents in expected_b.items():
            (source / name).write_bytes(contents)
        if scenario == "deletion":
            (source / "file3").unlink()
        workspace("update", store, "work", source)
        with StagePeak(store) as watch:
            cp_b_ns, cp_b, phases_b = workspace("checkpoint", store, "work", "B")
        peak = max(peak, watch.bytes)
        release_a_for_capacity = size_mib == 4
        if release_a_for_capacity:
            workspace("remove-checkpoint", store, "A")
        restore_b_ns, restored_b, _ = workspace("restore", store, "B", "work")
        assert restored_b["digest"] == cp_b["digest"]
    else:
        cp_b = None
        release_a_for_capacity = False
        expected_b = initial

    check_b = validate_tree(store / "work" / "data", expected_b)
    assert check_b == restored_b["digest"] if scenario != "unchanged" else check_b == restored_a["digest"]
    assert validate_tree(store / "base" / "data", initial) == base["digest"]
    recover_start = time.perf_counter_ns()
    recovered = workspace("recover", store)[1]
    recovery_ns = time.perf_counter_ns() - recover_start
    assert recovered["recovered"] and recovered["staging_removed"] == 0
    final_branch = workspace("inspect", store, "work")[1]
    stored_logical = base["logical_bytes"] + final_branch["logical_bytes"]
    stored_logical += (0 if release_a_for_capacity else cp_a["logical_bytes"])
    stored_logical += cp_b["logical_bytes"] if cp_b else 0
    allocated_bytes = allocated(store)

    baseline = root / "copy-only"
    begin = time.perf_counter_ns()
    shutil.copytree(source, baseline)
    copy_only_ns = time.perf_counter_ns() - begin
    copy_only_bytes = allocated(baseline)
    shutil.rmtree(baseline)

    for checkpoint in (("B",) if release_a_for_capacity else ("A", "B")):
        if checkpoint == "A" or cp_b:
            workspace("remove-checkpoint", store, checkpoint)
    workspace("remove", store, "work")
    workspace("remove", store, "base")
    assert not store.exists()
    usage1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    return dict(size_mib=size_mib, scenario=scenario, seed=seed, import_ns=import_ns,
                branch_ns=branch_ns, checkpoint_a_ns=cp_a_ns, inspect_ns=inspect_ns,
                restore_a_ns=restore_a_ns, checkpoint_b_ns=cp_b_ns, restore_b_ns=restore_b_ns,
                recovery_scan_ns=recovery_ns, checkpoint_a_phases=phases_a,
                checkpoint_b_phases=phases_b, staging_peak_allocated_bytes=peak,
                logical_bytes_stored=stored_logical, observed_allocated_bytes=allocated_bytes,
                retained_versions_peak=2 if cp_b else 1,
                retention_released_for_restore=release_a_for_capacity,
                copy_only_ns=copy_only_ns, copy_only_allocated_bytes=copy_only_bytes,
                copy_only_durability="none; timing baseline only", child_cpu_user_s=usage1.ru_utime-usage0.ru_utime,
                child_cpu_system_s=usage1.ru_stime-usage0.ru_stime, valid=True)


def pending(previous):
    completed = {(row["size_mib"], row["scenario"], row["rep"])
                 for row in previous if row.get("valid") is True}
    return [(size, scenario, rep) for size in SIZES_MIB for scenario in SCENARIOS
            for rep in range(REPETITIONS)
            if (size, scenario, rep) not in completed]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resume", type=Path, action="append",
                        help="preserved partial run to continue; may be supplied more than once")
    parser.add_argument("--output", type=Path, default=Path("evidence/m33-pilot.jsonl"))
    args = parser.parse_args()
    if not BINARY.is_file() or not __debug__:
        raise SystemExit("build the release binary first; assertions must stay enabled")
    if os.sched_getaffinity(0) != {0, 1}:
        raise SystemExit("run under taskset -c 0,1")
    meta = dict(kind="metadata", run_id=uuid.uuid4().hex,
                binary_sha256=sha(BINARY.read_bytes()), runner_sha256=sha(Path(__file__).read_bytes()),
                head=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                kernel=platform.release(),
                filesystem=subprocess.check_output(["findmnt", "-n", "-T", ".", "-o", "FSTYPE"], text=True).strip(),
                cpus=[0, 1], sizes_mib=list(SIZES_MIB), scenarios=list(SCENARIOS), repetitions=REPETITIONS,
                seed=SEED, cache="ordinary host caches; generated inputs read immediately",
                sync_mode="checkpoint File and directory sync enabled",
                bounds=dict(cpus=[0, 1], child_address_space_bytes=4 * 1024**3,
                            minimum_available_memory_bytes=2**31, pressure_full_avg10_max=1,
                            minimum_target_free_bytes=2**30, maximum_target_bytes=12 * 1024**3))
    previous_rows = []
    if args.resume:
        resumed = []
        hashes = []
        for path in args.resume:
            old = [json.loads(line) for line in path.read_text().splitlines()]
            previous_meta, *rows = old
            for key in ("binary_sha256", "head", "kernel", "filesystem", "sizes_mib",
                        "scenarios", "repetitions", "seed"):
                if previous_meta.get(key) != meta.get(key):
                    raise SystemExit(f"resume identity mismatch: {key} in {path}")
            resumed.append(previous_meta.get("run_id") or sha(
                json.dumps(previous_meta, sort_keys=True).encode()))
            hashes.append(sha(path.read_bytes()))
            previous_rows.extend(rows)
        meta["resumes"] = resumed
        meta["source_log_sha256s"] = hashes
    work = pending(previous_rows)
    if not work:
        raise SystemExit("all requested cells already have valid observations")
    with args.output.open("x") as log:
        log.write(json.dumps(meta, separators=(",", ":")) + "\n")
        log.flush()
        for size, scenario, rep in work:
            row = dict(run_id=meta["run_id"], size_mib=size, scenario=scenario,
                       seed=SEED + size * 100 + rep, rep=rep, valid=False)
            try:
                headroom = preflight()
                with tempfile.TemporaryDirectory(dir=Path("target").resolve(), prefix="m33-pilot-") as temp:
                    row.update(cell(Path(temp), size, scenario, row["seed"]))
            except Exception as exc:
                row.update(error=str(exc)[:512])
                log.write(json.dumps(row, separators=(",", ":")) + "\n")
                log.flush()
                raise
            row.update(rep=rep, available_bytes=headroom["available_bytes"],
                       pressure_full_avg10=headroom["full_avg10"],
                       target_free_bytes=headroom["target_free_bytes"],
                       target_bytes=headroom["target_bytes"], valid=True)
            log.write(json.dumps(row, separators=(",", ":")) + "\n")
            log.flush()
            previous_rows.append(row)
            print(f"{size}MiB {scenario} rep={rep} PASS", flush=True)
            time.sleep(1.5)
    completed = sum(row.get("valid") is True for row in previous_rows)
    print(f"{'PASS' if completed == 75 else 'PARTIAL'}: {completed}/75 valid checkpoint pilot cells; {args.output}")


if __name__ == "__main__":
    main()
