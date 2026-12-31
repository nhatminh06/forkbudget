"""Bounded offline full-copy pilot. Run from the repository root under taskset -c 0,1."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import resource
import shutil
import statistics
import subprocess
import tempfile
import time

BINARY = Path("target/release/forkbudget")
SEED = 31001
# KiB, files, depth, shape, fanout, percent of file paths edited
CELLS = [
    (64, 4, 1, "even", 1, 0),
    (1024, 4, 1, "even", 1, 0),
    (1024, 4, 1, "even", 2, 25),
    (1024, 4, 1, "even", 4, 25),
    (1024, 16, 1, "even", 2, 25),
    (1024, 16, 4, "even", 2, 25),
    (1024, 16, 4, "skew", 2, 25),
    (1024, 16, 4, "skew", 2, 50),
    (2048, 16, 4, "skew", 2, 50),
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def preflight():
    memory = int(next(line.split()[1] for line in Path("/proc/meminfo").read_text().splitlines()
                      if line.startswith("MemAvailable:"))) * 1024
    full = {}
    for kind in ("memory", "io"):
        line = next(line for line in Path("/proc/pressure", kind).read_text().splitlines()
                    if line.startswith("full "))
        full[kind] = float(line.split()[1].split("=")[1])
    if memory < 2**31 or max(full.values()) > 1 or shutil.disk_usage("target").free < 2**30:
        raise RuntimeError(f"preflight stop: available={memory}, full avg10={full}")
    return dict(available_bytes=memory, full_avg10=full)


def workspace(action, store, *args):
    start = time.perf_counter_ns()
    result = subprocess.run([BINARY, "workspace", action, store, *args], capture_output=True,
                            check=False, text=True, timeout=12)
    elapsed = time.perf_counter_ns() - start
    if result.returncode:
        raise RuntimeError(f"{action} exit {result.returncode}: {result.stderr[:512]}")
    return elapsed, json.loads(result.stdout) if result.stdout else None


def fixture(root, cell, seed):
    size, count, depth, shape, _, _ = cell
    leaf = root.joinpath(*["sub"] * (depth - 1))
    leaf.mkdir(mode=0o700, parents=True)
    rng = random.Random(seed)
    remaining = size * 1024
    for i in range(count):
        length = remaining // (count - i)
        if i == 0 and shape == "skew":
            length = remaining // 2
        (leaf / f"f{i:02}").write_bytes(rng.randbytes(length))
        remaining -= length
    return sorted(leaf.iterdir())


def check(path, source, info):
    # Independent oracle for the pilot trees. Each level has a single subdirectory.
    manifest = []
    logical = blocks = 0
    paths = sorted(source.rglob("*"))
    assert [p.relative_to(path) for p in sorted(path.rglob("*"))] == [
        p.relative_to(source) for p in paths]
    for item in paths:
        rel = item.relative_to(source)
        dest = path / rel
        stat = dest.lstat()
        assert stat.st_ino != item.lstat().st_ino and not dest.is_symlink()
        blocks += stat.st_blocks * 512
        if item.is_dir():
            assert dest.is_dir()
            manifest.append(f"d 0700 0 - {rel}\n")
        else:
            payload = item.read_bytes()
            assert dest.read_bytes() == payload and stat.st_nlink == 1
            logical += len(payload)
            manifest.append(f"f 0600 {len(payload)} {digest(payload)} {rel}\n")
    assert info["digest"] == digest("".join(manifest).encode())
    assert (info["logical_bytes"], info["allocated_bytes"]) == (logical, blocks)


def cell_run(root, cell, seed, row):
    _, files, _, _, fanout, fraction = cell
    source, store = root / "input", root / "store"
    leaves = fixture(source, cell, seed)
    start = resource.getrusage(resource.RUSAGE_CHILDREN)
    row["import_ns"], base = workspace("import", store, source)
    row["base"] = base
    check(store / "base/data", source, base)
    copies = []
    row["copies"] = copies
    for i in range(fanout):
        name = f"b{i}"
        ns, info = workspace("branch", store, name)
        copies.append(dict(branch_ns=ns, **info))
        assert base["digest"] == info["digest"] == info["parent"]
        check(store / name / "data", source, info)
    # Modify one byte per selected file in the quiescent caller-owned input.
    selected = files * fraction // 100
    row["changed_files"] = selected
    if selected:
        begin = time.perf_counter_ns()
        for p in leaves[:selected]:
            with p.open("r+b") as f:
                byte = f.read(1)[0]
                f.seek(0)
                f.write(bytes([byte ^ 255]))
        row["edit_ns"] = time.perf_counter_ns() - begin
        row["update_ns"], modified = workspace("update", store, "b0", source)
        assert modified["parent"] == base["digest"] != modified["digest"]
        check(store / "b0/data", source, modified)
        row["updated"] = modified
    for info in copies:
        name = info["name"]
        if name != "b0" or not selected:
            assert workspace("inspect", store, name)[1]["digest"] == base["digest"]
        info["remove_ns"], _ = workspace("remove", store, name)
        assert not (store / name).exists()
    assert workspace("inspect", store, "base")[1]["digest"] == base["digest"]
    row["base_remove_ns"], _ = workspace("remove", store, "base")
    assert not store.exists()
    end = resource.getrusage(resource.RUSAGE_CHILDREN)
    row.update(child_user_s=end.ru_utime-start.ru_utime, child_system_s=end.ru_stime-start.ru_stime,
               children_maxrss_kib_so_far=end.ru_maxrss, valid=True)


def summary(rows):
    for i, cell in enumerate(CELLS):
        cases = [x for x in rows if x.get("cell") == i and x["valid"]]
        assert sorted(x["rep"] for x in cases) == list(range(5))
        def median(key):
            return round(statistics.median(x[key] for x in cases)/1e6, 3)
        def paired(key):
            return round(statistics.median(statistics.median(c[key] for c in x["copies"])
                                           for x in cases)/1e6, 3)
        print(i, *cell, median("import_ns"), paired("branch_ns"),
              median("update_ns") if cell[-1] else "-", paired("remove_ns"),
              statistics.median(x["copies"][0]["allocated_bytes"] for x in cases))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--summary", action="store_true")
    parser.add_argument("--previous", type=Path, action="append", default=[],
                        help="retain completed cells of a pressure-stopped series in a fresh output")
    args = parser.parse_args()
    prior = []
    header = None
    for path in args.previous + ([args.output] if args.summary else []):
        meta, *rows = map(json.loads, path.read_text().splitlines())
        if header is None:
            header = meta
        assert meta == header and rows
        if not args.summary or path != args.output:
            assert not rows[-1]["valid"] and rows[-1]["error"].startswith("preflight stop:")
        prior.extend(row for row in rows if row["valid"])
    if args.summary:
        return summary(prior)
    if not __debug__ or os.sched_getaffinity(0) != {0, 1}:
        parser.error("enable assertions and use CPUs 0,1")
    def output(*cmd):
        return subprocess.check_output(cmd, text=True).strip()
    observed = prior.copy()
    with args.output.open("x") as log:
        def emit(row):
            log.write(json.dumps(row, separators=(",", ":")) + "\n")
            log.flush()
        fs_type, options = output("findmnt", "-n", "-T", "target", "-o", "FSTYPE,OPTIONS").split()
        meta = dict(kind="metadata", head=output("git", "rev-parse", "HEAD"),
                  kernel=platform.release(), python=platform.python_version(),
                  cpus=[0,1], scheduler=os.sched_getscheduler(0), sha256=digest(BINARY.read_bytes()),
                  fs=fs_type, mount=[x for x in options.split(",") if not x.startswith("subvol")],
                  cache="ordinary host caches, generated data immediately read", seed=SEED,
                  cells=CELLS, runs=5, revision_files={str(p): digest(p.read_bytes()) for p in
                  [Path("Cargo.toml"), Path("Cargo.lock"), Path(__file__), *sorted(Path("src").rglob("*.rs"))]})
        assert header is None or header == meta
        emit(meta)
        for rep in range(5):
            order = list(range(len(CELLS)))
            random.Random(SEED + rep).shuffle(order)
            for i in order:
                if any((r["cell"], r["rep"]) == (i, rep) for r in prior):
                    continue
                # Untimed spacing between independent fixtures on the shared SSD.
                time.sleep(1.5)
                row = dict(kind="pilot", cell=i, rep=rep, seed=SEED+rep, valid=False)
                try:
                    row.update(preflight())
                    with tempfile.TemporaryDirectory(dir=Path("target").resolve(), prefix="m31-pilot-") as root:
                        cell_run(Path(root), CELLS[i], row["seed"], row)
                except Exception as exc:
                    row.update(valid=False, error=str(exc)[:512])
                    raise
                finally:
                    emit(row)
                observed.append(row)
    summary(observed)


if __name__ == "__main__":
    main()
