"""Two controlled M3.1 cases. Default prints the plan without running it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

import isolate

ROOT = isolate.ROOT
BIN = ROOT / "target/release/forkbudget"
FIXTURE = ROOT / "target/m31-fixture"
CASES = {"left": ("workspace-a", "alpha"), "right": ("workspace-b", "beta")}
PLAN = dict(cases=CASES, bounds=isolate.PLAN["bounds"], mounts=isolate.PLAN["mounts"],
            seed="two six-byte files, two branches; modify seed, delete delete-me, create state and ready",
            admission="trusted helper stopped before exec, supervisor pins fresh tmpfs and copies data",
            lifecycle="two fresh sequential scopes, 10s + 2s per scope, 45s + 3s outer watchdog",
            headroom="available >=2 GiB; full memory/io PSI avg10 <=1% before each scope",
            cleanup="verify job, user unit and owned temporary root, delete only verified entries")


def check_files(store, name, expected):
    root = store / name / "data"
    state = {"seed": b"common", "delete-me": b"common"} if expected is None else {
        "seed": expected.encode(), "state": expected.encode(), "ready": b""}
    assert sorted(p.name for p in root.iterdir()) == sorted(state)
    for leaf, data in state.items():
        entry = root / leaf
        assert not entry.is_symlink() and entry.read_bytes() == data


def qualify(log):
    def record(row):
        log.write(json.dumps(row) + "\n")
        log.flush()

    def operation(action, *args):
        result = subprocess.run([BIN, "workspace", action, store, *args],
                                text=True, capture_output=True, timeout=5, check=True)
        report = json.loads(result.stdout) if result.stdout else None
        record(dict(action=action, name=args[0] if action != "import" else "base", report=report))
        return report

    row = {}
    try:
        available = isolate.headroom()
        assert FIXTURE.is_file() and FIXTURE.stat().st_size <= 1024**2
        elf = subprocess.check_output(["readelf", "-l", FIXTURE], text=True)
        assert "INTERP" not in elf and "DYNAMIC" not in elf
        artifacts = [BIN, FIXTURE, Path(__file__), ROOT / "tests/support/isolate.py",
                     ROOT / "tests/support/branch.c", ROOT / "tests/support/isolation.c",
                     ROOT / "tests/support/enforcement.py"]
        record(dict(plan=PLAN, available=available, kernel=os.uname().release,
                    sha256={str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                            for p in artifacts}))
        base = Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="m31-controlled-"))
        record(dict(owned_root=base.name))
        source, store = base / "input", base / "store"
        for path in [source, base / "workspaces", base / "peer"]:
            path.mkdir(mode=0o700)
        for path in [source / "seed", source / "delete-me", base / "peer/state"]:
            path.write_bytes(b"common")
        initial = operation("import", source)["digest"]
        for name in CASES:
            info = operation("branch", name)
            assert info["digest"] == info["parent"] == initial
            check_files(store, name, None)
        expected = dict.fromkeys(CASES)
        for name, (case, value) in CASES.items():
            row = isolate.run(case, base, binary=BIN, branch=(store, name, FIXTURE))
            isolate.validate(row, base)
            row["valid"] = False
            assert "branch_published=true" in row["stderr"]
            expected[name] = value
            for sibling, payload in expected.items():
                check_files(store, sibling, payload)
                assert operation("inspect", sibling)["parent"] == initial
            assert operation("inspect", "base")["digest"] == initial
            check_files(store, "base", None)
            row["valid"] = True
            record(row)
            print(name, "PASS", flush=True)
            row = {}
        for name in [*CASES, "base"]:
            operation("remove", name)
        assert not store.exists()
        for p in [source / "seed", source / "delete-me", base / "peer/state"]:
            assert p.read_bytes() == b"common"
            p.unlink()
        for p in [source, base / "workspaces", base / "peer", base]:
            p.rmdir()
        record(dict(valid=True, owned_root_absent=not base.exists()))
    except BaseException as exc:
        record({**row, "valid": False, "error": repr(exc)[:1024], "psi": isolate.pressures()})
        raise
    print("PASS: two isolated full-copy branches and verified cleanup")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-approved", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.live_approved:
        if not __debug__ or not args.output or os.environ.get("FORKBUDGET_M31_APPROVED") != "1":
            parser.error("explicit approval, assertions and a fresh log required")
        with args.output.open("x") as out:
            qualify(out)
    else:
        print(json.dumps(PLAN, indent=2))
