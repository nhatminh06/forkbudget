"""M3.2 paired host pilot. Default is a read-only plan. Run from the repository root."""
import argparse
import json
import os
from pathlib import Path
import random
import re
import statistics
import platform
import subprocess
import sys
import tempfile
import time

import m31

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests/support"))
import isolate

BIN = ROOT / m31.BINARY
FIXTURE = ROOT / "target/m32-fixture"
CASES = [("read", "left"), ("workspace-a", "left"), ("workspace-b", "right"),
         ("again", "left"), ("nonzero", "control"), ("exec-error", "control"),
         ("timeout", "control"), ("cancel-term", "control")]
PLAN = dict(scopes=28, cases=CASES, paired="read and one byte, five pairs each, alternating",
            bounds=isolate.PLAN["bounds"], profile=isolate.PLAN["profile"],
            mounts="private readonly fixture root, 8 MiB / 64 inodes tmpfs, overlay on work with private upper and scratch and readonly lower, pivot and detach",
            watchdog="2s job, 4s alarm, 10+2s scope, 180+3s total; stop on first failure")
CONTINUATION_CASES = CASES[1:]
CONTINUATION_PLAN = {**PLAN, "scopes": 27, "cases": CONTINUATION_CASES,
                     "reused": "validated read/left scope from the prior run; no repeat"}
PREVIOUS_RUNNER_SHA256 = "0fe29b5f8a57d32ae9d3643064a7683ba07632400e6edd85a292035bae783a9e"
PARTIAL_RUNNER_SHA256 = "e4bd60095431d8f061128028eff8cb8b079e4433a2cacedd2716f72612fe6c6f"
RESUME_RUNNER_SHA256 = "b8ec1b3c089edc556ddd7c6a74c6b15b1d318a146db7ce6b9836e6d7b8f97dec"


def pairs():
    rng = random.Random(32001)
    for mode in ["read", "one"]:
        for rep in range(5):
            seed = rng.randrange(2**32)
            order = ("overlay", "full-copy") if mode == "read" else ("full-copy", "overlay")
            yield mode, rep, seed, order if rep % 2 else order[::-1]


RESUME_PAIRS = list(pairs())[1:]
RESUME_PLAN = {**PLAN, "scopes": 18,
               "cases": [dict(case=mode, rep=rep, seed=seed, order=order)
                         for mode, rep, seed, order in RESUME_PAIRS],
               "reused": "validated seven functional cases and read pair 0 from the preserved partial run"}
RESUME_TAIL_PAIRS = RESUME_PAIRS[3:]
RESUME_TAIL_PLAN = {**PLAN, "scopes": 12,
                    "cases": [dict(case=mode, rep=rep, seed=seed, order=order)
                              for mode, rep, seed, order in RESUME_TAIL_PAIRS],
                    "reused": "validated read pairs 0–3 and seven functional cases; reuse the base-only read/4 seed store"}


def verify_profile(backend, kv, fs):
    assert kv["backend_requested"] == kv["backend_actual"] == backend
    assert kv["setup"] == "verified" and kv["cleanup"] == "empty-and-pins-released"
    assert fs == ("overlay" if backend == "overlay" else "tmpfs")


def metrics(stderr):
    kv = dict(re.findall(r"\b(\w+)=([^\s]+)", stderr))
    backend_status = next(
        (line for line in stderr.splitlines() if line.startswith("forkbudget backend_actual=")),
        None,
    )
    assert backend_status is not None, "missing backend lifecycle record"
    kv.update(re.findall(r"\b(\w+)=([^\s]+)", backend_status))
    return kv


def source_file_record(path):
    path = Path(path)
    return dict(source_log=str(path), source_sha256=m31.digest(path.read_bytes()))


def validate_first_read(path):
    path = Path(path)
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    metadata = next(row for row in lines if "hashes" in row)
    owned = next(row for row in lines if "root" in row and "seed" in row)
    row = next(row for row in lines if row.get("case") == "read")
    raw = row["raw"]
    report = raw["report"]
    assert metadata["hashes"]["benchmarks/m32.py"] == PREVIOUS_RUNNER_SHA256
    assert metadata["hashes"]["target/release/forkbudget"] == m31.digest(BIN.read_bytes())
    assert owned["seed"] == 32000
    assert row["seed"] == 32000 and row["name"] == "left" and row["backend"] == "overlay"
    assert row["initial"] == "f347c5614110e8acb518e41da56515622501fd3f70d129d9df7e536c490804e1"
    assert raw["exit"] == 0 and raw["scope_state"].get("ActiveState") == "inactive"
    assert raw["scope_state"].get("ControlGroup", "") == ""
    assert report["outcome"] == "success" and report["exit_code"] == 0
    assert report["isolation_established"] and report["workspace_cleanup_verified"]
    assert report["cleanup_verified"] and report["membership_verified_before_release"]
    assert report["limits_readback_verified"] and report["pids_current"] == 0
    assert not any(report[k] for k in ("stdout_truncated", "stderr_truncated",
                                      "stdout_incomplete", "stderr_incomplete"))
    stderr = raw["stderr"] + "\n" + bytes.fromhex(report["stderr_hex"]).decode()
    kv = metrics(stderr)
    fixture = dict(part.split("=", 1) for part in bytes.fromhex(report["stdout_hex"]).decode().split()
                   if "=" in part)
    verify_profile("overlay", kv, fixture["fs"])
    assert fixture["state"] == "alpha" and fixture["read_bytes"] == "1048576"
    assert int(kv["overlay_mount_ns"]) > 0
    assert int(kv["upper_bytes"]) == int(kv["upper_files"]) == int(kv["whiteouts"]) == 0
    assert kv["publication"] == "unchanged" and kv["branch_published"] == "true"

    root = ROOT / "target" / owned["root"]
    store = root / "store"
    _, base = m31.workspace("inspect", store, "base")
    _, branch = m31.workspace("inspect", store, "left")
    expected = row["initial"]
    assert base["digest"] == branch["digest"] == branch["parent"] == expected
    assert branch["state"] == "unmounted" and branch["stored_bytes"] == 0
    workspace_root = root / "workspaces"
    assert workspace_root.is_dir() and not any(workspace_root.iterdir())
    scope_path = Path(os.fsdecode(bytes.fromhex(report["scope_path_hex"])))
    assert not scope_path.exists()

    reused = dict(row)
    reused["valid"] = True
    reused["metrics"] = kv
    reused["fixture"] = fixture
    return dict(source_log=str(path), source_sha256=m31.digest(path.read_bytes()),
                source_runner_sha256=metadata["hashes"]["benchmarks/m32.py"], row=reused,
                base=base, branch=branch)


def validate_partial_run(path):
    path = Path(path)
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    metadata = next(row for row in lines if "hashes" in row)
    assert metadata["plan"] == json.loads(json.dumps(CONTINUATION_PLAN))
    assert metadata["hashes"]["benchmarks/m32.py"] == PARTIAL_RUNNER_SHA256
    assert metadata["hashes"]["target/release/forkbudget"] == m31.digest(BIN.read_bytes())
    reused = next(row for row in lines if row.get("kind") == "reused-first-read-observation")
    first = validate_first_read(reused["source_log"])
    assert first["source_sha256"] == reused["source_sha256"]

    observations = [row for row in lines if "raw" in row]
    functional, pair_rows = observations[:7], observations[7:]
    assert [(row["case"], row["name"], row["backend"]) for row in functional] == [
        (case, name, "overlay") for case, name in CONTINUATION_CASES]
    assert all(row["valid"] for row in functional)
    mode, rep, seed, order = list(pairs())[0]
    assert [(row["case"], row["rep"], row["seed"], row["backend"]) for row in pair_rows] == [
        (mode, rep, seed, backend) for backend in order]
    assert pair_rows[0]["valid"] and not pair_rows[1]["valid"]
    assert pair_rows[1]["error"] == "AssertionError()"
    assert lines[-1].get("aborted") == "AssertionError()"

    root_record = next(row for row in lines if row.get("seed") == seed and "root" in row)
    root = ROOT / "target" / root_record["root"]
    store = root / "store"
    source = root / "input"
    initial = {item.name: item.read_bytes() for item in source.iterdir() if item.is_file()}
    initial["empty"] = {}
    verify_data(source, initial)
    _, base = m31.workspace("inspect", store, "base")
    assert base["digest"] == pair_rows[0]["initial"]
    verify_data(store / "base/data", initial)
    branch_states = {}
    for name, backend, state_name, stored_bytes, data in (
        ("full-copy", "full-copy", "ready", 1048576, initial),
        ("overlay", "overlay", "unmounted", 0, {}),
    ):
        _, state = m31.workspace("inspect", store, name)
        assert (state["backend"], state["state"], state["stored_bytes"]) == (
            backend, state_name, stored_bytes)
        assert state["digest"] == state["parent"] == base["digest"]
        verify_data(store / name / "data", data)
        branch_states[name] = state
    assert not verify_branch_state(branch_states["full-copy"], initial, initial)
    assert verify_branch_state(branch_states["overlay"], initial, initial)
    assert not any((root / "workspaces").iterdir())

    completed = []
    for row in pair_rows:
        raw = row["raw"]
        isolate.validate(raw, root)
        report = raw["report"]
        stderr = raw["stderr"] + "\n" + bytes.fromhex(report["stderr_hex"]).decode()
        kv = metrics(stderr)
        fixture = dict(part.split("=", 1) for part in bytes.fromhex(report["stdout_hex"]).decode().split()
                       if "=" in part)
        backend = row["backend"]
        verify_profile(backend, kv, fixture["fs"])
        assert report["outcome"] == "success" and report["exit_code"] == 0
        assert kv["branch_id"] == row["name"] and kv["base_digest"] == base["digest"]
        assert kv["branch_published"] == "true"
        assert kv["publication"] == ("unchanged" if backend == "overlay" else "exchanged")
        assert fixture["state"] == "alpha" and fixture["read_bytes"] == "1048576"
        state = branch_states[row["name"]]
        assert state["digest"] == kv["merged_digest"] == row["initial"]
        if backend == "overlay":
            assert int(kv["overlay_mount_ns"]) > 0
            assert int(kv["upper_bytes"]) == int(kv["upper_files"]) == int(kv["whiteouts"]) == 0
        row["valid"] = True
        row["metrics"] = kv
        row["fixture"] = fixture
        row["final"] = state
        row["cpu_us"] = report["events_after"]["cpu"]["usage_usec"] - report["events_before"]["cpu"]["usage_usec"]
        row["cleanup_us"] = report["cleanup_us"]
        row["op_ns"] = int(fixture.get("op_ns", 0))
        row["publish_ns"] = int(kv["publication_ns"])
        row["total_ns"] = row.get("create_ns", 0) + round(raw["wall_ms"] * 1e6)
        completed.append(row)
    return dict(source_log=str(path), source_sha256=m31.digest(path.read_bytes()),
                source_runner_sha256=metadata["hashes"]["benchmarks/m32.py"],
                first_log=first["source_log"], first_sha256=first["source_sha256"], rows=completed)


def validate_preflight_stop(path):
    log_path = Path(path)
    lines = [json.loads(line) for line in log_path.read_text().splitlines()]
    metadata = next(row for row in lines if "hashes" in row)
    assert metadata["plan"] == json.loads(json.dumps(RESUME_PLAN))
    assert metadata["hashes"]["benchmarks/m32.py"] == RESUME_RUNNER_SHA256
    assert metadata["hashes"]["target/release/forkbudget"] == m31.digest(BIN.read_bytes())
    reused = next(row for row in lines if row.get("kind") == "reused-partial-observations")
    partial = validate_partial_run(reused["source_log"])
    assert partial["source_sha256"] == reused["source_sha256"]
    assert partial["first_log"] == reused["first_log"]
    assert partial["first_sha256"] == reused["first_sha256"]
    assert reused["rows"] == [{k: row[k] for k in ("case", "rep", "seed", "backend")}
                               for row in partial["rows"]]

    observations = [row for row in lines if "raw" in row]
    expected = [(mode, rep, seed, backend) for mode, rep, seed, order in RESUME_PAIRS[:3]
                for backend in order]
    assert [(row["case"], row["rep"], row["seed"], row["backend"]) for row in observations] == expected
    assert all(row["valid"] for row in observations)
    roots = [row for row in lines if "root" in row]
    assert [(row["seed"]) for row in roots] == [seed for _, _, seed, _ in RESUME_PAIRS[:4]]
    removed = [row["removed"] for row in lines if "removed" in row]
    assert len(removed) == 3 and all(row["absent"] for row in lines if "removed" in row)
    assert removed == [row["root"] for row in roots[:3]]
    assert re.fullmatch(r"m32-owned-[A-Za-z0-9_]+", roots[3]["root"])
    pending_root = ROOT / "target" / roots[3]["root"]
    assert pending_root.is_dir() and not pending_root.is_symlink()
    assert pending_root.stat().st_uid == os.getuid() and pending_root.stat().st_mode & 0o777 == 0o700
    assert all((pending_root / name).is_dir() and not (pending_root / name).is_symlink()
               for name in ("input", "store", "workspaces", "peer"))
    source = pending_root / "input"
    initial = {item.name: item.read_bytes() for item in source.iterdir() if item.is_file()}
    initial["empty"] = {}
    verify_data(source, initial)
    pending_store = pending_root / "store"
    assert [item.name for item in pending_store.iterdir()] == ["base"]
    _, pending_base = m31.workspace("inspect", pending_store, "base")
    m31.check(pending_store / "base/data", source, pending_base)
    assert (pending_base["backend"], pending_base["parent"], pending_base["state"],
            pending_base["stored_bytes"]) == ("full-copy", "-", "ready", 1048576)
    assert [item.name for item in (pending_root / "peer").iterdir()] == ["state"]
    for item in (pending_root / "peer/state", pending_root / "invalid-exec"):
        assert item.is_file() and not item.is_symlink() and item.stat().st_nlink == 1
        assert item.read_bytes() == b"invalid"
    assert not any((pending_root / "workspaces").iterdir())
    aborted = lines[-1].get("aborted", "")
    assert aborted.startswith('RuntimeError("preflight stop:') and "'io': 1.05" in aborted

    for mode, rep, seed, order in RESUME_PAIRS[:3]:
        pair = [row for row in observations if row["case"] == mode and row["rep"] == rep]
        assert [row["backend"] for row in pair] == list(order)
        assert pair[0]["initial"] == pair[1]["initial"]
        assert pair[0]["final"]["digest"] == pair[1]["final"]["digest"] == pair[0]["initial"]
        for row in pair:
            raw = row["raw"]
            report = raw["report"]
            assert row["valid"] and report["outcome"] == "success" and report["exit_code"] == 0
            assert report["workspace_cleanup_verified"] and report["cleanup_verified"]
            assert raw["scope_state"].get("ActiveState") == "inactive"
            assert raw["scope_state"].get("ControlGroup", "") == ""
            scope_path = Path(os.fsdecode(bytes.fromhex(report["scope_path_hex"])))
            workspace_path = Path(os.fsdecode(bytes.fromhex(report["workspace_path_hex"])))
            assert not scope_path.exists() and not workspace_path.exists()
            fixture = raw["fixture"]
            verify_profile(row["backend"], row["metrics"], fixture["fs"])
            assert row["metrics"]["branch_published"] == "true"
            assert row["metrics"]["publication"] == (
                "unchanged" if row["backend"] == "overlay" else "exchanged")
            assert fixture["state"] == "alpha" and fixture["read_bytes"] == "1048576"
            if row["backend"] == "overlay":
                assert int(row["metrics"]["upper_bytes"]) == 0
                assert int(row["metrics"]["upper_files"]) == 0
                assert int(row["metrics"]["whiteouts"]) == 0
    return dict(**source_file_record(log_path),
                source_runner_sha256=metadata["hashes"]["benchmarks/m32.py"],
                prior=partial, rows=partial["rows"] + observations,
                pending_root=str(pending_root), pending_base_digest=pending_base["digest"])


def summary(rows):
    assert len(rows) == 20 and all(r["valid"] for r in rows)
    for i, (mode, rep, seed, order) in enumerate(pairs()):
        a, b = rows[2*i:2*i+2]
        assert (a["backend"], b["backend"]) == order
        assert a["initial"] == b["initial"] and a["final"]["digest"] == b["final"]["digest"]
        for r in [a, b]:
            assert (r["case"], r["rep"], r["seed"]) == (mode, rep, seed)
    result = {}
    for mode in ["read", "one"]:
        group = [r for r in rows if r["case"] == mode]
        result[mode] = {}
        for k in ["create_ns", "total_ns", "op_ns", "publish_ns", "cleanup_us", "cpu_us"]:
            full, overlay = ([r[k] for r in group if r["backend"] == name]
                             for name in ("full-copy", "overlay"))
            delta = [y-x for x, y in zip(full, overlay)]
            result[mode][k] = dict(full=statistics.median(full), overlay=statistics.median(overlay),
                                  full_range=[min(full), max(full)], overlay_range=[min(overlay), max(overlay)],
                                  delta_variance=statistics.variance(delta),
                                  differences=delta, percent=[100*d/x if x else None for d,x in zip(delta, full)])
    return result


def verify_data(root, expected):
    assert not root.is_symlink() and root.is_dir()
    assert set(root.iterdir()) == {root / name for name in expected}
    for name, data in expected.items():
        path = root / name
        assert not path.is_symlink()
        if isinstance(data, dict):
            verify_data(path, data)
        else:
            assert path.is_file() and path.stat().st_nlink == 1 and path.read_bytes() == data


def verify_branch_state(state, data, initial):
    shared = state["state"] == "unmounted"
    assert shared == (state["backend"] == "overlay" and data is initial)
    return shared


def qualify(log, continue_after_first_read=None, resume_after_partial=None, resume_after_preflight=None):
    def record(row):
        print(json.dumps(row), file=log, flush=True)

    assert os.getuid() != 0 and Path.cwd() == ROOT and os.sched_getaffinity(0) == {0, 1}
    assert FIXTURE.stat().st_size <= 1024**2
    elf = subprocess.check_output(["readelf", "-l", FIXTURE], text=True)
    assert "INTERP" not in elf and "DYNAMIC" not in elf
    files = [BIN, FIXTURE, Path(__file__), ROOT / "benchmarks/m31.py",
             ROOT / "tests/support/isolate.py", ROOT / "tests/support/enforcement.py",
             ROOT / "tests/support/overlay.c"]
    assert sum(bool(value) for value in (continue_after_first_read, resume_after_partial,
                                         resume_after_preflight)) <= 1
    prior = validate_first_read(continue_after_first_read) if continue_after_first_read else None
    resumed = validate_partial_run(resume_after_partial) if resume_after_partial else None
    progress = validate_preflight_stop(resume_after_preflight) if resume_after_preflight else None
    plan = (RESUME_TAIL_PLAN if progress else RESUME_PLAN if resumed else
            CONTINUATION_PLAN if prior else PLAN)
    record(dict(plan=plan, kernel=os.uname().release, python=platform.python_version(), cache="ambient, no flush",
                hashes={str(p.relative_to(ROOT)): m31.digest(p.read_bytes()) for p in files}))
    if prior:
        record(dict(kind="reused-first-read-observation", **prior))
    if resumed:
        record(dict(kind="reused-partial-observations", **{k: v for k, v in resumed.items() if k != "rows"},
                    rows=[{k: row[k] for k in ("case", "rep", "seed", "backend")} for row in resumed["rows"]]))
    if progress:
        record(dict(kind="reused-preflight-progress", **{k: v for k, v in progress.items()
                                                         if k not in ("rows", "prior")},
                    source_partial_log=progress["prior"]["source_log"],
                    source_partial_sha256=progress["prior"]["source_sha256"],
                    rows=[{k: row[k] for k in ("case", "rep", "seed", "backend")}
                          for row in progress["rows"]]))
    rows = progress["rows"][:] if progress else resumed["rows"][:] if resumed else []

    def trial(seed, jobs, rep=None, expected_parent=None, reuse_root=None):
        m31.preflight()
        base = Path(reuse_root) if reuse_root else Path(
            tempfile.mkdtemp(prefix="m32-owned-", dir=ROOT / "target"))
        if reuse_root:
            assert re.fullmatch(r"m32-owned-[A-Za-z0-9_]+", base.name)
        record(dict(root=base.name, seed=seed, reused=bool(reuse_root)))
        source, store = base / "input", base / "store"
        if reuse_root:
            assert base.parent == ROOT / "target" and base.is_dir() and not base.is_symlink()
            assert base.stat().st_uid == os.getuid() and base.stat().st_mode & 0o777 == 0o700
            assert {path.name for path in base.iterdir()} == {
                "input", "store", "workspaces", "peer", "invalid-exec"}
            files = sorted(path for path in source.iterdir() if path.is_file())
            assert [path.name for path in files] == [f"f{i:02}" for i in range(4)]
            assert {path.name for path in source.iterdir()} == {"f00", "f01", "f02", "f03", "empty"}
            for path in (base / "peer/state", base / "invalid-exec"):
                assert path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1
                assert path.read_bytes() == b"invalid"
            assert [path.name for path in (base / "peer").iterdir()] == ["state"]
            assert not any((base / "workspaces").iterdir())
            assert [path.name for path in store.iterdir()] == ["base"]
        else:
            files = m31.fixture(source, (1024, 4, 1, "even", 1, 0), seed)
        initial = {p.name: p.read_bytes() for p in files}
        assert initial["f00"][:1] not in (b"X", b"Y")
        initial["empty"] = {}
        if reuse_root:
            verify_data(source, initial)
            prep = 0
            _, parent = m31.workspace("inspect", store, "base")
            m31.check(store / "base/data", source, parent)
        else:
            for path in [source / "empty", base / "workspaces", base / "peer"]:
                path.mkdir(mode=0o700)
            for path in [base / "peer/state", base / "invalid-exec"]:
                path.write_bytes(b"invalid")
            prep, parent = m31.workspace("import", store, source)
        if expected_parent is not None:
            assert parent["digest"] == expected_parent, "continuation seed does not match verified first read"
        names = list(dict.fromkeys(name for _, name, _ in jobs))
        expected = dict.fromkeys(names, initial)
        admitted = set()
        for case, name, backend in jobs:
            row = dict(case=case, name=name, backend=backend, rep=rep, seed=seed, valid=False,
                       initial=parent["digest"], prep_ns=prep, base=parent)
            try:
                time.sleep(1)
                row.update(m31.preflight(), psi=isolate.pressures())
                created = not (store / name).exists()
                if created:
                    assert name not in admitted
                    row["create_ns"], info = m31.workspace("branch", store, name, "--backend", backend)
                    assert info["digest"] == info["parent"] == parent["digest"]
                    assert info["backend"] == backend
                    row["created"] = info
                    admitted.add(name)
                fixture = base / "invalid-exec" if case == "exec-error" else FIXTURE
                raw = isolate.run(case, base, binary=BIN, telemetry="final",
                                  branch=(store, name, fixture), backend=backend)
                row["raw"] = raw
                isolate.validate(raw, base)
                q = raw["report"]
                stderr = raw["stderr"] + "\n" + bytes.fromhex(q["stderr_hex"]).decode()
                kv = metrics(stderr)
                row["metrics"] = kv
                f = raw.get("fixture", {})
                verify_profile(backend, kv, f.get("fs", backend if case == "exec-error" else ""))
                assert kv["branch_id"] == name and kv["base_digest"] == parent["digest"]
                ok = q["outcome"] == "success"
                changed = case in ("workspace-a", "workspace-b", "one")
                assert kv["branch_published"] == str(ok).lower()
                assert kv["publication"] == ("discarded" if not ok else
                        "unchanged" if backend == "overlay" and not changed else "exchanged")
                if backend == "overlay":
                    assert int(kv["overlay_mount_ns"]) > 0
                    if case in ("read", "again"):
                        assert int(kv["upper_bytes"]) == int(kv["upper_files"]) == 0
                    if case == "one":
                        assert int(kv["upper_bytes"]) == 262144 and int(kv["upper_files"]) == 1
                    if case in ("workspace-a", "workspace-b"):
                        assert int(kv["whiteouts"]) >= 1 and int(kv["upper_files"]) == 2
                if changed:
                    right = case == "workspace-b"
                    out = dict(initial)
                    out["f00"] = (b"Y" if right else b"X") + initial["f00"][1:]
                    if case != "one":
                        del out["f01"], out["empty"]
                        out["result"] = {"value": b"beta" if right else b"alpha"}
                    expected[name] = out
                verify_data(store / "base/data", initial)
                assert m31.workspace("inspect", store, "base")[1]["digest"] == parent["digest"]
                for sibling, data in expected.items():
                    if sibling not in admitted:
                        continue
                    state = m31.workspace("inspect", store, sibling)[1]
                    assert state["parent"] == parent["digest"]
                    shared = verify_branch_state(state, data, initial)
                    verify_data(store / sibling / "data", {} if shared else data)
                    if sibling == name:
                        assert state["digest"] == (kv["merged_digest"] if ok else kv["input_digest"])
                        row["final"] = state
                assert "final" in row
                if case != "exec-error":
                    assert int(f["read_bytes"]) == (786432 if case == "again" else 1048576)
                cpu = q["events_after"]["cpu"]["usage_usec"] - q["events_before"]["cpu"]["usage_usec"]
                row.update(valid=True, cpu_us=cpu, cleanup_us=q["cleanup_us"],
                           op_ns=int(f.get("op_ns", 0)), publish_ns=int(kv["publication_ns"]),
                           total_ns=row.get("create_ns", 0)+round(raw["wall_ms"]*1e6))
                record(row)
                if rep is not None:
                    rows.append(row)
                print(case, backend, rep, "PASS", flush=True)
            except BaseException as exc:
                record({**row, "valid": False, "error": repr(exc)[:2048]})
                raise
        for name in [*names, "base"]:
            m31.workspace("remove", store, name)
        assert not store.exists()
        verify_data(source, initial)
        for path in [*files, base / "peer/state", base / "invalid-exec"]:
            path.unlink()
        for path in [source / "empty", source, base / "workspaces", base / "peer", base]:
            path.rmdir()
        record(dict(removed=base.name, absent=not base.exists()))

    if not resumed and not progress:
        cases = CONTINUATION_CASES if prior else CASES
        trial(32000, [(case, name, "overlay") for case, name in cases],
              expected_parent=prior["row"]["initial"] if prior else None)
    schedule = RESUME_TAIL_PAIRS if progress else RESUME_PAIRS if resumed else list(pairs())
    for index, (mode, rep, seed, order) in enumerate(schedule):
        pending = progress if progress and index == 0 else None
        trial(seed, [(mode, backend, backend) for backend in order], rep,
              expected_parent=pending["pending_base_digest"] if pending else None,
              reuse_root=pending["pending_root"] if pending else None)
    record(dict(summary=summary(rows)))
    print("PASS: M3.2 functional cases and matched pairs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-approved", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--continuation-plan", action="store_true")
    continuation = parser.add_mutually_exclusive_group()
    continuation.add_argument("--continue-after-first-read", type=Path)
    continuation.add_argument("--resume-after-partial", type=Path)
    continuation.add_argument("--resume-after-preflight", type=Path)
    parser.add_argument("--resume-plan", action="store_true")
    parser.add_argument("--resume-tail-plan", action="store_true")
    args = parser.parse_args()
    if args.continuation_plan and not args.live_approved and not args.output:
        print(json.dumps(CONTINUATION_PLAN))
    elif args.resume_plan and not args.live_approved and not args.output:
        print(json.dumps(RESUME_PLAN))
    elif args.resume_tail_plan and not args.live_approved and not args.output:
        print(json.dumps(RESUME_TAIL_PLAN))
    elif not args.live_approved and not args.output:
        print(json.dumps(PLAN))
    elif not (__debug__ and args.live_approved and os.environ.get("FORKBUDGET_M32_APPROVED") == "1"
              and args.output and args.output.resolve().parent == ROOT / "target"):
        parser.error("explicit M3.2 approval, normal assertions and fresh target output required")
    else:
        with args.output.open("x") as log:
            try:
                qualify(log, args.continue_after_first_read, args.resume_after_partial,
                        args.resume_after_preflight)
            except BaseException as error:
                print(json.dumps(dict(aborted=repr(error)[:1024], pressures=isolate.pressures())), file=log)
                raise
