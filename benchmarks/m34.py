"""Small, stop-on-first-failure M3.4 live COW qualification runner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
FORKBUDGET = ROOT / "target/release/forkbudget"
WORKER = ROOT / "target/m34-prefork"
CPU_SET = (0, 1)
MEMORY_MAX = 128 * 1024 * 1024
PIDS_MAX = 16
CPU_MAX = "100000/100000"
FULL_PSI_MAX = 1.0
MIN_AVAILABLE = 2 * 1024**3
MIN_TARGET_FREE = 1024**3
MAX_PROJECT_BYTES = 12 * 1024**3
WORKER_MIB = 4
FANOUT = 2
REPETITIONS = 3
SEED = 340400
OUTER_SECONDS = 25
RUNNER_SECONDS = 32


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def full_psi():
    values = {}
    for resource in ("memory", "io"):
        lines = (Path("/proc/pressure") / resource).read_text().splitlines()
        full = next(line for line in lines if line.startswith("full "))
        values[resource] = float(next(item[6:] for item in full.split() if item.startswith("avg10=")))
    return values


def proc_memory_observation():
    status_text = Path("/proc/self/status").read_text()
    status = {}
    wanted = {"VmRSS", "RssAnon", "RssFile", "RssShmem", "VmPTE", "VmSwap", "Threads"}
    for line in status_text.splitlines():
        key, _, value = line.partition(":")
        if key in wanted:
            status[key] = value.strip()
    rollup_text = Path("/proc/self/smaps_rollup").read_text()
    rollup = {}
    wanted_rollup = {"Rss", "Pss", "Private_Clean", "Private_Dirty", "Shared_Clean",
                     "Shared_Dirty", "Anonymous", "AnonHugePages", "Swap"}
    for line in rollup_text.splitlines():
        key, _, value = line.partition(":")
        if key in wanted_rollup:
            rollup[key] = value.strip()
    mapping_count = 0
    mapping_anon_huge_kib = 0
    mapping_private_dirty_kib = 0
    for line in Path("/proc/self/smaps").read_text().splitlines():
        if re.match(r"^[0-9a-f]+-[0-9a-f]+ ", line):
            mapping_count += 1
        elif line.startswith("AnonHugePages:"):
            mapping_anon_huge_kib += int(line.split()[1])
        elif line.startswith("Private_Dirty:"):
            mapping_private_dirty_kib += int(line.split()[1])
    return {"status": status, "smaps_rollup": rollup,
            "smaps_mapping_count": mapping_count,
            "smaps_anon_huge_pages_kib": mapping_anon_huge_kib,
            "smaps_private_dirty_kib": mapping_private_dirty_kib}


def preflight():
    info = {}
    mem = next(line for line in Path("/proc/meminfo").read_text().splitlines()
               if line.startswith("MemAvailable:"))
    info["available_bytes"] = int(mem.split()[1]) * 1024
    info["pressure_full_avg10"] = full_psi()
    info["target_free_bytes"] = shutil.disk_usage(ROOT / "target").free
    info["project_bytes"] = sum(path.stat().st_size for path in ROOT.rglob("*")
                                if path.is_file() and not path.is_symlink())
    info["affinity"] = sorted(os.sched_getaffinity(0))
    info["page_size"] = os.sysconf("SC_PAGESIZE")
    info["proc_self_cgroup"] = Path("/proc/self/cgroup").read_text()
    if info["available_bytes"] < MIN_AVAILABLE:
        raise RuntimeError(f"preflight stop: available memory below {MIN_AVAILABLE}")
    if max(info["pressure_full_avg10"].values()) > FULL_PSI_MAX:
        raise RuntimeError(f"preflight stop: full PSI exceeds {FULL_PSI_MAX}")
    if info["target_free_bytes"] < MIN_TARGET_FREE:
        raise RuntimeError(f"preflight stop: target filesystem has less than 1 GiB free")
    if info["project_bytes"] > MAX_PROJECT_BYTES:
        raise RuntimeError("preflight stop: project exceeds 12 GiB")
    if not set(CPU_SET) <= set(info["affinity"]):
        raise RuntimeError(f"preflight stop: required CPUs {CPU_SET} are unavailable")
    if info["page_size"] <= 0 or (WORKER_MIB * 1024**2) % info["page_size"]:
        raise RuntimeError("preflight stop: page size does not divide the fixture")
    systemd = subprocess.run(["/usr/bin/systemctl", "--user", "show-environment"],
                             capture_output=True, text=True, timeout=3)
    info["systemd_user_available"] = systemd.returncode == 0
    if not info["systemd_user_available"]:
        raise RuntimeError(f"preflight stop: user systemd unavailable: {systemd.stderr[:256]}")
    controllers = Path("/sys/fs/cgroup/cgroup.controllers")
    info["visible_controllers"] = controllers.read_text().split() if controllers.is_file() else []
    self_group = next((line[3:] for line in info["proc_self_cgroup"].splitlines()
                       if line.startswith("0::")), None)
    info["current_cgroup_access"] = {"path": self_group}
    if self_group is not None:
        current_group = Path("/sys/fs/cgroup") / self_group.lstrip("/")
        for name in ("memory.current", "memory.peak", "memory.stat", "memory.events",
                     "pids.current", "cpu.stat", "memory.pressure"):
            path = current_group / name
            info["current_cgroup_access"][name] = {
                "visible": path.is_file(), "readable": os.access(path, os.R_OK)}
    info["proc_memory"] = proc_memory_observation()
    info["cpu_model"] = next((line.split(":", 1)[1].strip()
                               for line in Path("/proc/cpuinfo").read_text().splitlines()
                               if line.startswith("model name")), "unavailable")
    info["transparent_hugepage"] = {}
    for name in ("enabled", "defrag"):
        path = Path("/sys/kernel/mm/transparent_hugepage") / name
        info["transparent_hugepage"][name] = path.read_text().strip() if path.is_file() else None
    info["smaps_rollup_readable"] = Path("/proc/self/smaps_rollup").is_file()
    return info


def plan(page_size):
    pages = WORKER_MIB * 1024**2 // page_size
    if pages < 4:
        raise ValueError("fixture has too few pages")
    per_rep = [
        ("prefork", "read-only", 0),
        ("prefork", "sparse", max(1, pages // 64)),
        ("prefork", "moderate", pages // 4),
        ("prefork", "full", pages),
        ("independent", "moderate-baseline", pages // 4),
    ]
    return [(mode, case, writes, rep, SEED + rep)
            for rep in range(REPETITIONS) for mode, case, writes in per_rep]


def continuation_plan(page_size, completed=1):
    if not 0 <= completed <= len(plan(page_size)):
        raise ValueError("completed prefix outside the original M3.4 plan")
    return plan(page_size)[completed:]


def branch_seed(seed, branch):
    return (seed + (branch + 1) * 0x9e3779b9) & ((1 << 64) - 1)


def initial_byte(seed, offset):
    return (seed + offset * 131 + (offset >> 12) * 17) & 0xff


def expected_branch(seed, branch, size, page_size, write_pages):
    pages = size // page_size
    derived = branch_seed(seed, branch)
    stride = derived % pages or 1
    while pages > 1:
        a, b = stride, pages
        while b:
            a, b = b, a % b
        if a == 1:
            break
        stride = (stride + 1) % pages or 1
    start = (derived >> 17) % pages
    selected = {(start + index * stride) % pages for index in range(write_pages)}
    initial = checksum_bytes(initial_byte(seed, i) for i in range(size))
    value = (branch * 29 + 0x5b) & 0xff
    final = checksum_bytes(initial_byte(seed, i) ^ value
                           if i % page_size == 0 and i // page_size in selected
                           else initial_byte(seed, i) for i in range(size))
    return derived, initial, final, len(selected)


def checksum_bytes(values):
    checksum = 0xcbf29ce484222325
    for value in values:
        checksum = ((checksum ^ value) * 0x100000001b3) & ((1 << 64) - 1)
    return f"{checksum:016x}"


def scope_state(scope):
    result = subprocess.run([
        "/usr/bin/systemctl", "--user", "show", scope, "-p", "LoadState",
        "-p", "ActiveState", "-p", "SubState", "-p", "ControlGroup",
    ], capture_output=True, text=True, timeout=3)
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if result.returncode != 0:
        raise RuntimeError(f"systemd scope query failed: {result.stderr[:256]}")
    return values


def systemd_command(scope, mode, writes, seed):
    return [
        "/usr/bin/timeout", "--foreground", "--signal=TERM", "--kill-after=3s",
        f"{OUTER_SECONDS}s", "/usr/bin/systemd-run", "--user", "--scope", "--collect",
        f"--unit={scope}", "--property=Delegate=yes", "/usr/bin/taskset", "-c",
        ",".join(map(str, CPU_SET)), "/usr/bin/env", "FORKBUDGET_LIMITS_LIVE=1",
        str(FORKBUDGET), "constrained", "--scope", scope, "--cpu-max", CPU_MAX,
        "--memory-max", str(MEMORY_MAX), "--pids-max", str(PIDS_MAX),
        "--telemetry", "50", "--", str(WORKER), "--mode", mode, "--size-mib",
        str(WORKER_MIB), "--branches", str(FANOUT), "--write-pages", str(writes),
        "--seed", str(seed),
    ]


def target_mapping_processes(processes, mode):
    if mode == "prefork":
        return processes
    return [process for process in processes if process["id"] >= 0]


def reported_job_path(outer):
    path = os.fsdecode(bytes.fromhex(outer["job_path_hex"]))
    if not path.startswith("/sys/fs/cgroup/"):
        raise ValueError("reported job path is not rooted at /sys/fs/cgroup")
    return path


def proc_cgroup_fs_path(path):
    if not path.startswith("/"):
        raise ValueError("proc cgroup path must be absolute")
    return "/sys/fs/cgroup" + path


def decode_report(row):
    outer = json.loads(row["stdout"])
    row["report"] = outer
    assert outer["outcome"] == "success", outer["outcome"]
    for key in ("cleanup_verified", "membership_verified_before_release", "limits_readback_verified"):
        assert outer[key], key
    assert outer["exit_code"] == 0
    cpu_quota, cpu_period = map(int, CPU_MAX.split("/"))
    assert (outer["cpu_quota_us"], outer["cpu_period_us"], outer["memory_max_bytes"],
            outer["memory_swap_max_bytes"], outer["pids_max"]) == (cpu_quota, cpu_period, MEMORY_MAX, 0, PIDS_MAX)
    assert outer["pids_current"] == 0 and outer["memory_swap_current_bytes"] == 0
    assert outer["memory_peak_bytes"] <= MEMORY_MAX
    assert not any(outer[key] for key in ("stdout_truncated", "stderr_truncated",
                                          "stdout_incomplete", "stderr_incomplete"))
    events = outer["memory_events_local_delta"]
    assert events is not None and events.get("oom", 0) == 0 and events.get("oom_kill", 0) == 0
    worker = json.loads(bytes.fromhex(outer["stdout_hex"]))
    row["worker"] = worker
    expected_size = WORKER_MIB * 1024**2
    assert worker["status"] == "ok"
    assert worker["mode"] == row["mode"]
    assert worker["mapping_bytes"] == expected_size
    assert worker["page_size"] == row["page_size"]
    assert worker["write_pages_per_branch"] == row["write_pages"]
    assert len(worker["branches"]) == FANOUT
    parent_digest = checksum_bytes(initial_byte(row["seed"], i) for i in range(expected_size))
    if row["mode"] == "prefork":
        assert worker["parent_initial_checksum"] == worker["parent_final_checksum"] == parent_digest
    else:
        assert worker["parent_initial_checksum"] is None
    for branch_id, branch in enumerate(worker["branches"]):
        derived, initial, final, touched = expected_branch(
            row["seed"], branch_id, expected_size, row["page_size"], row["write_pages"])
        assert int(branch["seed"]) == derived
        assert branch["initial_checksum"] == initial
        assert branch["checksum"] == final
        assert branch["write_ops"] == row["write_pages"]
        assert branch["bytes_written"] == row["write_pages"]
        assert branch["distinct_pages"] == touched
        assert branch["reaped"] and branch["exit_status"] == 0
    assert len({branch["pid"] for branch in worker["branches"]}) == FANOUT
    assert all(branch["pgid"] == worker["process_group_id"] for branch in worker["branches"])
    assert worker["mapping_hugepage_advice"] == "MADV_NOHUGEPAGE"
    expected_checks = FANOUT * (FANOUT - 1)
    assert len(worker["sibling_checks"]) == expected_checks
    by_id = {branch["id"]: branch for branch in worker["branches"]}
    for item in worker["sibling_checks"]:
        writer, sibling = item["writer"], item["sibling"]
        expected = by_id[sibling]["checksum"] if sibling < writer else by_id[sibling]["initial_checksum"]
        assert item["unchanged"] and item["checksum"] == expected
    phases = {item["phase"]: item for item in worker["observations"]}
    base_phases = ["before_allocation", "after_initialization", "children_ready",
                   "children_written", "children_reaped"]
    names = list(phases)
    assert names in (base_phases, base_phases + ["after_cleanup"])
    expected_job = reported_job_path(outer)
    for name in ("children_ready", "children_written"):
        phase = phases[name]
        assert phase["cgroup"]["available"], phase["cgroup"]
        assert phase["cgroup"]["scope"] == expected_job
        assert phase["cgroup"]["pids_current"] == FANOUT + 1
        assert phase["family_pss_kib"] is not None
        assert all(process["rollup"]["available"] for process in phase["processes"])
        mapped_processes = target_mapping_processes(phase["processes"], row["mode"])
        assert len(mapped_processes) == FANOUT + int(row["mode"] == "prefork")
        assert all(process["target_mapping"]["available"] for process in mapped_processes)
        assert all(process["target_mapping"]["anon_huge_pages_kib"] == 0
                   for process in mapped_processes)
        if name == "children_ready" and row["mode"] == "prefork":
            mapping_kib = expected_size // 1024
            for process in phase["processes"][1:]:
                mapping = process["target_mapping"]
                assert mapping["rss_kib"] == mapping_kib, mapping
                shared_kib = mapping["shared_clean_kib"] + mapping["shared_dirty_kib"]
                assert shared_kib >= mapping_kib, mapping
        assert all(process["cgroup"]["available"] and
                   proc_cgroup_fs_path(process["cgroup"]["path"]) == expected_job
                   for process in phase["processes"])
    written = phases["children_written"]["processes"]
    ready = phases["children_ready"]["processes"]
    for i in range(FANOUT):
        before = ready[i + 1]["target_mapping"]["private_dirty_kib"]
        after = written[i + 1]["target_mapping"]["private_dirty_kib"]
        expected_kib = row["write_pages"] * row["page_size"] // 1024
        if row["mode"] == "prefork":
            assert after - before >= expected_kib
    assert phases["children_reaped"]["cgroup"]["pids_current"] == 1
    if "after_cleanup" in phases:
        assert phases["after_cleanup"]["cgroup"]["pids_current"] == 1
        assert all(not process["target_mapping"]["available"]
                   for process in phases["after_cleanup"]["processes"])
    return outer, worker


def validate_preserved_metadata(metadata, forkbudget_sha, worker_sha, page_size, source_sha=None):
    if metadata.get("kind") != "metadata":
        raise ValueError("continuation evidence is missing metadata")
    if metadata.get("sha256", {}).get("forkbudget") != forkbudget_sha or \
            metadata.get("sha256", {}).get("worker") != worker_sha:
        raise ValueError("preserved scope binary identities do not match")
    if metadata.get("page_size") != page_size or metadata.get("limits") != {
            "cpu_max": CPU_MAX, "memory_max": MEMORY_MAX, "pids_max": PIDS_MAX, "swap_max": 0}:
        raise ValueError("preserved scope resource configuration does not match")
    if (metadata.get("size_mib"), metadata.get("branches"), metadata.get("repetitions"),
            metadata.get("seed"), metadata.get("cpus")) != \
            (WORKER_MIB, FANOUT, REPETITIONS, SEED, list(CPU_SET)):
        raise ValueError("preserved scope plan metadata does not match")
    expected_source = source_sha or sha(ROOT / "workloads/prefork.c")
    if metadata.get("sha256", {}).get("source") != expected_source:
        raise ValueError("preserved scope worker source identity does not match")


def validate_preserved_scope(row, index, expected, page_size):
    mode, case, writes, rep, seed = expected
    if (row.get("kind"), row.get("index"), row.get("rep"), row.get("case"),
            row.get("mode"), row.get("write_pages"), row.get("seed"), row.get("page_size")) != \
            ("pilot", index, rep, case, mode, writes, seed, page_size):
        raise ValueError(f"preserved continuation row does not match original case {index}")
    state = row.get("scope_state", {})
    preflight = row.get("preflight", {})
    pressure = preflight.get("pressure_full_avg10", {})
    if not row.get("scope_started") or row.get("exit") != 0 or \
            state.get("ControlGroup", "") or state.get("ActiveState") not in ("inactive", "dead"):
        raise ValueError(f"preserved scope {index} did not exit with verified cleanup")
    if preflight.get("available_bytes", 0) < MIN_AVAILABLE or \
            preflight.get("target_free_bytes", 0) < MIN_TARGET_FREE or \
            preflight.get("project_bytes", MAX_PROJECT_BYTES + 1) > MAX_PROJECT_BYTES or \
            max(pressure.values(), default=2.0) > FULL_PSI_MAX or \
            not set(CPU_SET) <= set(preflight.get("affinity", [])):
        raise ValueError(f"preserved scope {index} preflight missed approved bounds")
    # Re-run every report assertion; never trust the old runner's valid flag.
    decode_report(row)
    return {"index": index, "rep": rep, "case": case, "scope": row.get("scope")}


def validate_preserved_prefix(paths, forkbudget_sha, worker_sha, page_size, source_sha=None):
    rows = []
    seen_scopes = set()
    source_metadata = []
    for path in paths:
        records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        if len(records) < 2:
            raise ValueError("each continuation evidence file needs metadata and pilot rows")
        metadata = records[0]
        validate_preserved_metadata(metadata, forkbudget_sha, worker_sha, page_size, source_sha)
        source_metadata.append({"path": str(path), "head": metadata.get("head"),
                                "runner_sha256": metadata.get("sha256", {}).get("runner")})
        prior = metadata.get("continuation_from_verified_prefix")
        if prior is not None and prior.get("verified_scopes") != len(rows):
            raise ValueError("continuation metadata does not match preceding preserved prefix")
        segment = records[1:]
        if segment and segment[-1].get("kind") == "qualification":
            qualification = segment.pop()
            if not qualification.get("valid") or not qualification.get("stop_on_first_failure") or \
                    qualification.get("total_scopes") != len(plan(page_size)) or \
                    qualification.get("scopes") != len(segment) or \
                    qualification.get("prior_verified_scopes") != len(rows):
                raise ValueError("preserved segment qualification marker is inconsistent")
        if any(row.get("kind") != "pilot" for row in segment):
            raise ValueError("preserved segment contains a non-pilot row before completion")
        rows.extend(segment)
    if not rows or len(rows) > len(plan(page_size)):
        raise ValueError("preserved continuation prefix has an invalid case count")
    expected_cells = plan(page_size)
    summaries = []
    for index, row in enumerate(rows):
        validate_preserved_scope(row, index, expected_cells[index], page_size)
        scope = row.get("scope")
        if not isinstance(scope, str) or scope in seen_scopes:
            raise ValueError("preserved continuation scopes are missing or duplicated")
        seen_scopes.add(scope)
        summaries.append({"index": index, "rep": row["rep"], "case": row["case"],
                          "scope": scope})
    moderate_by_rep = {}
    for row in rows:
        if row["mode"] == "prefork" and row["case"] == "moderate":
            moderate_by_rep[row["rep"]] = {
                "seed": row["seed"], "write_pages": row["write_pages"],
                "branches": [{"checksum": branch["checksum"],
                              "initial_checksum": branch["initial_checksum"]}
                             for branch in row["worker"]["branches"]]}
        elif row["mode"] == "independent":
            matched = moderate_by_rep.get(row["rep"])
            if matched is None or (matched["seed"], matched["write_pages"]) != \
                    (row["seed"], row["write_pages"]):
                raise ValueError("preserved independent baseline has no matched moderate case")
            current = [{"checksum": branch["checksum"],
                        "initial_checksum": branch["initial_checksum"]}
                       for branch in row["worker"]["branches"]]
            if current != matched["branches"]:
                raise ValueError("preserved independent baseline differs from prefork branches")
    return {"logs": source_metadata, "verified_scopes": len(rows),
            "last_index": len(rows) - 1, "cases": summaries,
            "moderate_by_rep": moderate_by_rep}


def run_case(row):
    scope = row["scope"]
    before = scope_state(scope)
    if before.get("LoadState") != "not-found":
        raise RuntimeError(f"fresh owned scope name already exists: {before}")
    row["command"] = systemd_command(scope, row["mode"], row["write_pages"], row["seed"])
    row["scope_started"] = False
    started = time.monotonic_ns()
    try:
        result = subprocess.run(row["command"], capture_output=True, text=True,
                                timeout=RUNNER_SECONDS)
        row["exit"] = result.returncode
        row["stdout"] = result.stdout.strip()
        row["stderr"] = result.stderr
        row["scope_started"] = f"Running as unit: {scope}" in result.stderr or \
            f"Running as unit: {scope}" in result.stdout
    except subprocess.TimeoutExpired as error:
        row["exit"] = 124
        row["stdout"] = (error.stdout or b"").decode(errors="replace") if isinstance(error.stdout, bytes) else (error.stdout or "")
        row["stderr"] = (error.stderr or b"").decode(errors="replace") if isinstance(error.stderr, bytes) else (error.stderr or "")
        row["scope_started"] = f"Running as unit: {scope}" in row["stderr"] or \
            f"Running as unit: {scope}" in row["stdout"]
        row["error"] = "runner watchdog expired"
    row["duration_ns"] = time.monotonic_ns() - started
    try:
        row["scope_state"] = scope_state(scope)
    except BaseException as error:
        row["scope_state_error"] = repr(error)
        raise
    if not row["scope_started"]:
        raise RuntimeError("systemd-run did not confirm creation of the exact owned scope")
    if row["scope_state"].get("ActiveState") not in ("inactive", "failed", None) or \
            row["scope_state"].get("ControlGroup", ""):
        if row["scope_started"]:
            subprocess.run(["/usr/bin/systemctl", "--user", "stop", scope],
                           capture_output=True, text=True, timeout=5)
            row["cleanup_scope_state"] = scope_state(scope)
        raise RuntimeError(f"owned scope cleanup incomplete: {row['scope_state']}")
    if row["exit"] != 0:
        raise RuntimeError(f"scope command failed with exit {row['exit']}: {row['stderr'][:512]}")
    outer, worker = decode_report(row)
    row["valid"] = True
    return outer, worker


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-approved", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--forkbudget-sha")
    parser.add_argument("--worker-sha")
    parser.add_argument("--continue-after", type=Path, action="append",
                        help="validate a preserved contiguous prefix; repeat for each source JSONL")
    parser.add_argument("--plan", action="store_true")
    args = parser.parse_args()
    if args.plan:
        print(json.dumps({"repetitions": REPETITIONS, "cases_per_rep": plan(os.sysconf("SC_PAGESIZE")),
                          "memory_max": MEMORY_MAX, "pids_max": PIDS_MAX,
                          "cpu_max": CPU_MAX, "worker_mib": WORKER_MIB,
                          "fanout": FANOUT, "continuation_scopes_after_verified_first":
                              len(continuation_plan(os.sysconf("SC_PAGESIZE"))),
                          "continuation_scopes_after_verified_first_five":
                              len(continuation_plan(os.sysconf("SC_PAGESIZE"), 5))}, indent=2))
        return 0
    if not args.live_approved or os.environ.get("FORKBUDGET_M34_APPROVED") != "1":
        parser.error("exact single-job M3.4 host plan approval required")
    if args.output is None or args.forkbudget_sha is None or args.worker_sha is None:
        parser.error("live qualification requires a fresh output path and both approved binary hashes")
    if not args.output.is_absolute():
        args.output = ROOT / args.output
    if not FORKBUDGET.is_file() or not WORKER.is_file():
        parser.error("build both release binaries before the host run")
    if sha(FORKBUDGET) != args.forkbudget_sha or sha(WORKER) != args.worker_sha:
        parser.error("binary SHA-256 does not match the approved identities")
    if args.output.exists():
        parser.error("output path already exists; use a fresh evidence path")
    prior_prefix = None
    if args.continue_after is not None:
        prior_paths = [path if path.is_absolute() else ROOT / path
                       for path in args.continue_after]
        try:
            prior_prefix = validate_preserved_prefix(
                prior_paths, args.forkbudget_sha, args.worker_sha, os.sysconf("SC_PAGESIZE"))
        except (OSError, ValueError, AssertionError, KeyError, TypeError) as error:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("x") as log:
                log.write(json.dumps({"kind": "continuation-validation",
                                      "scope_started": False, "valid": False,
                                      "prior_evidence": [str(path) for path in prior_paths],
                                      "error": repr(error)}) + "\n")
            raise RuntimeError(f"preserved scope prefix failed offline validation: {error}")
    try:
        headroom = preflight()
        if not {"memory", "pids"} <= set(headroom["visible_controllers"]):
            raise RuntimeError("preflight stop: memory or pids controller is not visible")
    except BaseException as error:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x") as log:
            log.write(json.dumps({"kind": "preflight", "scope_started": False,
                                  "valid": False, "error": repr(error),
                                  "pressure_full_avg10": full_psi()}) + "\n")
        raise
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as log:
        def record(row):
            line = json.dumps(row, separators=(",", ":"))
            log.write(line + "\n")
            log.flush()
            os.fsync(log.fileno())
            print(line, flush=True)

        metadata = {
            "kind": "metadata", "head": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
            "kernel": platform.release(), "machine": platform.machine(),
            "cpus": list(CPU_SET), "page_size": headroom["page_size"],
            "size_mib": WORKER_MIB, "branches": FANOUT,
            "write_pages": {"read-only": 0, "sparse": max(1, WORKER_MIB * 1024**2 // headroom["page_size"] // 64),
                            "moderate": WORKER_MIB * 1024**2 // headroom["page_size"] // 4,
                            "full": WORKER_MIB * 1024**2 // headroom["page_size"]},
            "repetitions": REPETITIONS, "seed": SEED,
            "limits": {"cpu_max": CPU_MAX, "memory_max": MEMORY_MAX,
                       "pids_max": PIDS_MAX, "swap_max": 0},
            "watchdogs_seconds": {"worker_pipe": 10, "scope": OUTER_SECONDS,
                                  "runner": RUNNER_SECONDS, "whole_plan": 180},
            "psi_stop": "memory and io full avg10 <= 1; MemAvailable >= 2 GiB",
            "headroom": headroom,
            "continuation_from_verified_prefix": prior_prefix,
            "sha256": {"forkbudget": sha(FORKBUDGET), "worker": sha(WORKER),
                       "runner": sha(Path(__file__)), "source": sha(ROOT / "workloads/prefork.c")},
        }
        record(metadata)
        expected_cells = plan(headroom["page_size"])
        prefix_count = prior_prefix["verified_scopes"] if prior_prefix else 0
        run_cells = continuation_plan(headroom["page_size"], prefix_count)
        first_index = prefix_count
        pair_workers = prior_prefix["moderate_by_rep"].copy() if prior_prefix else {}
        for index, (mode, case, writes, rep, seed) in enumerate(run_cells, start=first_index):
            try:
                fresh = preflight()
                if fresh["available_bytes"] < MIN_AVAILABLE or \
                        max(fresh["pressure_full_avg10"].values()) > FULL_PSI_MAX or \
                        fresh["target_free_bytes"] < MIN_TARGET_FREE:
                    raise RuntimeError(f"preflight stop: {fresh}")
                scope = f"forkbudget-m34-{time.time_ns()}"
                row = {"kind": "pilot", "index": index, "rep": rep, "case": case,
                       "mode": mode, "write_pages": writes, "seed": seed,
                       "page_size": fresh["page_size"], "scope": scope + ".scope",
                       "preflight": fresh, "valid": False}
                if fresh["page_size"] != headroom["page_size"]:
                    raise RuntimeError("page size changed during the run")
                outer, worker = run_case(row)
                if mode == "prefork" and case == "moderate":
                    pair_workers[rep] = worker
                elif mode == "independent":
                    assert rep in pair_workers, "matched prefork observation missing"
                    assert [b["checksum"] for b in worker["branches"]] == \
                           [b["checksum"] for b in pair_workers[rep]["branches"]]
                    assert [b["initial_checksum"] for b in worker["branches"]] == \
                           [b["initial_checksum"] for b in pair_workers[rep]["branches"]]
                record(row)
                time.sleep(0.5)
            except BaseException as error:
                if "row" in locals():
                    row["valid"] = False
                    row["error"] = repr(error)[:1024]
                    row["pressure_after"] = full_psi()
                    record(row)
                else:
                    record({"kind": "preflight", "index": index, "scope_started": False,
                            "valid": False, "error": repr(error), "pressure_after": full_psi()})
                raise
        record({"kind": "qualification", "valid": True,
                "scopes": len(run_cells), "total_scopes": len(expected_cells),
                "prior_verified_scopes": prefix_count,
                "stop_on_first_failure": True})
    print("PASS: M3.4 controlled COW qualification segment completed", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
