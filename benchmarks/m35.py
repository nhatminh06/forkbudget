"""Bounded M3.5 process-memory sharing plan, runner, and offline analysis."""
import argparse
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import time

import m34


ROOT = Path(__file__).resolve().parents[1]
FORKBUDGET = ROOT / "target/release/forkbudget"
WORKER = ROOT / "target/m35-prefork"
CPU_SET = (0, 1)
CPU_MAX = "100000/100000"
MEMORY_MAX = 128 * 1024**2
PIDS_MAX = 16
REPETITIONS = 5
SEED = 350500
MIN_AVAILABLE = m34.MIN_AVAILABLE
MIN_TARGET_FREE = m34.MIN_TARGET_FREE
FULL_PSI_MAX = m34.FULL_PSI_MAX
MAX_PROJECT_BYTES = m34.MAX_PROJECT_BYTES
OUTER_SECONDS = 25
RUNNER_SECONDS = 32
WHOLE_SECONDS = 180
OVERHEAD_RESERVE = 48 * 1024**2


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def distinct_pages(size_mib, percentage, page_size):
    total = size_mib * 1024**2 // page_size
    if percentage == 0:
        return 0
    return min(total, max(1, math.ceil(total * percentage / 100)))


def selected_cells(page_size):
    cells = [(16, 2, pct, "scattered") for pct in (0, 1, 25, 100)]
    cells += [(16, branches, 25, "scattered") for branches in (1, 4)]
    cells += [(size, 2, 25, "scattered") for size in (4, 32)]
    cells += [(16, 2, 25, pattern) for pattern in ("sequential", "repeated-hot")]
    return [(size, branches, distinct_pages(size, pct, page_size), pattern, pct)
            for size, branches, pct, pattern in cells]


def plan(page_size):
    result = []
    for cell_index, (size, branches, pages, pattern, pct) in enumerate(selected_cells(page_size)):
        for rep in range(REPETITIONS):
            pair_id = f"m35-c{cell_index:02d}-r{rep:02d}"
            seed = SEED + cell_index * 100 + rep
            modes = ("prefork", "independent") if (cell_index + rep) % 2 == 0 else \
                    ("independent", "prefork")
            operations = pages * 2 if pages else 0
            order_hashes = []
            for branch in range(branches):
                branch_seed = (seed + (branch + 1) * 0x9e3779b9) & ((1 << 64) - 1)
                order = write_sequence(pattern, size * 1024**2 // page_size,
                                       pages, operations, branch_seed)
                order_hashes.append(hashlib.sha256(",".join(map(str, order)).encode()).hexdigest())
            for mode in modes:
                result.append({"index": len(result), "pair_id": pair_id, "cell": cell_index,
                               "rep": rep, "mode": mode, "size_mib": size,
                               "branches": branches, "percent": pct,
                               "write_pages": pages, "write_ops": operations,
                               "pattern": pattern, "seed": seed,
                               "access_order_sha256_by_branch": order_hashes})
    return result


def envelope(page_size):
    cases = []
    for size, branches, pages, pattern, _pct in selected_cells(page_size):
        prefork = ideal_target_bytes(size, branches, pages, page_size)
        independent = ideal_target_bytes(size, branches, pages, page_size, independent=True)
        cases.extend((prefork, independent))
    maximum = max(cases)
    return {"max_target_bytes": maximum, "overhead_reserve_bytes": OVERHEAD_RESERVE,
            "max_estimated_bytes": maximum + OVERHEAD_RESERVE,
            "memory_limit_bytes": MEMORY_MAX,
            "fits": maximum + OVERHEAD_RESERVE < MEMORY_MAX}


def ideal_target_bytes(size_mib, branches, distinct, page_size, independent=False):
    size = size_mib * 1024**2
    if independent:
        return branches * size
    return size + branches * distinct * page_size


def write_sequence(pattern, pages, distinct, operations, seed):
    if pattern not in {"sequential", "scattered", "repeated-hot"}:
        raise ValueError("unsupported access pattern")
    if pages <= 0 or not 0 <= distinct <= pages or operations < distinct:
        raise ValueError("invalid write dimensions")
    if pattern == "sequential":
        start = (seed >> 17) % pages
        selected = [(start + i) % pages for i in range(distinct)]
    else:
        stride = (seed % pages) or 1
        while math.gcd(stride, pages) != 1:
            stride = (stride + 1) % pages or 1
        start = (seed >> 17) % pages
        selected = [(start + i * stride) % pages for i in range(distinct)]
    result = selected.copy()
    hot_count = max(1, distinct // 4) if distinct else 0
    while len(result) < operations:
        if pattern == "repeated-hot":
            result.append(selected[(len(result) - distinct) % hot_count])
        else:
            result.append(selected[(len(result) - distinct) % max(1, distinct)])
    return result


def initial_byte(seed, offset):
    return (seed + offset * 131 + (offset >> 12) * 17) & 0xff


def checksum_bytes(values):
    value = 0xcbf29ce484222325
    for byte in values:
        value = ((value ^ byte) * 0x100000001b3) & ((1 << 64) - 1)
    return f"{value:016x}"


def page_order_hash(order):
    value = 0xcbf29ce484222325
    for page in order:
        value = ((value ^ page) * 0x100000001b3) & ((1 << 64) - 1)
    return f"{value:016x}"


def expected_branch(seed, branch, size, page_size, pattern, distinct, operations):
    pages = size // page_size
    derived = (seed + (branch + 1) * 0x9e3779b9) & ((1 << 64) - 1)
    order = write_sequence(pattern, pages, distinct, operations, derived)
    counts = {}
    for page in order:
        counts[page] = counts.get(page, 0) + 1
    initial = checksum_bytes(initial_byte(seed, i) for i in range(size))
    value = (branch * 29 + 0x5b) & 0xff
    final = checksum_bytes(initial_byte(seed, i) ^
                           (value if i % page_size == 0 and counts.get(i // page_size, 0) % 2 else 0)
                           for i in range(size))
    return derived, initial, final, len(counts)


def observation_phases(worker):
    expected = ["before_allocation", "after_initialization", "children_ready",
                "children_written", "children_reaped", "after_cleanup"]
    observations = worker.get("observations")
    if not isinstance(observations, list) or [item.get("phase") for item in observations] != expected:
        raise ValueError("worker observation phases are missing or out of order")
    timestamps = [item.get("monotonic_ns") for item in observations]
    if any(not isinstance(value, int) or value <= 0 for value in timestamps) or \
            timestamps != sorted(timestamps):
        raise ValueError("worker observation timestamps are missing or not monotonic")
    return {item["phase"]: item for item in observations}


def outer_command(row, scope):
    return ["/usr/bin/timeout", "--foreground", "--signal=TERM", "--kill-after=3s",
            f"{OUTER_SECONDS}s", "/usr/bin/systemd-run", "--user", "--scope", "--collect",
            f"--unit={scope}", "--property=Delegate=yes", "/usr/bin/taskset", "-c",
            ",".join(map(str, CPU_SET)), "/usr/bin/env", "FORKBUDGET_LIMITS_LIVE=1",
            str(FORKBUDGET), "constrained", "--scope", scope, "--cpu-max", CPU_MAX,
            "--memory-max", str(MEMORY_MAX), "--pids-max", str(PIDS_MAX), "--telemetry", "50",
            "--", str(WORKER), "--mode", row["mode"], "--size-mib", str(row["size_mib"]),
            "--branches", str(row["branches"]), "--write-pages", str(row["write_pages"]),
            "--write-ops", str(row["write_ops"]), "--pattern", row["pattern"], "--seed",
            str(row["seed"])]


def _decode_worker(outer, row, page_size):
    worker = json.loads(bytes.fromhex(outer["stdout_hex"]))
    size = row["size_mib"] * 1024**2
    assert worker["status"] == "ok" and worker["mode"] == row["mode"]
    assert worker["mapping_bytes"] == size and worker["page_size"] == page_size
    assert worker["branches_count"] == row["branches"]
    assert worker["write_pages_per_branch"] == row["write_pages"]
    assert worker["write_ops_per_branch"] == row["write_ops"]
    assert worker["pattern"] == row["pattern"]
    expected_order_hashes = []
    for branch in range(row["branches"]):
        branch_seed = (row["seed"] + (branch + 1) * 0x9e3779b9) & ((1 << 64) - 1)
        order = write_sequence(row["pattern"], size // page_size,
                               row["write_pages"], row["write_ops"], branch_seed)
        expected_order_hashes.append(hashlib.sha256(",".join(map(str, order)).encode()).hexdigest())
    assert row["access_order_sha256_by_branch"] == expected_order_hashes
    assert len(worker["branches"]) == row["branches"]
    if row["mode"] == "prefork":
        assert worker["parent_initial_checksum"] == worker["parent_final_checksum"]
    else:
        assert worker["parent_initial_checksum"] is None
    for branch_id, branch in enumerate(worker["branches"]):
        derived = (row["seed"] + (branch_id + 1) * 0x9e3779b9) & ((1 << 64) - 1)
        assert int(branch["seed"]) == derived
        assert (branch["write_ops"], branch["bytes_written"], branch["distinct_pages"]) == \
               (row["write_ops"], row["write_ops"], row["write_pages"])
        order = write_sequence(row["pattern"], size // page_size, row["write_pages"],
                               row["write_ops"], derived)
        assert branch["page_order_hash"] == page_order_hash(order)
        assert isinstance(branch["write_duration_ns"], int) and branch["write_duration_ns"] >= 0
        should_change = row["pattern"] == "repeated-hot" and row["write_pages"] > 0
        assert (branch["checksum"] != branch["initial_checksum"]) == should_change
        if row["mode"] == "prefork":
            assert branch["initial_checksum"] == worker["parent_initial_checksum"]
        assert branch["reaped"] and branch["exit_status"] == 0
    phases = observation_phases(worker)
    expected_job = m34.reported_job_path(outer)
    for name in ("children_ready", "children_written"):
        phase = phases[name]
        assert phase["cgroup"]["available"]
        assert phase["cgroup"]["scope"] == expected_job
        assert phase["cgroup"]["memory_current_bytes"] is not None
        assert phase["cgroup"]["pids_current"] == row["branches"] + 1
        assert phase["family_pss_kib"] is not None
        mapped = [p for p in phase["processes"] if p["target_mapping"]["available"]]
        expected_count = row["branches"] + (row["mode"] == "prefork")
        assert len(mapped) == expected_count
        assert all(p["target_mapping"]["anon_huge_pages_kib"] == 0 for p in mapped)
        assert all(p["cgroup"]["available"] and
                   m34.proc_cgroup_fs_path(p["cgroup"]["path"]) == expected_job
                   for p in phase["processes"])
    if row["mode"] == "prefork":
        expected_kib = size // 1024
        for process in phases["children_ready"]["processes"]:
            mapping = process["target_mapping"]
            assert mapping["available"] and mapping["rss_kib"] == expected_kib
            assert mapping["private_dirty_kib"] == 0
            assert mapping["shared_clean_kib"] + mapping["shared_dirty_kib"] >= expected_kib
    if row["mode"] == "prefork":
        ready = phases["children_ready"]["processes"]
        written = phases["children_written"]["processes"]
        for before, after in zip(ready[1:], written[1:]):
            before_map, after_map = before["target_mapping"], after["target_mapping"]
            assert before_map["private_dirty_kib"] == 0
            assert after_map["private_dirty_kib"] - before_map["private_dirty_kib"] >= \
                   row["write_pages"] * page_size // 1024
    by_id = {branch["id"]: branch for branch in worker["branches"]}
    assert len(worker["sibling_checks"]) == row["branches"] * (row["branches"] - 1)
    for check in worker["sibling_checks"]:
        writer, sibling = check["writer"], check["sibling"]
        expected = by_id[sibling]["checksum"] if sibling < writer else by_id[sibling]["initial_checksum"]
        assert check["unchanged"] and check["checksum"] == expected
    assert all(branch["pgid"] == worker["process_group_id"] for branch in worker["branches"])
    assert phases["after_cleanup"]["cgroup"]["pids_current"] == 1
    assert phases["after_cleanup"]["cgroup"]["memory_current_bytes"] is not None
    expected_job = m34.reported_job_path(outer)
    assert phases["after_cleanup"]["cgroup"]["scope"] == expected_job
    assert all(p["cgroup"]["available"] and
               m34.proc_cgroup_fs_path(p["cgroup"]["path"]) == expected_job
               for p in phases["after_cleanup"]["processes"])
    assert all(not p["target_mapping"]["available"]
               for p in phases["after_cleanup"]["processes"])
    return worker, phases


def validate_outer(outer, row, page_size):
    assert outer["outcome"] == "success"
    assert outer["cleanup_verified"] and outer["membership_verified_before_release"]
    assert outer["limits_readback_verified"] and outer["exit_code"] == 0
    quota, period = map(int, CPU_MAX.split("/"))
    assert (outer["cpu_quota_us"], outer["cpu_period_us"], outer["memory_max_bytes"],
            outer["memory_swap_max_bytes"], outer["pids_max"]) == \
           (quota, period, MEMORY_MAX, 0, PIDS_MAX)
    assert outer["pids_current"] == 0 and outer["memory_swap_current_bytes"] == 0
    assert outer["memory_peak_bytes"] <= MEMORY_MAX
    assert not any(outer[key] for key in ("stdout_truncated", "stderr_truncated",
                                          "stdout_incomplete", "stderr_incomplete"))
    assert outer["memory_events_local_delta"] is not None
    assert not any(outer["memory_events_local_delta"].get(k, 0) for k in ("high", "max", "oom", "oom_kill"))
    worker, phases = _decode_worker(outer, row, page_size)
    return worker, phases


def paired_summary(rows):
    groups = {}
    for row in rows:
        groups.setdefault((row.get("run_id", ""), row["pair_id"]), {})[row["mode"]] = row
    valid, excluded, differences, relatives, operation_differences = 0, 0, [], [], []
    by_cell, operation_by_cell = {}, {}
    for group in groups.values():
        if set(group) != {"prefork", "independent"} or \
                not all(group[mode].get("valid") and group[mode].get("worker")
                        for mode in ("prefork", "independent")):
            excluded += 1
            continue
        a, b = group["prefork"], group["independent"]
        if any((a[k] != b[k]) for k in ("size_mib", "branches", "write_pages", "write_ops", "pattern", "seed")):
            excluded += 1
            continue
        signature = lambda row: [(branch["id"], branch["seed"], branch["initial_checksum"],
                                  branch["checksum"], branch["write_ops"], branch["bytes_written"],
                                  branch["distinct_pages"], branch["page_order_hash"])
                                 for branch in row["worker"]["branches"]]
        if signature(a) != signature(b):
            excluded += 1
            continue
        valid += 1
        delta = b["duration_ns"] - a["duration_ns"]
        differences.append(delta)
        operation_a = sum(branch["write_duration_ns"] for branch in a["worker"].get("branches", []))
        operation_b = sum(branch["write_duration_ns"] for branch in b["worker"].get("branches", []))
        operation_differences.append(operation_b - operation_a)
        if b["duration_ns"]:
            relatives.append(delta / b["duration_ns"])
        cell_key = f'{a.get("run_id", "")}:{a["cell"]}'
        by_cell.setdefault(cell_key, []).append(delta)
        operation_by_cell.setdefault(cell_key, []).append(operation_b - operation_a)
    stats = lambda values: {"n": len(values), "min": min(values), "median": statistics.median(values),
                            "mean": statistics.fmean(values), "max": max(values)} if values else \
            {"n": 0, "min": None, "median": None, "mean": None, "max": None}
    return {"valid_pairs": valid, "excluded_pairs": excluded,
            "duration_difference_ns": differences, "relative_difference": relatives,
            "duration_difference_stats_ns": stats(differences),
            "relative_difference_stats": stats(relatives),
            "branch_write_duration_difference_ns": operation_differences,
            "branch_write_duration_difference_stats_ns": stats(operation_differences),
            "duration_difference_by_cell_ns": {cell: stats(values) for cell, values in by_cell.items()},
            "branch_write_duration_difference_by_cell_ns": {
                cell: stats(values) for cell, values in operation_by_cell.items()}}


def summarize(rows):
    pairs = paired_summary(rows)
    groups = {}
    for row in rows:
        if row.get("valid") and row.get("worker"):
            groups.setdefault((row.get("run_id", ""), row["size_mib"], row["branches"],
                               row["write_pages"], row["pattern"], row["pair_id"]), {})[row["mode"]] = row
    result = []
    for key, modes in sorted(groups.items()):
        if set(modes) != {"prefork", "independent"}:
            continue
        for mode, row in modes.items():
            phase = {p["phase"]: p for p in row["worker"]["observations"]}
            ready_maps = [p["target_mapping"]["private_dirty_kib"]
                          for p in phase["children_ready"]["processes"]
                          if p["target_mapping"]["available"]]
            written_maps = [p["target_mapping"]["private_dirty_kib"]
                            for p in phase["children_written"]["processes"]
                            if p["target_mapping"]["available"]]
            timestamps = [phase[name]["monotonic_ns"] for name in
                          ("before_allocation", "after_initialization", "children_ready",
                           "children_written", "children_reaped", "after_cleanup")]
            intervals = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
            target_model = ideal_target_bytes(key[1], key[2], key[3], row["page_size"],
                                              independent=(mode == "independent"))
            current = phase["children_written"]["cgroup"].get("memory_current_bytes")
            def mapping_total(name):
                mappings = [p["target_mapping"] for p in phase[name]["processes"]
                            if p["target_mapping"]["available"]]
                values = [mapping.get("pss_kib") for mapping in mappings]
                return sum(values) if values and all(value is not None for value in values) else None

            ready_cpu = phase["children_ready"]["cgroup"].get("cpu_stat_usec", {}).get("usage")
            written_cpu = phase["children_written"]["cgroup"].get("cpu_stat_usec", {}).get("usage")
            cleanup_cpu = phase["after_cleanup"]["cgroup"].get("cpu_stat_usec", {}).get("usage")
            result.append({"run_id": key[0], "size_mib": key[1], "branches": key[2],
                           "write_pages": key[3], "pattern": key[4], "mode": mode, "pair_id": key[5],
                           "duration_ns": row["duration_ns"],
                           "branch_write_duration_ns": sum(
                               branch["write_duration_ns"] for branch in row["worker"]["branches"]),
                           "phase_boundary_intervals_ns": intervals,
                           "ready_current_bytes": phase["children_ready"]["cgroup"].get("memory_current_bytes"),
                           "written_current_bytes": phase["children_written"]["cgroup"].get("memory_current_bytes"),
                           "reaped_current_bytes": phase["children_reaped"]["cgroup"].get("memory_current_bytes"),
                           "cleanup_current_bytes": phase["after_cleanup"]["cgroup"].get("memory_current_bytes"),
                           "family_pss_written_kib": phase["children_written"].get("family_pss_kib"),
                           "target_mapping_pss_ready_kib": mapping_total("children_ready"),
                           "target_mapping_pss_written_kib": mapping_total("children_written"),
                           "scope_memory_peak_bytes": row["outer"].get("memory_peak_bytes"),
                           "ideal_target_bytes": target_model,
                           "cgroup_minus_ideal_target_bytes": current - target_model if current is not None else None,
                           "target_private_dirty_growth_kib": sum(written_maps) - sum(ready_maps),
                           "anon_bytes_written": phase["children_written"]["cgroup"].get("memory_stat", {}).get("anon_bytes"),
                           "file_bytes_written": phase["children_written"]["cgroup"].get("memory_stat", {}).get("file_bytes"),
                           "kernel_bytes_written": phase["children_written"]["cgroup"].get("memory_stat", {}).get("kernel_bytes"),
                           "pagetables_bytes_written": phase["children_written"]["cgroup"].get("memory_stat", {}).get("pagetables_bytes"),
                           "swap_current_bytes_written": phase["children_written"]["cgroup"].get("memory_swap_current_bytes"),
                           "cpu_usage_usec_written": phase["children_written"]["cgroup"].get("cpu_stat_usec", {}).get("usage"),
                           "cpu_usage_usec_ready_to_written": written_cpu - ready_cpu
                           if ready_cpu is not None and written_cpu is not None else None,
                           "cpu_usage_usec_total": cleanup_cpu -
                           phase["before_allocation"]["cgroup"].get("cpu_stat_usec", {}).get("usage")
                           if cleanup_cpu is not None and phase["before_allocation"]["cgroup"].get("cpu_stat_usec", {}).get("usage") is not None else None,
                           "events_written": phase["children_written"]["cgroup"].get("memory_events")})
    return {"pairs": pairs, "observations": result}


def render_svg(path, title, xlabel, ylabel, points):
    if not points:
        return
    width, height, left, top, plot_w, plot_h = 760, 420, 82, 52, 620, 300
    series = {key: values for key, values in points.items() if values} \
        if isinstance(points, dict) else {"observations": points}
    if not series:
        return
    xs = [float(x) for values in series.values() for x, _ in values]
    ys = [float(y) for values in series.values() for _, y in values]
    xmin, xmax = min(xs), max(xs)
    ymin, ymax = min(ys), max(ys)
    if xmin == xmax: xmax = xmin + 1
    if ymin == ymax: ymax = ymin + 1
    colors = ("#1463a5", "#c4512b", "#35844d", "#8b55a5")
    lines = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">',
             '<rect width="100%" height="100%" fill="white"/>',
             f'<text x="{width/2}" y="28" text-anchor="middle" font-size="18">{title}</text>',
             f'<text x="{left+plot_w/2}" y="400" text-anchor="middle">{xlabel}</text>',
             f'<text x="20" y="{top+plot_h/2}" transform="rotate(-90 20 {top+plot_h/2})" text-anchor="middle">{ylabel}</text>',
             f'<path d="M {left} {top} V {top+plot_h} H {left+plot_w}" fill="none" stroke="#333"/>']
    for index, (label, values) in enumerate(series.items()):
        color = colors[index % len(colors)]
        for x_value, y_value in values:
            x = left + (float(x_value)-xmin)/(xmax-xmin)*plot_w
            y = top+plot_h-(float(y_value)-ymin)/(ymax-ymin)*plot_h
            lines.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="{color}"/>')
        if len(series) > 1:
            y_legend = top + 18 + 18 * index
            lines.append(f'<circle cx="{left+plot_w-105}" cy="{y_legend}" r="4" fill="{color}"/>')
            lines.append(f'<text x="{left+plot_w-94}" y="{y_legend+4}" font-size="12">{label}</text>')
    lines.append("</svg>")
    path.write_text("\n".join(lines) + "\n")


def analyze(paths, out_dir):
    rows = []
    run_ids, run_revisions, scopes = [], [], set()
    preflight_failures = []
    for path in paths:
        records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        if records and records[0].get("kind") == "preflight":
            preflight_failures.append({"source": str(path), "record": records[0]})
            continue
        if not records or records[0].get("kind") != "metadata":
            raise ValueError(f"missing M3.5 metadata in {path}")
        metadata = records[0]
        terminal = records[-1] if records[-1].get("kind") == "qualification" else None
        pilot_records = records[1:-1] if terminal else records[1:]
        page_size = metadata["page_size"]
        expected_plan = metadata["plan"]
        if expected_plan != plan(page_size):
            raise ValueError("recorded M3.5 plan differs from the bounded runner plan")
        run_id = metadata.get("run_id")
        if not run_id or run_id in run_ids:
            raise ValueError("missing or duplicate M3.5 run identity")
        run_ids.append(run_id)
        run_revisions.append({"run_id": run_id, "head": metadata.get("head"),
                              "sha256": metadata.get("sha256"),
                              "page_size": page_size, "scope_count": len(pilot_records)})
        if len(pilot_records) > len(expected_plan):
            raise ValueError("raw log has more rows than the recorded plan")
        failed_seen = False
        for index, row in enumerate(pilot_records):
            expected = expected_plan[index]
            keys = ("index", "pair_id", "cell", "rep", "mode", "size_mib", "branches",
                    "percent", "write_pages", "write_ops", "pattern", "seed",
                    "access_order_sha256_by_branch")
            if row.get("kind") != "pilot" or any(row.get(key) != expected.get(key) for key in keys):
                raise ValueError(f"raw row {index} does not match its recorded plan")
            if failed_seen and row.get("valid"):
                raise ValueError("raw log contains a successful scope after its first failure")
            row["run_id"] = run_id
            if row.get("scope"):
                if row["scope"] in scopes: raise ValueError("duplicate owned scope in raw evidence")
                scopes.add(row["scope"])
            preflight = row.get("preflight", {})
            psi = preflight.get("pressure_full_avg10", {})
            if row.get("valid") and (preflight.get("available_bytes", 0) < MIN_AVAILABLE or \
                    max(psi.values(), default=2.0) > FULL_PSI_MAX or \
                    preflight.get("target_free_bytes", 0) < MIN_TARGET_FREE):
                raise ValueError(f"raw row {index} fails its recorded preflight")
            if row.get("valid"):
                state = row.get("scope_state", {})
                if state.get("ControlGroup", "") or state.get("ActiveState") not in ("inactive", "dead"):
                    raise ValueError(f"raw row {index} lacks complete scope cleanup")
                worker, phases = validate_outer(row["outer"], row, page_size)
                row["worker"], row["phases"] = worker, phases
            else:
                failed_seen = True
            rows.append(row)
        if terminal and (not terminal.get("valid") or not terminal.get("stop_on_first_failure") or
                         terminal.get("run_id") != run_id or
                         terminal.get("total_scopes") != len(expected_plan) or
                         terminal.get("scopes") != len(pilot_records) or failed_seen or
                         len(pilot_records) != len(expected_plan)):
            raise ValueError("qualification marker does not prove a complete successful plan")
        present_pairs = {row["pair_id"] for row in pilot_records}
        templates_by_pair = {template["pair_id"]: template for template in expected_plan}
        for pair_id in set(templates_by_pair) - present_pairs:
            template = templates_by_pair[pair_id]
            rows.append({"kind": "unattempted", "run_id": run_id,
                         "pair_id": pair_id, "cell": template["cell"],
                         "mode": "prefork", "valid": False, "unattempted": True})
    summary = summarize(rows)
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "m35-summary.csv"
    if summary["observations"]:
        with csv_path.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(summary["observations"][0]))
            writer.writeheader()
            writer.writerows(summary["observations"])
        prefork_all = [r for r in summary["observations"] if r["mode"] == "prefork" and
                       r["written_current_bytes"] is not None]
        prefork = [r for r in prefork_all if r["size_mib"] == 16 and
                   r["branches"] == 2 and r["pattern"] == "scattered"]
        divergence = {mode: [(r["write_pages"], r["written_current_bytes"])
                             for r in summary["observations"] if r["mode"] == mode and
                             r["written_current_bytes"] is not None and r["size_mib"] == 16 and
                             r["branches"] == 2 and r["pattern"] == "scattered"]
                      for mode in ("prefork", "independent")}
        render_svg(out_dir / "m35-divergence-memory.svg", "16 MiB, two branches; n=5 per cell",
                   "Distinct modified pages per branch", "cgroup memory.current (bytes)", divergence)
        render_svg(out_dir / "m35-size-memory.svg", "Prefork memory by initialized size",
                   "Initialized mapping size (MiB)", "cgroup memory.current (bytes)",
                   {mode: [(r["size_mib"], r["written_current_bytes"])
                           for r in summary["observations"] if r["mode"] == mode and
                           r["written_current_bytes"] is not None and r["branches"] == 2 and
                           r["write_pages"] > 0 and r["pattern"] == "scattered"]
                    for mode in ("prefork", "independent")})
        render_svg(out_dir / "m35-private-dirty.svg", "Target private dirty growth",
                   "Distinct modified pages per branch", "Private_Dirty growth (KiB)",
                   [(r["write_pages"], r["target_private_dirty_growth_kib"])
                    for r in prefork])
        render_svg(out_dir / "m35-fanout-memory.svg", "Fanout at 16 MiB and 25%; n=5 per cell",
                   "Child branches", "cgroup memory.current (bytes)",
                   {mode: [(r["branches"], r["written_current_bytes"])
                           for r in summary["observations"] if r["mode"] == mode and
                           r["written_current_bytes"] is not None and r["size_mib"] == 16 and
                           r["write_pages"] == 1024 and r["pattern"] == "scattered"]
                    for mode in ("prefork", "independent")})
        model_points = [(r["ideal_target_bytes"], r["written_current_bytes"])
                        for r in summary["observations"] if r["written_current_bytes"] is not None]
        render_svg(out_dir / "m35-model-vs-cgroup.svg", "Ideal target data vs cgroup charge",
                   "Ideal target data accounting (bytes)", "Observed memory.current (bytes)",
                   model_points)
    pair_report = {**summary["pairs"], "valid_scopes": sum(r.get("kind") == "pilot" and bool(r.get("valid")) for r in rows),
                   "invalid_scopes": sum(r.get("kind") == "pilot" and not bool(r.get("valid")) for r in rows),
                   "unattempted_pairs": sum(bool(r.get("unattempted")) for r in rows),
                   "preflight_failures": preflight_failures,
                   "run_ids": run_ids, "run_revisions": run_revisions,
                   "source_files": [str(path) for path in paths]}
    if summary["pairs"]["duration_difference_ns"]:
        render_svg(out_dir / "m35-paired-latency.svg", "Paired end-to-end duration difference",
                   "Valid pair index", "Independent minus prefork duration (ns)",
                   list(enumerate(summary["pairs"]["duration_difference_ns"], 1)))
    (out_dir / "m35-pair-summary.json").write_text(json.dumps(pair_report, indent=2) + "\n")
    return summary


def scope_state(scope):
    return m34.scope_state(scope)


def host_environment(headroom):
    cpu_topology = {}
    for key in ("physical_package_id", "core_id", "thread_siblings_list"):
        cpu_topology[key] = {}
        for cpu in CPU_SET:
            path = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/{key}")
            cpu_topology[key][str(cpu)] = path.read_text().strip() if path.is_file() else None
    governors = {}
    for cpu in CPU_SET:
        path = Path(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor")
        governors[str(cpu)] = path.read_text().strip() if path.is_file() else None
    scheduler = {}
    for name in ("SCHED_OTHER", "SCHED_FIFO", "SCHED_RR", "SCHED_BATCH", "SCHED_IDLE"):
        if hasattr(os, name): scheduler[name] = getattr(os, name)
    scheduler_name = next((name for name, value in scheduler.items()
                           if value == os.sched_getscheduler(0)), "other")
    tool_versions = {}
    for name, command in (("gcc", ["gcc", "--version"]), ("rustc", ["rustc", "--version"]),
                          ("cargo", ["cargo", "--version"])):
        result = subprocess.run(command, capture_output=True, text=True, timeout=3)
        tool_versions[name] = result.stdout.splitlines()[0] if result.returncode == 0 else None
    vm_settings = {}
    for name in ("overcommit_memory", "overcommit_ratio", "overcommit_kbytes", "swappiness"):
        path = Path("/proc/sys/vm") / name
        vm_settings[name] = path.read_text().strip() if path.is_file() else None
    return {"headroom": headroom, "cpu_model": headroom.get("cpu_model"),
            "cpu_topology": cpu_topology, "governor": governors,
            "scheduler_policy": scheduler_name, "swap_lines": Path("/proc/swaps").read_text().splitlines(),
            "anonymous_memory_settings": vm_settings,
            "compiler_versions": tool_versions,
            "disk_free_bytes": shutil.disk_usage(ROOT / "target").free,
            "cpu_affinity": sorted(os.sched_getaffinity(0)),
            "page_size": os.sysconf("SC_PAGESIZE"), "kernel": platform.release()}


def run_scope(row, scope, page_size, runner_timeout=RUNNER_SECONDS):
    before = scope_state(scope)
    if before.get("LoadState") != "not-found":
        raise RuntimeError(f"fresh scope name already exists: {before}")
    command = outer_command(row, scope)
    row["scope"] = scope
    row["command"] = command
    started = time.monotonic_ns()
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=runner_timeout)
        row["exit"] = result.returncode
        row["stdout"] = result.stdout.strip()
        row["stderr"] = result.stderr
        row["scope_started"] = f"Running as unit: {scope}" in (result.stderr + result.stdout)
    except subprocess.TimeoutExpired as error:
        row["exit"] = 124
        row["stdout"] = error.stdout.decode(errors="replace") if isinstance(error.stdout, bytes) else (error.stdout or "")
        row["stderr"] = error.stderr.decode(errors="replace") if isinstance(error.stderr, bytes) else (error.stderr or "")
        row["scope_started"] = f"Running as unit: {scope}" in (row["stderr"] + row["stdout"])
        row["error"] = "runner watchdog expired"
    except KeyboardInterrupt:
        row["exit"] = 130
        row["scope_started"] = False
        row["error"] = "runner interrupted; checking exact owned scope"
        try:
            state = scope_state(scope)
            row["interrupted_scope_state"] = state
            if state.get("ControlGroup") or state.get("ActiveState") not in ("inactive", "dead", "failed", "None"):
                subprocess.run(["/usr/bin/systemctl", "--user", "stop", scope],
                               capture_output=True, text=True, timeout=5)
            row["cleanup_scope_state"] = scope_state(scope)
        finally:
            raise RuntimeError("runner interrupted; exact owned scope cleanup was checked")
    row["duration_ns"] = time.monotonic_ns() - started
    row["scope_state"] = scope_state(scope)
    if not row["scope_started"]:
        raise RuntimeError("systemd-run did not confirm the exact owned scope")
    if row["scope_state"].get("ControlGroup", "") or row["scope_state"].get("ActiveState") not in ("inactive", "dead", "failed"):
        subprocess.run(["/usr/bin/systemctl", "--user", "stop", scope], capture_output=True,
                       text=True, timeout=5)
        row["cleanup_scope_state"] = scope_state(scope)
        raise RuntimeError(f"owned scope cleanup incomplete: {row['scope_state']}")
    if row["exit"] != 0:
        raise RuntimeError(f"scope command failed with exit {row['exit']}: {row['stderr'][:512]}")
    outer = json.loads(row["stdout"])
    row["outer"] = outer
    worker, phases = validate_outer(outer, row, page_size)
    row["worker"] = worker
    row["phases"] = phases
    row["valid"] = True


def record(stream, row):
    stream.write(json.dumps(row, separators=(",", ":")) + "\n")
    stream.flush()
    os.fsync(stream.fileno())
    print(json.dumps(row, separators=(",", ":")), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", action="store_true")
    parser.add_argument("--live-approved", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--forkbudget-sha")
    parser.add_argument("--worker-sha")
    parser.add_argument("--analyze", nargs="+", type=Path)
    parser.add_argument("--analysis-dir", type=Path, default=ROOT / "evidence/m35-analysis")
    args = parser.parse_args()
    if args.analyze:
        summary = analyze(args.analyze, args.analysis_dir)
        print(json.dumps(summary["pairs"], indent=2))
        return 0
    page_size = os.sysconf("SC_PAGESIZE")
    if args.plan:
        print(json.dumps({"page_size": page_size, "cells": selected_cells(page_size),
                          "scopes": len(plan(page_size)), "pairs": len(plan(page_size)) // 2,
                          "repetitions": REPETITIONS, "envelope": envelope(page_size),
                          "limits": {"cpu": CPU_MAX, "memory_bytes": MEMORY_MAX,
                                     "swap_bytes": 0, "pids": PIDS_MAX,
                                     "cpus": CPU_SET},
                          "preflight": {"MemAvailable_min": MIN_AVAILABLE,
                                        "full_psi_avg10_max": FULL_PSI_MAX,
                                        "target_free_min": MIN_TARGET_FREE},
                          "watchdogs_seconds": {"scope": OUTER_SECONDS, "runner": RUNNER_SECONDS,
                                                 "whole_plan": WHOLE_SECONDS}}, indent=2))
        return 0
    if not args.live_approved or os.environ.get("FORKBUDGET_M35_APPROVED") != "1":
        parser.error("exact M3.5 host plan approval and marker are required")
    if args.output is None or args.forkbudget_sha is None or args.worker_sha is None:
        parser.error("live run requires fresh JSONL path and both approved binary hashes")
    if not args.output.is_absolute(): args.output = ROOT / args.output
    if args.output.exists(): parser.error("output exists; choose a fresh evidence path")
    if not FORKBUDGET.is_file() or not WORKER.is_file() or sha(FORKBUDGET) != args.forkbudget_sha or sha(WORKER) != args.worker_sha:
        parser.error("binary missing or SHA-256 differs from approved identities")
    if not envelope(page_size)["fits"]:
        parser.error("conservative workload envelope exceeds the approved cgroup memory limit")
    deadline = time.monotonic() + WHOLE_SECONDS
    args.output.parent.mkdir(parents=True, exist_ok=True)
    try:
        headroom = m34.preflight()
    except BaseException as error:
        with args.output.open("x") as stream:
            record(stream, {"kind": "preflight", "scope_started": False, "valid": False,
                            "error": repr(error), "pressure_full_avg10": m34.full_psi()})
        raise
    if not {"memory", "pids"} <= set(headroom["visible_controllers"]):
        with args.output.open("x") as stream:
            record(stream, {"kind": "preflight", "scope_started": False, "valid": False,
                            "error": "memory or pids controller unavailable", "headroom": headroom})
        raise RuntimeError("preflight stop: memory or pids controller unavailable")
    metadata = {"kind": "metadata", "run_id": f"m35-{time.time_ns()}",
                "head": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                "kernel": platform.release(), "machine": platform.machine(), "page_size": page_size,
                "python": platform.python_version(),
                "plan": plan(page_size), "envelope": envelope(page_size), "headroom": headroom,
                "environment": host_environment(headroom),
                "limits": {"cpu_max": CPU_MAX, "memory_max": MEMORY_MAX, "swap_max": 0,
                           "pids_max": PIDS_MAX, "cpus": CPU_SET},
                "watchdogs_seconds": {"worker_ipc": 10, "scope": OUTER_SECONDS,
                                      "runner": RUNNER_SECONDS, "whole_plan": WHOLE_SECONDS},
                "sha256": {"forkbudget": sha(FORKBUDGET), "worker": sha(WORKER),
                           "source": sha(ROOT / "workloads/prefork.c"), "runner": sha(Path(__file__)),
                           "m34_helpers": sha(ROOT / "benchmarks/m34.py")}}
    with args.output.open("x") as stream:
        record(stream, metadata)
        completed = []
        by_pair = {}
        for row in plan(page_size):
            row.update({"kind": "pilot", "page_size": page_size, "valid": False})
            try:
                row["preflight"] = m34.preflight()
            except BaseException as error:
                row["error"] = repr(error)
                record(stream, row)
                raise
            if time.monotonic() >= deadline:
                row["error"] = "whole-plan watchdog expired before scope"
                record(stream, row)
                raise RuntimeError(row["error"])
            if row["preflight"]["available_bytes"] < MIN_AVAILABLE or \
                    max(row["preflight"]["pressure_full_avg10"].values()) > FULL_PSI_MAX or \
                    row["preflight"]["target_free_bytes"] < MIN_TARGET_FREE:
                row["error"] = "fresh preflight threshold stop"
                record(stream, row)
                raise RuntimeError(row["error"])
            row["scope"] = f"forkbudget-m35-{time.time_ns()}.scope"
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError("whole-plan watchdog expired before scope")
                run_scope(row, row["scope"], page_size, min(RUNNER_SECONDS, remaining))
            except BaseException as error:
                row["valid"] = False
                row["error"] = repr(error)
                record(stream, row)
                raise
            completed.append(row)
            by_pair.setdefault(row["pair_id"], []).append(row)
            if len(by_pair[row["pair_id"]]) == 2 and \
                    paired_summary(by_pair[row["pair_id"]])["valid_pairs"] != 1:
                row["pair_error"] = "matched prefork and independent branch results differ"
                record(stream, row)
                raise RuntimeError(row["pair_error"])
            record(stream, row)
        pair_result = paired_summary(completed)
        if pair_result["valid_pairs"] != len(plan(page_size)) // 2 or pair_result["excluded_pairs"] != 0:
            raise RuntimeError("complete plan did not produce every valid matched pair")
        record(stream, {"kind": "qualification", "valid": True,
                        "stop_on_first_failure": True, "run_id": metadata["run_id"],
                        "total_scopes": len(plan(page_size)), "scopes": len(plan(page_size)),
                        "valid_scopes": len(plan(page_size)),
                        "valid_pairs": pair_result["valid_pairs"], "excluded_pairs": 0})
    print("PASS: M3.5 plan completed with all planned rows valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
