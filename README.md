# ForkBudget v0.1.0

**Release qualification passed on CachyOS.** The three-scope release smoke
verified the combined workload, two isolated workspaces and complete cleanup.

ForkBudget is a Linux-native execution runtime that supervises controlled
workloads, enforces resource budgets and provides bounded resource telemetry.
It addresses a practical problem for build and
test tools. A command can exit while descendants still hold pipes or consume
resources. ForkBudget supervises the process group and, for a single constrained
job, verifies kernel limits before releasing the workload.

| Mode | Contract |
| --- | --- |
| `run` | Literal arguments, one process group, separate stdout and stderr, timeout and cancellation |
| `batch` | Validated FIFO input, 1–4 concurrent native groups, up to 32 jobs, independent outcomes |
| `constrained` | One job with cgroup v2 CPU, memory, swap and task controls |
| `constrained --isolation user-mount` | One static fixture with a private root and bounded writable workspace |
| `constrained --telemetry` | Optional final counters, periodic samples and owned-leader memory diagnostics |

```mermaid
flowchart LR
    CLI[CLI and input validation] --> N[Native single or FIFO batch]
    CLI --> S[Constrained single job]
    N --> G[Owned process group]
    S --> C[Configure and verify cgroup v2]
    C --> H[Attach trusted helper]
    H --> I[Optional private user and mount view]
    I --> G
    G --> E[Exec and drain output]
    E --> T[Observe exit and optional telemetry]
    T --> R[Final group signal then reap]
    R --> D[Verify owned cleanup and report]
```

## Build and try it

The tested environment is x86-64 CachyOS, kernel 7.3.8-1-cachyos, Rust and
Cargo 1.99.0. The sole dependency is pinned `libc` 0.2.190. Offline builds
require the crate in Cargo's cache. The tests and demo use Python 3.14,
GNU timeout, taskset and standard Linux utilities. Use two permitted CPUs
in place of 0 and 1 if your affinity differs. Run from the project root.
The release binary in `target/release` is ready to run directly.

```sh
export CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true
taskset -c 0,1 cargo build --release --offline --locked
./target/release/forkbudget --version
./target/release/forkbudget capabilities
./target/release/forkbudget run -- /usr/bin/printf '%s\n' 'hello world' '$HOME' '*'
taskset -c 0,1 python3 -B benchmarks/m25.py
```

The demo executes native jobs and labels the replay of recorded host results.
For a 60–90 second walkthrough, explain the capability report and literal
arguments, compare the two batch outputs, then inspect the limit readbacks,
alpha and beta workspace state, telemetry and final task counts. The final
line gives the paired latency result. The commands themselves take less time.
For the live version, build the two fixtures with GCC and static libc support,
then review the [host requirements and evaluation guide](evidence/README.md).

```sh
taskset -c 0,1 gcc -O2 -std=c11 -Wall -Wextra -Werror tests/support/resources.c -o target/m22-resources
taskset -c 0,1 gcc -O2 -static -std=c11 -Wall -Wextra -Werror tests/support/isolation.c -o target/m23-fixture
```

For a batch, each manifest record contains decimal argc followed by NUL, then
argc NUL-terminated arguments including the executable. The entire manifest
is checked before starting a child. The file limit is 128 KiB, with at most
64 arguments per job and 16 KiB per argument. Output is JSON with per-job
stdout and stderr encoded as hex. The demo builds a temporary two-job manifest.

## Constrained jobs

Use a fresh delegated systemd user scope with only the supervisor in its
root, available cpu, memory and pids controllers, and empty subtree control.
Keep the watchdog outside the scope. The `capabilities` command reports
visibility and current access. Actual delegation requires a successful run.

The following are argument examples for an approved host experiment. Replace
the scope with the actual dedicated unit name. The isolation example also
requires an absolute private parent directory owned by the caller and a
static executable of at most 1 MiB.

```text
FORKBUDGET_LIMITS_LIVE=1 forkbudget constrained --scope forkbudget-m22-<timestamp>.scope --cpu-max 50000/100000 --memory-max 67108864 --pids-max 16 -- /usr/bin/true

FORKBUDGET_LIMITS_LIVE=1 FORKBUDGET_ISOLATION_LIVE=1 forkbudget constrained --scope forkbudget-m23-<timestamp>.scope --cpu-max 50000/100000 --memory-max 67108864 --pids-max 16 --telemetry 100 --isolation user-mount --workspace-root ABS_PRIVATE_DIR --fixture ABS_STATIC_FILE --input alpha -- /fixture workspace-a ABS_CONTROLLED_PEER
```

The supervisor applies the limits, verifies membership and releases a trusted
helper. Isolation adds a second barrier for namespace verification. The helper
maps one UID and GID, makes propagation private, switches to the read-only
root and provides an 8 MiB, 64-inode tmpfs at `/work`. The root contains the
fixture and input. Only bounded output survives cleanup.

The JSON report includes configuration readbacks, counter deltas, execution
outcome and cleanup. CPU time and PSI stall totals use microseconds. Memory
charges use bytes and procfs memory uses KiB. `--telemetry final` captures
memory.stat and pressure snapshots. Choose `50`, `100`, `250` or `proc100` for
up to 40 samples. The last mode adds the direct leader's smaps_rollup.
The sampled peak can miss short spikes. The kernel peak covers the job.
Optional interfaces may be absent, including io.stat in the qualified scope.

## Checks and performance

```sh
taskset -c 0,1 cargo fmt --check
taskset -c 0,1 cargo clippy --offline --locked --all-targets -- -D warnings
taskset -c 0,1 cargo build --offline --locked
taskset -c 0,1 cargo test --offline --locked -- --test-threads=2
taskset -c 0,1 cargo tree --offline --locked
python3 -B -m unittest discover -s benchmarks -p 'test_*.py'
python3 -B -m unittest discover -s tests/support -p test_isolate.py
python3 -B benchmarks/m24.py summary --output evidence/m24-host.jsonl
```

The M2.4 pilot alternated release order on CPUs 0–1 under SCHED_IDLE. Across
five measured pairs of minimal constrained jobs, median wall time fell from
313.94 ms (M2.3) to 52.89 ms (M2.4). The median paired reduction was 262.82 ms
in absolute terms and 83.4% in relative terms. Comparing the two medians
directly gives 83.15%. These results apply to this workload on one host.
The optimized path
requires observed exit, both streams drained and an empty job cgroup before
the final signal and reap. Timeout, cancellation and native jobs retain the
full 250 ms cleanup grace. Telemetry overhead remains inconclusive. Per-job
`io.stat` was unavailable. Same-machine byte-identical release builds leave
independent cross-machine reproducibility unverified.

## Scope and research

Use trusted workloads. Native execution permits escaped process groups.
Constrained execution is single-job and assumes exclusive cgroup ownership.
PID and network namespaces, recovery after supervisor SIGKILL and hostile-code
containment are outside the supported profile. The runtime retains 64 KiB
per output stream and enforces a two-second job deadline with bounded drainage.

Copy-on-write branching and predictive admission are planned research beyond
v0.1. The next research step is a controlled copy-on-write worker. Later experiments
will ask whether estimates of incremental private memory growth improve
admission and scheduling for related branches under fixed budgets.
See the [design, reproduction guide and qualification evidence](evidence/README.md).

[MIT license](LICENSE) · [Third-party notice](NOTICE)
