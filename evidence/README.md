# ForkBudget v0.1.0 evaluation

## Design and test boundary

The supervisor owns the direct child, its process group and, for constrained
execution, the dedicated cgroup. A trusted helper waits while the supervisor
configures limits and verifies membership. This prevents a workload from
running before attachment. With user/mount isolation, a second check precedes
execution. A single self UID/GID mapping, private propagation, a read-only
fixture root, pivot_root and detachment of the old root limit filesystem
visibility. The writable tmpfs at /work is limited to 8 MiB and 64 inodes.
The profile uses neither a PID nor a network namespace.

The supervisor observes exit before reaping. Keeping the leader unreaped
protects its identity during group cleanup. The optimized path requires exit,
both output streams at EOF and an empty job cgroup. Timeout and cancellation
retain the full cleanup grace. Native groups can lose escaped descendants.
Use controlled workloads with exclusive ownership of the delegated hierarchy.

## Replay from the source root

Verify the files before building with `sha256sum -c SHA256SUMS`. Follow the
[build instructions](../README.md) for the native demo. These commands
recompute archived summaries without a Git checkout, historical executable
or live kernel mutations.

```sh
python3 -B benchmarks/qualify.py summary evidence/m14-results.jsonl
python3 -B benchmarks/m24.py summary --output evidence/m24-results.jsonl
python3 -B benchmarks/m24.py summary --output evidence/m24-host.jsonl
python3 -B benchmarks/m24.py plan
```

The host ran x86-64 CachyOS 7.3.8-1-cachyos, Intel Core i5-11400H
(6 cores, 12 logical CPUs), Rust/Cargo 1.99.0, GCC 16.2.1 and Python
3.14.10. The paired pilot used CPUs 0–1, SCHED_IDLE and powersave governors.
The recorded scheduler and affinity matter when interpreting latency.

| File | Content |
| --- | --- |
| m14-results.jsonl | 442 native benchmark rows including both smoke runs, 260 reliability invocations, 20 resource snapshots and four metadata rows |
| m22-live.jsonl | 12 single-job cases including throttling, bounded OOM, PID rejection and combined limits |
| m23-live.jsonl | Eight isolation and lifecycle cases including timeout, cancellation and descendant cleanup |
| m24-results.jsonl | 66 native cells including warm-ups, direct and supervised runs |
| m24-host.jsonl | 86 delegated scopes including eight lifecycle checks, 23 early cleanups and 50 telemetry reports |
| m25-smoke.jsonl | Three release cases with limits, outcomes, workspace state and cleanup |
| attempts.jsonl | Interrupted attempts, pressure checks, cleanup, and development diagnostics |

For workspace-a, exclude repetition zero. Match baseline and optimized rows
by repetition 1–5. Order alternated. For each pair compute baseline minus
optimized wall time and divide that difference by the paired baseline for
the relative reduction. Take the median of each series. The summary script
reports optimized minus baseline, so the signed changes are negative.
The paired median reduction is 262.820949 ms or 83.388471%. Subtracting
the separate medians gives 261.049200 ms or 83.151686%. The five pairs
describe one minimal job. Telemetry overhead remains inconclusive and
per-job io.stat was unavailable.

## Repeating experiments

The archived results require only the scripts and data. Fresh native cells
require the release build, GCC and the native fixture.

```sh
taskset -c 0,1 gcc -O2 -std=c11 -Wall -Wextra -Werror benchmarks/fixture.c -o target/m14-fixture
```

The native harness supports smoke, reliability and benchmark phases. Use
a fresh output path for each run. M2.4 comparisons additionally require
an independently supplied M2.3 release executable at target/m24-baseline
with the exact SHA-256 recorded in m24-host.jsonl. Historical binaries and
private history are excluded. The M2.5 live smoke checks exact release
and fixture identities. Cross-machine reproducibility remains open.

Live runs require separate authorization, a writable delegated systemd
user scope per case, available cpu, memory and pids controllers and the
qualified namespace profile. The job budget is 0.5 CPU, 64 MiB, zero swap
and 16 tasks. The aggregate budget is one CPU, 256 MiB, zero swap and 32
tasks. Require at least 2 GiB available memory and memory and I/O full PSI
avg10 at or below 1% before each scope. The job deadline is 2 s, fixture
alarm 4 s and external scope watchdog 10 s with 2 s escalation. The M2.4
host plan has a 240 s watchdog and the M2.5 smoke 45 s, both with 3 s
escalation. Stop on failure and verify owned cleanup.

## Negative results and provenance

The initial development environment lacked rustfmt and Clippy. A read-only
cgroup mount blocked direct delegation checks until an unprivileged host
probe established the owned lifecycle. M1.4 initially sampled zombies as
zero RSS. The corrected sampler excludes them and leaves missing samples
null. The reliability trials include expected failures, timeouts and
cancellations. M2.2 observed one bounded OOM kill and nine rejected forks.
The first pressure stop predates structured logging, so its exact reading
is unknown. M2.3 recorded Mount and RootBind EINVAL before release, then an
exec-error validator mismatch at exit 127 with errno 2. The corrected
validator accepted the recorded case. Pressure stops and a timed-out poll
are retained. The M2.5 clean test initially lacked a fixture and the demo
used a wrong batch field. Both were corrected before qualification.

[PROVENANCE.json](PROVENANCE.json) identifies the private source revision,
original evidence digests, recorded artifact identities and counts of dirty
entries in historical metadata. The original logs remain private. The five
same-named datasets retain row order, measurements, workload inputs,
outcomes, counters and checksums. The smoke rows come from m25.txt.
Attempts are extracted from m22.txt, m23.txt and m24.txt with development
failure counts from milestone logs. Diagnostic counts include repeated
transcripts. Textual summaries and extracted records are distinct from
the original raw logs.

The export drops timestamps, raw commands, output payloads, private paths
and encoded paths, account and process identifiers, scope names, dirty
file lists and free-form diagnostics. It retains setup phases, errno values,
outcome codes and pressure readings where recorded. JSON is reserialized.
The test scope in test_isolate.py uses a synthetic number. The native
harness records null Git metadata when a checkout is absent. The runtime,
Cargo inputs, fixtures and statistical calculations are unchanged. The
root SHA256SUMS covers all exported files except itself.
