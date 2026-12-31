# ForkBudget v0.2.0 release guide

ForkBudget supervises trusted Linux workloads with bounded output, FIFO
concurrency, optional cgroup v2 limits, user/mount isolation and immutable
workspace branches. The MIT license and pinned libc 0.2.190 attribution
remain in LICENSE and NOTICE. Rust/Cargo 1.99, installed GCC, Python and
standard Linux utilities are required for the complete test suite. No
package download or host configuration change is part of qualification.

## Architecture and supported boundaries

```mermaid
flowchart TD
    CLI[One Rust CLI] --> SUP[Native process-group supervisor]
    CLI --> CG[Explicit opt-in cgroup limits and readback]
    CG --> HELP[Attach trusted helper before release]
    HELP --> NS[Optional user and mount namespaces]
    NS --> EXEC[Execute fixture in owned workspace]
    SUP --> FIN[Drain output, signal, reap and verify cleanup]
    EXEC --> FIN
    FIN --> TEL[Bounded reports and optional telemetry]
    BASE[Immutable verified base] --> COPY[Independent full copy]
    BASE --> LOWER[Read-only OverlayFS lower]
    UPPER[Private writable upper] --> MERGE[OverlayFS merged view]
    LOWER --> MERGE
    COPY --> EXEC
    MERGE --> EXEC
    FIN -->|clean success only| PUB[Atomic workspace publication]
    PUB --> BRANCH[Committed branch version]
    BRANCH --> CP[Verified versioned checkpoint]
    CP -->|validated atomic restore| BRANCH
    CG --> CW[Controlled single-threaded C experiment]
    CW --> INIT[Initialize anonymous private mapping]
    INIT --> FORK[Fork fixed child fanout without exec]
    FORK --> MEM[Shared physical pages until child writes]
    MEM --> FIN
```

Filesystem branching controls file trees. The controlled C experiment
shares initialized process-memory pages inside an owned job. ForkBudget
does not clone arbitrary running programs. PID/network namespaces, hostile
workloads, supervisor-SIGKILL recovery and production readiness are outside
the supported contract. Native mode cannot contain escaped process groups.

| Capability | Qualification basis | Limit |
| --- | --- | --- |
| Native supervision and FIFO batch | ordinary process/pipe/timeout/cancellation regressions | 1–4 native jobs; trusted workloads |
| Cgroup limits and telemetry | approved kernel runs, v0.2.0 smoke and readback/report tests | one constrained job, owned subtree, explicit opt-in |
| User/mount isolation | prior approved namespace runs plus boundary regressions | no PID/network isolation claim |
| Immutable bases and full copies | qualified full-copy observations plus ownership tests | finite tree/count/storage bounds |
| OverlayFS and publication/rollback | 28 audited historical scopes and matched pairs | explicit backend opt-in; whole-file copy-up |
| Checkpoints, restore and recovery | 75 historical fixture cells plus deterministic failure tests | file-operation failure model, not complete crash durability |
| Controlled memory sharing/divergence | 15 prefork scopes and 100 characterization scopes | fixed C workloads, not arbitrary process cloning |

The approved four-scope v0.2.0 release smoke passed: combined resource work,
OverlayFS edit/publication, full-copy edit/publication, and a read-only
prefork workload. Limits, telemetry, state integrity, checkpoint restores and
complete owned-resource cleanup were verified. The release binary used was
SHA-256 `0f7f52274a5d2eba3e8dbb0b7c64dd859a0109c5a50459571a5f3ae317d9e715`.

The measurements in evidence/release-measurements.json distinguish historical
M3.1-M3.5 characterization from the verified v0.2.0 release smoke. Running the
demo replays saved kernel observations; it does not start new live experiments.
Original private raw logs remain private; projections preserve selected
measurement values, order, seeds and SHA-256 provenance.
The separately qualified QuantLab research application is excluded from this
source snapshot. No finance-specific implementation or private research
evidence is included. Additional live experiments require separate exact approval.

## Build, test and demonstrate

```sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2
cargo build --offline --locked --release
cargo test --offline --locked
python3 -B -m unittest discover -s benchmarks -p 'test_*.py'
python3 -B -m unittest discover -s tests/support -p 'test_*.py'
python3 -B benchmarks/m37.py --demo
```

Cargo's pinned crate must already be cached for an offline build. Tests use
ordinary fixtures and do not activate live cgroups. The export omits one
optional original-private M3.4 replay fixture, so that archival test reports
a skip; generated worker/oracle tests remain active. The default parallel
Rust tests and serialized tests are qualified after fixing test-only
fault-injection ownership. No permanent serial-only test setting is needed.

The demo executes native work and a fresh, temporary workspace example:
import base, create full-copy and OverlayFS branch metadata, update/publish
a full-copy branch, verify a sibling, checkpoint and restore, recover and
remove owned resources. OverlayFS preparation is labeled without claiming
a new mount. Memory-sharing, actual OverlayFS mounts, resource readbacks and
cgroup cleanup are displayed only as clearly labeled historical replay.

## Memory and persistence: learning example

Virtual memory describes addresses; physical pages back resident data. RSS
counts shared pages in each process. PSS apportions them across mappers.
Cgroup charge also includes page tables, kernel/runtime overhead and other
owned-job processes, so neither summed RSS nor PSS equals cgroup charge.
A private memory write can copy one page. OverlayFS can copy up an entire
file: the historical one-byte change to a 256 KiB file created 262144 upper
payload bytes, not one page or one byte. Repeated stores to one already
private memory page differ from stores to many distinct inherited pages.

Predict prefork target data as S+B*D*page_size, versus B*S for independently
initialized children. For a 16 MiB base, two children and 1024 distinct 4 KiB
pages modified per child, predict 24 MiB versus 32 MiB target data. Compare
the replay's PSS/private-dirty and aggregate charge; explain its overhead.
Sharing may reduce memory without improving elapsed time: initialization,
measurement, synchronization, hashing and publication all have costs.

An atomic rename is a visibility point. Durable persistence additionally
depends on file/directory syncs, filesystem/storage semantics and the failure
model. A sync error after rename may leave the new version visible. The
recovery path validates owned committed/staged state; it does not guess that
an ambiguous staging tree should be promoted. Exclusive store ownership,
pinned identity checks and exact owned cleanup protect existing unrelated
resources. Uncertain cleanup can retain owned state for inspection.

Five matched repetitions are small observational samples. Timing differences
can be negative or mixed. No universal speedup, statistical significance,
novelty, financial validity or incremental-memory guarantee is claimed.
Same-machine byte-identical builds do not establish cross-machine reproducibility.

This is the source-only v0.2.0 release. No compiled binary is distributed.
See https://github.com/nhatminh06/forkbudget/releases/tag/v0.2.0 for release
notes. The qualified profile and the limitations above remain part of the
release contract.
