use std::io::{self, Write};
use std::process::ExitCode;

mod batch;
mod cgroup;
mod cgroup_probe;
mod constrained;
mod execution;
mod isolation;
mod limits;
mod linux;
mod telemetry;
mod workspace;

const HELP: &str = "forkbudget — bounded concurrent process supervision (M3.3)

Usage: forkbudget [--help | --version]
       forkbudget run -- PROGRAM [ARGUMENTS...]
       forkbudget batch [--jobs N] [--queue-capacity N] -- MANIFEST
       forkbudget constrained --scope SCOPE --cpu-max QUOTA/PERIOD --memory-max BYTES
           [--memory-high BYTES] --pids-max N [--telemetry final|50|100|250|proc100] -- PROGRAM [ARGUMENTS...]
           [--isolation user-mount --workspace-root ABS_DIR --fixture ABS_STATIC_FILE [--input TEXT]]
           [--store ABS_STORE --branch NAME [--backend full-copy|overlay]] (user-mount only)
       forkbudget workspace import ABS_NEW_STORE ABS_SOURCE
       forkbudget workspace branch ABS_STORE NAME [--backend full-copy|overlay]
       forkbudget workspace update ABS_STORE NAME ABS_SOURCE
       forkbudget workspace inspect ABS_STORE base|NAME
       forkbudget workspace remove ABS_STORE base|NAME
       forkbudget workspace checkpoint ABS_STORE BRANCH CHECKPOINT
       forkbudget workspace inspect-checkpoint ABS_STORE CHECKPOINT
       forkbudget workspace restore ABS_STORE CHECKPOINT BRANCH
       forkbudget workspace remove-checkpoint ABS_STORE CHECKPOINT
       forkbudget workspace recover ABS_STORE
       forkbudget capabilities
       forkbudget cgroup-probe --live --scope forkbudget-m212-<timestamp>.scope

Options:
  --help     Show this help
  --version  Show the package version

Batch defaults: 2 concurrent jobs (1–4), initial FIFO capacity 32 (1–32).
At most 32 jobs; count-framed NUL manifest <= 128 KiB. Batch stdout is JSON.

Constrained: explicit FORKBUDGET_LIMITS_LIVE=1 in a dedicated approved scope.
One job; CPU <= 1 equivalent, memory 16–128 MiB in bytes, pids 1–16; swap disabled.
Constrained stdout is JSON with bounded child bytes encoded as hex.
Isolation additionally requires FORKBUDGET_ISOLATION_LIVE=1 and an approved live plan.
Only /fixture is executable in user-mount; /work is an independent 8 MiB tmpfs.
PID and network namespaces are not provided; controlled workloads only.

Run limits: 2 seconds, 250 ms termination grace, 65536 captured bytes per stream.
SIGINT/SIGTERM cancel the owned group. Escaped descendants are not contained.
Stdin is closed. This is not a hostile-code sandbox.
";

fn main() -> io::Result<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();

    if first.as_deref() == Some(std::ffi::OsStr::new("workspace")) {
        return workspace::store::run(args);
    }

    if first.as_deref() == Some(std::ffi::OsStr::new("constrained")) {
        return constrained::run(args);
    }
    if first.as_deref() == Some(std::ffi::OsStr::new("__limit_start")) {
        return constrained::helper(args);
    }

    if first.as_deref() == Some(std::ffi::OsStr::new("cgroup-probe")) {
        return cgroup_probe::run(args);
    }

    if first.as_deref() == Some(std::ffi::OsStr::new("batch")) {
        return batch::run(args);
    }

    if first.as_deref() == Some(std::ffi::OsStr::new("capabilities")) {
        if args.next().is_some() {
            return Ok(ExitCode::from(2));
        }
        let caps = match cgroup::host() {
            Ok(caps) => caps,
            Err(error) => {
                println!(
                    "capability_inspection=failed\nhierarchy_resolved=unverified\ndelegation_status=unverified\ndelegation_verified=false\nenforcement_qualified=false"
                );
                eprintln!("forkbudget: capability inspection failed: {error}");
                return Ok(ExitCode::from(1));
            }
        };
        println!("hierarchy_resolved=true");
        println!(
            "resolved_hierarchy_path={:?}",
            caps.resolved.as_ref().expect("resolved capability")
        );
        println!("delegation_status={}", caps.delegation_status);
        println!("cgroups_version=2");
        println!(
            "mountpoint={}",
            caps.mount
                .as_ref()
                .map_or("unavailable".into(), |m| format!("{:?}", m.mountpoint))
        );
        println!(
            "mount_read_only={}",
            caps.mount.as_ref().is_some_and(|m| m.read_only)
        );
        println!(
            "current_hierarchy={}",
            caps.current
                .as_ref()
                .map_or("unavailable".into(), |p| format!("{p:?}"))
        );
        println!(
            "controllers_available={}",
            caps.available.iter().cloned().collect::<Vec<_>>().join(",")
        );
        println!(
            "controllers_enabled={}",
            caps.enabled.iter().cloned().collect::<Vec<_>>().join(",")
        );
        println!(
            "cgroup_type={}",
            caps.cgroup_type.as_deref().unwrap_or("unavailable")
        );
        println!("delegation_verified={}", caps.delegated);
        println!("enforcement_qualified=false");
        if let Some(reason) = caps.reason {
            println!("delegation_reason={reason}");
        }
        return Ok(ExitCode::SUCCESS);
    }

    if first.as_deref() == Some(std::ffi::OsStr::new("run")) {
        if args.next().as_deref() == Some(std::ffi::OsStr::new("--"))
            && let Some(program) = args.next()
            && !program.is_empty()
        {
            return execution::run(&program, args);
        }
    } else if args.next().is_none() {
        match first.as_deref() {
            None => {
                io::stdout().write_all(HELP.as_bytes())?;
                return Ok(ExitCode::SUCCESS);
            }
            Some(arg) if arg == "--help" => {
                io::stdout().write_all(HELP.as_bytes())?;
                return Ok(ExitCode::SUCCESS);
            }
            Some(arg) if arg == "--version" => {
                writeln!(io::stdout(), "forkbudget {}", env!("CARGO_PKG_VERSION"))?;
                return Ok(ExitCode::SUCCESS);
            }
            _ => {}
        }
    }

    writeln!(
        io::stderr(),
        "forkbudget: expected --help, --version, run or batch; see --help"
    )?;
    Ok(ExitCode::from(2))
}
