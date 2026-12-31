//! Explicit single-job enforcement. No live writes from ordinary cargo tests.
use crate::{
    cgroup::{self, OwnedChild, OwnedRoot},
    execution::{Execution, Report},
    limits::{Counters, Limits},
    linux::{self, Directory, Signals},
};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::{ffi::OsStrExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::workspace::store::{Branch, branch_id};

struct IsolationOptions {
    selection: Option<(PathBuf, String)>,
    parent: PathBuf,
    fixture: PathBuf,
    input: Vec<u8>,
}
struct Options {
    overlay: bool,
    branch: Option<Branch>,
    scope: String,
    limits: Limits,
    argv: Vec<OsString>,
    isolation: Option<IsolationOptions>,
    workspace: Option<crate::workspace::Workspace>,
    telemetry: Option<crate::telemetry::Mode>,
}
fn error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn parse(args: impl Iterator<Item = OsString>) -> io::Result<Options> {
    let mut args = args;
    let mut values = BTreeMap::new();
    let argv;
    loop {
        let option = args
            .next()
            .ok_or_else(|| error("missing configuration or -- PROGRAM"))?;
        if option == "--" {
            argv = args.collect::<Vec<_>>();
            break;
        }
        let option = option
            .into_string()
            .map_err(|_| error("non-text configuration option"))?;
        if ![
            "--scope",
            "--cpu-max",
            "--memory-max",
            "--memory-high",
            "--pids-max",
            "--isolation",
            "--workspace-root",
            "--fixture",
            "--input",
            "--store",
            "--branch",
            "--backend",
            "--telemetry",
        ]
        .contains(&option.as_str())
        {
            return Err(error("unknown configuration option"));
        }
        let value = args
            .next()
            .and_then(|s| s.into_string().ok())
            .ok_or_else(|| error("configuration value missing/non-text"))?;
        if values.insert(option, value).is_some() {
            return Err(error("duplicate configuration option"));
        }
    }
    if argv.is_empty()
        || argv[0].is_empty()
        || argv.len() > 64
        || argv.iter().map(|s| s.len()).sum::<usize>() > 128 * 1024
    {
        return Err(error("invalid workload argv"));
    }
    let required = |name| {
        values
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| error("required configuration missing"))
    };
    let isolation = match values.get("--isolation") {
        Some(name) => {
            crate::isolation::profile(name)?;
            if argv[0] != "/fixture" {
                return Err(error("isolated program must be /fixture"));
            }
            let input = values
                .get("--input")
                .map_or(Vec::new(), |s| s.as_bytes().to_vec());
            if input.len() > 4096 {
                return Err(error("isolation input exceeds 4096 bytes"));
            }
            let parent = PathBuf::from(required("--workspace-root")?);
            let fixture = PathBuf::from(required("--fixture")?);
            if !parent.is_absolute() || !fixture.is_absolute() {
                return Err(error("absolute workspace and fixture paths required"));
            }
            let selection = if values.contains_key("--branch") || values.contains_key("--store") {
                let store = PathBuf::from(required("--store")?);
                let branch = required("--branch")?;
                branch_id(branch)?;
                if !store.is_absolute() {
                    return Err(error("absolute workspace store required"));
                }
                crate::workspace::store::disjoint(&store, &parent)?;
                Some((store, branch.to_owned()))
            } else {
                None
            };
            Some(IsolationOptions {
                selection,
                parent,
                fixture,
                input,
            })
        }
        None => {
            if [
                "--workspace-root",
                "--fixture",
                "--input",
                "--store",
                "--branch",
                "--backend",
            ]
            .iter()
            .any(|n| values.contains_key(*n))
            {
                return Err(error(
                    "workspace options require explicit isolation profile",
                ));
            }
            None
        }
    };
    let overlay = if let Some(value) = values.get("--backend") {
        if isolation.as_ref().is_none_or(|i| i.selection.is_none()) {
            return Err(error(
                "backend needs --store and --branch with explicit isolation",
            ));
        }
        crate::workspace::store::backend(value)?
    } else {
        false
    };
    let scope = required("--scope")?.to_owned();
    let digits = if isolation.is_some() {
        scope.strip_prefix("forkbudget-m23-")
    } else {
        scope
            .strip_prefix("forkbudget-m22-")
            .or_else(|| scope.strip_prefix("forkbudget-m34-"))
            .or_else(|| scope.strip_prefix("forkbudget-m35-"))
    }
    .and_then(|s| s.strip_suffix(".scope"));
    if !digits
        .is_some_and(|s| (10..=20).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(error(
            "dedicated milestone-specific forkbudget-m22/m23/m34/m35-<timestamp>.scope required",
        ));
    }
    let limits = Limits::parse(
        required("--cpu-max")?,
        required("--memory-max")?,
        values.get("--memory-high").map(String::as_str),
        required("--pids-max")?,
    )?;
    Ok(Options {
        overlay,
        scope,
        limits,
        argv,
        isolation,
        workspace: None,
        branch: None,
        telemetry: values
            .get("--telemetry")
            .map(|s| crate::telemetry::Mode::parse(s))
            .transpose()?,
    })
}
fn cancellation(signals: &Signals) -> io::Result<()> {
    if signals.cancellation() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "startup cancelled before release",
        ));
    }
    Ok(())
}

fn startup_environment(command: &mut Command, isolation: bool, overlay: bool) {
    // Loader hooks must not execute arbitrary constructors before attachment.
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .env("FORKBUDGET_LIMIT_HELPER", "1");
    if isolation {
        command.env("FORKBUDGET_ISOLATION_LIVE", "1");
    }
    if overlay {
        command.env("FORKBUDGET_OVERLAY_LIVE", "1");
    }
}

/// This is a fresh executable, not a Rust callback between fork and exec.
pub fn helper(mut args: impl Iterator<Item = OsString>) -> io::Result<ExitCode> {
    if std::env::var_os("FORKBUDGET_LIMIT_HELPER").as_deref() != Some(OsStr::new("1")) {
        return Err(error("private startup helper marker required"));
    }
    let fd = args
        .next()
        .and_then(|s| s.into_string().ok())
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|n| *n >= 3)
        .ok_or_else(|| error("private exec status fd required"))?;
    let mut stage = 0;
    let result = (|| -> io::Result<()> {
        let mut layer_fd = None;
        linux::raw_cloexec(fd, true)?;
        stage = 1;
        let next = args.next();
        let isolated = if next.as_deref() == Some(OsStr::new("--isolate")) {
            if std::env::var_os("FORKBUDGET_ISOLATION_LIVE").as_deref() != Some(OsStr::new("1")) {
                return Err(error("isolation helper opt-in required"));
            }
            let root = args
                .next()
                .and_then(|s| s.into_string().ok())
                .and_then(|s| s.parse::<i32>().ok())
                .filter(|n| *n >= 3 && *n != fd)
                .ok_or_else(|| error("workspace directory fd required"))?;
            let mut separator = args.next();
            if separator.as_deref() == Some(OsStr::new("--overlay")) {
                if std::env::var_os("FORKBUDGET_OVERLAY_LIVE").as_deref() != Some(OsStr::new("1")) {
                    return Err(error("overlay helper opt-in required"));
                }
                let layer = args
                    .next()
                    .and_then(|s| s.to_str()?.parse::<i32>().ok())
                    .filter(|n| *n >= 3 && *n != fd && *n != root)
                    .ok_or_else(|| error("dedicated pinned overlay lower required"))?;
                stage = 7;
                linux::raw_cloexec(layer, true)?;
                layer_fd = Some(layer);
                separator = args.next();
            }
            if separator.as_deref() != Some(OsStr::new("--")) {
                return Err(error("helper separator required"));
            }
            Some(root)
        } else {
            if next.as_deref() != Some(OsStr::new("--")) {
                return Err(error("helper separator required"));
            }
            None
        };
        let program = args
            .next()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| error("helper program required"))?;
        linux::write_exec_status(fd, b"R")?;
        // Later failures retain the established post-readiness exec-error wire format.
        stage = u8::MAX;
        let mut token = [0];
        io::stdin().read_exact(&mut token)?;
        if token != *b"G" {
            return Err(error("invalid startup release"));
        }
        // Open before switching root; the isolated root deliberately has no /dev.
        let null = std::fs::File::open("/dev/null")?;
        if let Some(root) = isolated {
            let mut phase = crate::isolation::Stage::User as u8;
            let backing = match linux::isolate_workspace(root, &mut phase, layer_fd) {
                Ok(d) => d,
                Err(e) => {
                    linux::write_exec_status(fd, &[b'F', phase])?;
                    eprintln!("forkbudget isolation setup failed: {e}");
                    return Err(e);
                }
            };
            linux::write_exec_status(fd, b"I")?;
            if let Some(ref pin) = backing {
                linux::write_exec_status(fd, &pin.descriptor().as_raw_fd().to_ne_bytes())?;
            }
            io::stdin().read_exact(&mut token)?;
            if token != *b"E" {
                return Err(error("isolation execution release refused"));
            }
        }
        let failure = Command::new(program)
            .args(args)
            .env_remove("FORKBUDGET_LIMIT_HELPER")
            .env_remove("FORKBUDGET_ISOLATION_LIVE")
            .env_remove("FORKBUDGET_OVERLAY_LIVE")
            .stdin(Stdio::from(null))
            .exec();
        stage = u8::MAX;
        Err(failure)
    })();
    let failure = result.unwrap_err();
    let errno = failure.raw_os_error().unwrap_or(libc::EIO);
    if stage == u8::MAX {
        linux::report_exec_error(fd, errno);
    } else {
        linux::report_helper_error(fd, stage, errno);
    }
    Ok(ExitCode::from(
        if failure.kind() == io::ErrorKind::NotFound {
            127
        } else {
            126
        },
    ))
}

fn wait_ready(reader: &mut std::fs::File, signals: &Signals, began: Instant) -> io::Result<()> {
    wait_token(reader, signals, began, b'R')
}
fn wait_token(
    reader: &mut std::fs::File,
    signals: &Signals,
    began: Instant,
    expected: u8,
) -> io::Result<()> {
    let byte = wait_byte(reader, signals, began)?;
    if byte == expected {
        return Ok(());
    }
    if expected == b'I' && byte == b'F' {
        let mut data = [0; 5];
        for b in &mut data {
            *b = wait_byte(reader, signals, began)?;
        }
        return Err(crate::isolation::setup_failure(&data));
    }
    if byte == b'X' {
        let mut data = [0; 5];
        for b in &mut data {
            *b = wait_byte(reader, signals, began)?;
        }
        return Err(crate::isolation::helper_failure(&data));
    }
    Err(error("trusted helper readiness failed"))
}
fn wait_byte(reader: &mut std::fs::File, signals: &Signals, began: Instant) -> io::Result<u8> {
    let mut token = [0];
    loop {
        cancellation(signals)?;
        if began.elapsed().as_secs() >= 2 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "helper readiness deadline",
            ));
        }
        match reader.read(&mut token) {
            Ok(1) => return Ok(token[0]),
            Ok(_) => return Err(error("trusted helper readiness channel closed")),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(5))
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn exec_error(mut reader: std::fs::File) -> io::Result<Option<i32>> {
    let mut data = Vec::new();
    let mut buffer = [0; 8];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&buffer[..n]);
                if data.len() > 4 {
                    return Err(error("malformed private exec status"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    match data.len() {
        0 => Ok(None),
        4 => Ok(Some(i32::from_ne_bytes(data.try_into().unwrap()))),
        _ => Err(error("truncated private exec status")),
    }
}

struct Outcome {
    report: Report,
    telemetry: Option<crate::telemetry::Telemetry>,
    before: Counters,
    after: Counters,
    delta: Counters,
    exec_errno: Option<i32>,
    isolation_established: bool,
    workspace_path: Option<PathBuf>,
    memory_current: u64,
    memory_peak: Option<u64>,
    swap_current: u64,
    pids_current: u64,
    pids_peak: Option<u64>,
    local_events: Option<BTreeMap<String, u64>>,
    job_path: PathBuf,
    ancestors: Ancestors,
}
fn scalar(group: &OwnedRoot, name: &str) -> io::Result<u64> {
    group
        .resource_read(name)?
        .trim()
        .parse()
        .map_err(|_| error("invalid resource scalar"))
}
fn optional_scalar(group: &OwnedRoot, name: &str) -> io::Result<Option<u64>> {
    match scalar(group, name) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn execute_job(
    job: &OwnedChild<'_>,
    scope: &Path,
    options: &mut Options,
    signals: &Signals,
    ancestors: Ancestors,
) -> io::Result<Outcome> {
    let group = OwnedRoot::validate(job.path(), scope)?;
    let work = (|| -> io::Result<Outcome> {
        options.limits.apply(&group)?;
        let before = Counters::read(&group)?;
        let mut telemetry = options
            .telemetry
            .map(|mode| crate::telemetry::Telemetry::start(mode, &group));
        let local_before = match group.resource_read("memory.events.local") {
            Ok(s) => Some(crate::limits::parse_counters(&s)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        cancellation(signals)?;
        let (mut reader, writer) = linux::exec_channel()?;
        linux::nonblocking(reader.as_fd())?;
        let mut command = Command::new(std::env::current_exe()?);
        command
            .arg("__limit_start")
            .arg(writer.as_raw_fd().to_string());
        if let Some(w) = &options.workspace {
            command
                .arg("--isolate")
                .arg(w.descriptor().as_raw_fd().to_string());
        }
        if let Some(lower) = options.branch.as_ref().and_then(Branch::lower_fd) {
            command.arg("--overlay").arg(lower.as_raw_fd().to_string());
        }
        command
            .arg("--")
            .args(&options.argv)
            .env("FORKBUDGET_LIMIT_HELPER", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        startup_environment(
            &mut command,
            options.workspace.is_some(),
            options.branch.as_ref().is_some_and(Branch::overlay),
        );
        if let Some(w) = &options.workspace {
            linux::exec_channel_inherit(w.descriptor(), true)?;
        }
        linux::exec_channel_inherit(writer.as_fd(), true)?;
        if let Some(lower) = options.branch.as_ref().and_then(Branch::lower_fd) {
            linux::exec_channel_inherit(lower, true)?;
        }
        let began = Instant::now();
        let launch = Execution::start_prepared(&mut command, signals, began, |child| {
            wait_ready(&mut reader, signals, began)?;
            cancellation(signals)?;
            child.attach(job)?;
            if job.members()? != [child.id() as u32] || !job.populated()? {
                return Err(error("startup membership verification failed"));
            }
            options.limits.verify_group(&group)?;
            cancellation(signals)?;
            if began.elapsed().as_secs() >= 2 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "startup deadline before release",
                ));
            }
            let mut release = child.stdin()?;
            release.write_all(b"G")?;
            if options.workspace.is_some() {
                wait_token(&mut reader, signals, began, b'I')?;
                // While helper waits for E, verify real namespace identities from
                // the supervisor's unchanged procfs, independently of its report.
                for name in ["user", "mnt"] {
                    let ours = std::fs::read_link(format!("/proc/self/ns/{name}"))?;
                    let theirs = std::fs::read_link(format!("/proc/{}/ns/{name}", child.id()))?;
                    if ours == theirs {
                        return Err(error("isolation namespace identity unchanged"));
                    }
                    eprintln!(
                        "forkbudget isolated_namespace={name} supervisor={ours:?} helper={theirs:?}"
                    );
                }
                // Helper is still trusted and blocked. Pin its tmpfs only after
                // the user and mount namespace checks, before the final gate.
                if let Some(branch) = &mut options.branch {
                    let prepare = Instant::now();
                    if branch.overlay() {
                        let mut num = [0; 4];
                        for byte in &mut num {
                            *byte = wait_byte(&mut reader, signals, began)?;
                        }
                        let (merged, backing) =
                            Directory::overlay_work(child.id(), i32::from_ne_bytes(num))?;
                        branch.pin_overlay(merged, backing)?;
                    } else {
                        branch.seed(Directory::isolated_work(child.id())?)?;
                    }
                    eprintln!(
                        "forkbudget backend_ready={} admission_ns={} seed_verify_ns={}",
                        if branch.overlay() {
                            "overlay"
                        } else {
                            "full-copy"
                        },
                        began.elapsed().as_nanos(),
                        prepare.elapsed().as_nanos()
                    );
                }
                options.limits.verify_group(&group)?;
                if job.members()? != [child.id() as u32] {
                    return Err(error("isolated helper cgroup membership changed"));
                }
                cancellation(signals)?;
                if began.elapsed().as_secs() >= 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "isolation startup deadline",
                    ));
                }
                release.write_all(b"E")?;
            }
            drop(release);
            eprintln!(
                "forkbudget constrained admitted supervisor_pid={} job_pid={}",
                std::process::id(),
                child.id()
            );
            Ok(())
        });
        drop(writer);
        if let Some(lower) = options.branch.as_ref().and_then(Branch::lower_fd) {
            linux::exec_channel_inherit(lower, false)?;
        }
        if let Some(w) = &options.workspace {
            linux::exec_channel_inherit(w.descriptor(), false)?;
        }
        let mut execution = launch.map_err(|f| f.error)?;
        let progress = (|| -> io::Result<()> {
            while !execution.step_constrained(signals.cancellation(), job)? {
                if execution.running()
                    && let Some(t) = &mut telemetry
                {
                    t.sample(&group, execution.id());
                }
                linux::poll(&execution.fds())?;
            }
            Ok(())
        })();
        let report = match progress {
            Ok(()) => execution.finish()?,
            Err(e) => {
                drop(execution);
                return Err(e);
            }
        };
        let exec_errno = exec_error(reader)?;
        let isolation_established = options.workspace.is_some(); // I consumed and verified before E.
        let after = Counters::read(&group)?;
        if let Some(t) = &mut telemetry {
            t.finish(&group);
        }
        let delta = after.delta(&before)?;
        let local_events = match local_before {
            Some(before) => {
                let after =
                    crate::limits::parse_counters(&group.resource_read("memory.events.local")?)?;
                let mut d = BTreeMap::new();
                for (k, v) in after {
                    d.insert(
                        k.clone(),
                        v.checked_sub(
                            *before
                                .get(&k)
                                .ok_or_else(|| error("local event schema changed"))?,
                        )
                        .ok_or_else(|| error("local counter decreased"))?,
                    );
                }
                Some(d)
            }
            None => None,
        };
        Ok(Outcome {
            report,
            telemetry,
            before,
            after,
            delta,
            exec_errno,
            isolation_established,
            workspace_path: options.workspace.as_ref().map(|w| w.path().to_path_buf()),
            memory_current: scalar(&group, "memory.current")?,
            memory_peak: optional_scalar(&group, "memory.peak")?,
            swap_current: scalar(&group, "memory.swap.current")?,
            pids_current: scalar(&group, "pids.current")?,
            pids_peak: optional_scalar(&group, "pids.peak")?,
            local_events,
            job_path: job.path().to_path_buf(),
            ancestors,
        })
    })();
    let cleanup = job.remove();
    match (work, cleanup) {
        (result, Ok(())) => result,
        (result, Err(e)) => Err(io::Error::other(format!(
            "job cleanup failed at {:?}: {e}; work_error={:?}",
            job.path(),
            result.err().map(|e| e.to_string())
        ))),
    }
}

// Ancestor values are a visible-hierarchy bound, not an inference about hidden
// ancestors outside a cgroup namespace. No strings from the host become JSON keys.
struct AncestorRow {
    path: PathBuf,
    cpu: Option<String>,
    memory: Option<String>,
    pids: Option<String>,
}
struct Ancestors {
    rows: Vec<AncestorRow>,
    cpu_quota: u64,
    cpu_period: u64,
    memory: u64,
    pids: u64,
}
fn ancestor_view(path: &Path, mountpoint: &Path, requested: Limits) -> io::Result<Ancestors> {
    let mut result = Ancestors {
        rows: Vec::new(),
        cpu_quota: requested.quota,
        cpu_period: requested.period,
        memory: requested.memory,
        pids: requested.pids,
    };
    let mut current = path;
    for _ in 0..64 {
        if !current.starts_with(mountpoint) {
            return Err(error("ancestor outside resolved cgroup mount"));
        }
        let directory = Directory::open(current)?;
        let read = |name: &str| -> io::Result<Option<String>> {
            match directory.file(Path::new(name)) {
                Ok(file) => {
                    let mut s = String::new();
                    file.take(4097).read_to_string(&mut s)?;
                    if s.len() > 4096 {
                        return Err(error("ancestor interface bound"));
                    }
                    Ok(Some(s.trim().into()))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        };
        let cpu = read("cpu.max")?;
        let mem = read("memory.max")?;
        let pids = read("pids.max")?;
        if let Some(v) = &cpu {
            let values: Vec<_> = v.split_ascii_whitespace().collect();
            if values.len() != 2 {
                return Err(error("malformed ancestor cpu.max"));
            }
            let period = values[1]
                .parse::<u64>()
                .map_err(|_| error("ancestor period"))?;
            if period == 0 {
                return Err(error("zero ancestor period"));
            }
            if values[0] != "max" {
                let quota = values[0]
                    .parse::<u64>()
                    .map_err(|_| error("ancestor quota"))?;
                if u128::from(quota) * u128::from(result.cpu_period)
                    < u128::from(result.cpu_quota) * u128::from(period)
                {
                    result.cpu_quota = quota;
                    result.cpu_period = period;
                }
            }
        }
        for (text, bound) in [(&mem, &mut result.memory), (&pids, &mut result.pids)] {
            if let Some(v) = text
                && v != "max"
            {
                *bound = (*bound).min(
                    v.parse::<u64>()
                        .map_err(|_| error("malformed ancestor limit"))?,
                );
            }
        }
        result.rows.push(AncestorRow {
            path: current.to_path_buf(),
            cpu,
            memory: mem,
            pids,
        });
        if current == mountpoint {
            return Ok(result);
        }
        current = current.parent().ok_or_else(|| error("missing ancestor"))?;
    }
    Err(error("ancestor depth exceeds 64"))
}

pub(crate) fn cleanup_workloads(workloads: &OwnedChild<'_>, scope: &Path) -> io::Result<()> {
    let workload_root = OwnedRoot::validate(workloads.path(), scope)?;
    // Never withdraw enforcement from a surviving or ambiguously owned job.
    workload_root.require_empty_subtree()?;
    workload_root.disable_domain_controllers()?;
    workloads.remove()
}

fn scoped(
    options: &mut Options,
    signals: &Signals,
    workspace_cleanup_allowed: &mut bool,
) -> io::Result<Outcome> {
    let caps = cgroup::host()?;
    if caps.mount.as_ref().is_none_or(|m| m.read_only) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "read-only cgroups; use separately approved host scope",
        ));
    }
    let path = caps
        .resolved
        .as_ref()
        .ok_or_else(|| error("unresolved scope"))?;
    if path.file_name() != Some(OsStr::new(&options.scope))
        || caps.cgroup_type.as_deref() != Some("domain")
        || !caps.enabled.is_empty()
    {
        return Err(error(
            "requires exact dedicated empty-controller domain scope",
        ));
    }
    options.limits.require_controllers(&caps.available)?;
    let root = OwnedRoot::validate(path, path)?;
    if root.members()? != [std::process::id()] {
        return Err(error(
            "scope root must contain only this supervisor; keep watchdog outside scope",
        ));
    }
    let ancestors = ancestor_view(
        path,
        &caps.mount.as_ref().unwrap().mountpoint,
        options.limits,
    )?;
    cancellation(signals)?;
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_micros();
    *workspace_cleanup_allowed = false;
    let supervisor = root.create_child(&format!("supervisor-{}-{id}", std::process::id()))?;
    let workloads = match root.create_child(&format!("workloads-{}-{id}", std::process::id())) {
        Ok(group) => group,
        Err(e) => {
            supervisor.remove()?;
            return Err(e);
        }
    };
    let work = (|| -> io::Result<Outcome> {
        let supervisor_root = OwnedRoot::validate(supervisor.path(), path)?;
        supervisor_root.attach_self()?;
        if supervisor.members()? != [std::process::id()] || !root.members()?.is_empty() {
            return Err(error("supervisor placement failed"));
        }
        cancellation(signals)?;
        root.enable_domain_controllers()?;
        let workload_root = OwnedRoot::validate(workloads.path(), path)?;
        Limits::aggregate().apply(&workload_root)?;
        workload_root.enable_domain_controllers()?;
        cancellation(signals)?;
        let job = workload_root.create_child("job-1")?;
        execute_job(&job, path, options, signals, ancestors)
    })();
    let cleanup = (|| -> io::Result<()> {
        cleanup_workloads(&workloads, path)?;
        root.disable_domain_controllers()?;
        if supervisor.members()?.contains(&std::process::id()) {
            root.attach_self()?;
        }
        if root.members()? != [std::process::id()] {
            return Err(error("supervisor restoration not verified"));
        }
        supervisor.remove()?;
        if workloads.path().try_exists()? || supervisor.path().try_exists()? {
            return Err(error("owned hierarchy remains"));
        }
        Ok(())
    })();
    match (work, cleanup) {
        (result, Ok(())) => {
            *workspace_cleanup_allowed = true;
            result
        }
        (result, Err(e)) => Err(io::Error::other(format!(
            "hierarchy cleanup failed at {path:?}: {e}; work_error={:?}",
            result.err().map(|e| e.to_string())
        ))),
    }
}

pub(crate) fn number(value: Option<u64>) -> String {
    value.map_or_else(|| "null".into(), |v| v.to_string())
}
pub(crate) fn json_map(output: &mut impl Write, map: &BTreeMap<String, u64>) -> io::Result<()> {
    write!(output, "{{")?;
    for (index, (key, value)) in map.iter().enumerate() {
        if index != 0 {
            write!(output, ",")?;
        }
        write!(output, "\"{key}\":{value}")?;
    }
    write!(output, "}}")
}
fn counters_json(output: &mut impl Write, counters: &Counters) -> io::Result<()> {
    write!(output, "{{\"cpu\":")?;
    json_map(output, &counters.cpu)?;
    write!(output, ",\"memory\":")?;
    json_map(output, &counters.memory)?;
    write!(output, ",\"pids\":")?;
    json_map(output, &counters.pids)?;
    write!(output, "}}")
}
fn summary(output: &mut impl Write, result: &Outcome, limits: Limits) -> io::Result<()> {
    let r = &result.report;
    write!(
        output,
        "{{\"isolation_requested\":{},\"isolation_established\":{},\"pid_namespace\":false,\"network_namespace\":false,\"workspace_cleanup_verified\":{},\"workspace_path_hex\":",
        if result.workspace_path.is_some() {
            "\"user-mount\""
        } else {
            "null"
        },
        result.isolation_established,
        result.workspace_path.is_some()
    )?;
    if let Some(p) = &result.workspace_path {
        crate::batch::hex(output, p.as_os_str().as_bytes())?;
    } else {
        write!(output, "null")?;
    }
    if let Some(t) = &result.telemetry {
        write!(output, ",\"telemetry\":")?;
        t.write(output)?;
    }
    write!(output, ",\"supervisor\":")?;
    match linux::supervisor_usage() {
        Ok((user, system, rss)) => write!(
            output,
            "{{\"user_us\":{user},\"system_us\":{system},\"max_rss_kib\":{rss}}}"
        )?,
        Err(_) => write!(output, "null")?,
    }
    write!(
        output,
        ",\"cleanup_us\":{},\"early_cleanup\":{},\"scope_path_hex\":",
        r.cleanup.as_micros(),
        r.early_cleanup
    )?;
    crate::batch::hex(output, result.ancestors.rows[0].path.as_os_str().as_bytes())?;
    write!(output, ",\"job_path_hex\":")?;
    crate::batch::hex(output, result.job_path.as_os_str().as_bytes())?;
    write!(
        output,
        ",\"job_id\":1,\"pid\":{},\"outcome\":\"{}\",\"exit_code\":{},\"exec_errno\":{},\"duration_ms\":{},\"membership_verified_before_release\":true,\"limits_readback_verified\":true,\"cleanup_verified\":true,\"cpu_quota_us\":{},\"cpu_period_us\":{},\"memory_max_bytes\":{},\"memory_high_bytes\":{},\"memory_swap_max_bytes\":0,\"pids_max\":{},\"aggregate_memory_max_bytes\":268435456,\"aggregate_pids_max\":32,\"aggregate_cpu_quota_us\":100000,\"aggregate_cpu_period_us\":100000,\"events_before\":",
        r.pid,
        if result.exec_errno.is_some() {
            "exec_error"
        } else {
            r.outcome()
        },
        r.exit_code(),
        result
            .exec_errno
            .map_or_else(|| "null".into(), |n| n.to_string()),
        r.duration.as_millis(),
        limits.quota,
        limits.period,
        limits.memory,
        number(limits.high),
        limits.pids
    )?;
    counters_json(output, &result.before)?;
    write!(output, ",\"events_after\":")?;
    counters_json(output, &result.after)?;
    write!(output, ",\"event_deltas\":")?;
    counters_json(output, &result.delta)?;
    write!(
        output,
        ",\"cpu_throttling_observed\":{},\"memory_max_events_observed\":{},\"oom_kill_events_observed\":{},\"pid_rejection_observed\":{},\"memory_current_bytes\":{},\"memory_peak_bytes\":{},\"memory_swap_current_bytes\":{},\"pids_current\":{},\"pids_peak\":{},\"memory_events_local_delta\":",
        result.delta.cpu["nr_throttled"] > 0,
        result.delta.memory["max"] > 0,
        result.delta.memory["oom_kill"] > 0,
        result.delta.pids["max"] > 0,
        result.memory_current,
        number(result.memory_peak),
        result.swap_current,
        result.pids_current,
        number(result.pids_peak)
    )?;
    match &result.local_events {
        Some(m) => json_map(output, m)?,
        None => write!(output, "null")?,
    }
    write!(
        output,
        ",\"visible_ancestor_cpu_quota_us\":{},\"visible_ancestor_cpu_period_us\":{},\"visible_ancestor_memory_max_bytes\":{},\"visible_ancestor_pids_max\":{},\"visible_ancestor_count\":{},\"stdout_hex\":",
        result.ancestors.cpu_quota,
        result.ancestors.cpu_period,
        result.ancestors.memory,
        result.ancestors.pids,
        result.ancestors.rows.len()
    )?;
    crate::batch::hex(output, &r.stdout.bytes)?;
    write!(output, ",\"stderr_hex\":")?;
    crate::batch::hex(output, &r.stderr.bytes)?;
    writeln!(
        output,
        ",\"stdout_truncated\":{},\"stderr_truncated\":{},\"stdout_incomplete\":{},\"stderr_incomplete\":{}}}",
        r.stdout.truncated, r.stderr.truncated, r.stdout.incomplete, r.stderr.incomplete
    )
}

pub fn run(args: impl Iterator<Item = OsString>) -> io::Result<ExitCode> {
    let mut options = match parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("forkbudget: constrained configuration rejected: {e}");
            return Ok(ExitCode::from(2));
        }
    };
    if std::env::var_os("FORKBUDGET_LIMITS_LIVE").as_deref() != Some(OsStr::new("1")) {
        eprintln!(
            "forkbudget: explicit opt-in FORKBUDGET_LIMITS_LIVE=1 required; exact live plan needs approval"
        );
        return Ok(ExitCode::from(2));
    }
    if options.isolation.is_some()
        && std::env::var_os("FORKBUDGET_ISOLATION_LIVE").as_deref() != Some(OsStr::new("1"))
    {
        eprintln!(
            "forkbudget: explicit isolation opt-in FORKBUDGET_ISOLATION_LIVE=1 required; exact namespace/mount plan needs approval"
        );
        return Ok(ExitCode::from(2));
    }
    let signals = Signals::install()?;
    if options.overlay
        && std::env::var_os("FORKBUDGET_OVERLAY_LIVE").as_deref() != Some(OsStr::new("1"))
    {
        eprintln!(
            "forkbudget backend_requested=overlay backend_actual=none setup=refused publication=discarded cleanup=not-started FORKBUDGET_OVERLAY_LIVE=1 required"
        );
        return Ok(ExitCode::from(2));
    }
    if let Some(i) = &options.isolation {
        if let Some((store, name)) = &i.selection {
            let start = Instant::now();
            eprintln!(
                "forkbudget backend_requested={} branch_id={name}",
                if options.overlay {
                    "overlay"
                } else {
                    "full-copy"
                }
            );
            match Branch::acquire(store, name).and_then(|b| {
                b.check_backend(options.overlay)?;
                Ok(b)
            }) {
                Ok(branch) => {
                    let (_, base, original, stored, allocation) = branch.admission();
                    eprintln!(
                        "forkbudget base_digest={base} input_digest={original} stored_logical={stored} stored_allocation_before={allocation} admission_check_ns={}",
                        start.elapsed().as_nanos()
                    );
                    options.branch = Some(branch);
                }
                Err(e) => {
                    eprintln!(
                        "forkbudget backend_actual=none setup=refused publication=discarded cleanup=not-started branch admission refused: {e}"
                    );
                    return Ok(ExitCode::from(125));
                }
            }
        }
        let name = format!(
            "job-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos()
        );
        match crate::workspace::Workspace::create(&i.parent, &name, &i.fixture, &i.input) {
            Ok(w) => options.workspace = Some(w),
            Err(e) => {
                eprintln!("forkbudget workspace setup failed: {e}");
                return Ok(ExitCode::from(125));
            }
        }
    }
    let job_start = Instant::now();
    let mut workspace_cleanup_allowed = true;
    let result = scoped(&mut options, &signals, &mut workspace_cleanup_allowed);
    // No persistent entries are mounted writable. The only upper/scratch
    // objects are tmpfs inodes. Release detached mount pins before removing the
    // transient backing or replacing the old published generation.
    if options.branch.is_some() {
        eprintln!(
            "forkbudget runtime_ns={} cleanup_eligible={workspace_cleanup_allowed}",
            job_start.elapsed().as_nanos()
        );
    }
    let mut captured = Ok(None);
    if let Some(branch) = &mut options.branch {
        let clean = result.is_ok() && workspace_cleanup_allowed;
        let admitted = branch.measured();
        let actual = if !admitted {
            "none"
        } else if branch.overlay() {
            "overlay"
        } else {
            "full-copy"
        };
        let start = Instant::now();
        captured = branch.release_views(clean);
        eprintln!(
            "forkbudget backend_actual={actual} setup={} execution={} cleanup={} capture_ns={}",
            if admitted { "verified" } else { "failed" },
            result
                .as_ref()
                .map(|q| q.report.outcome())
                .unwrap_or("infrastructure-error"),
            if clean {
                "empty-and-pins-released"
            } else {
                "scope-check-required"
            },
            start.elapsed().as_nanos()
        );
    }
    if let Some(w) = &options.workspace
        && let Err(e) = w.cleanup_after(workspace_cleanup_allowed)
    {
        eprintln!(
            "forkbudget publication=refused cleanup=retained workspace cleanup failed at {:?}: {e}; execution_error={:?}",
            w.path(),
            result.as_ref().err()
        );
        return Ok(ExitCode::from(125));
    }
    if let Some(branch) = options.branch.take() {
        let commit = result.as_ref().is_ok_and(|job| {
            job.report.outcome() == "success"
                && job.exec_errno.is_none()
                && job.pids_current == 0
                && job.isolation_established
        }) && signals.cancellation() == 0;
        let publishing = Instant::now();
        if let Err(e) = captured.and_then(|tree| branch.commit(commit, tree)) {
            eprintln!("forkbudget publication=failed branch write-back failed: {e}");
            return Ok(ExitCode::from(125));
        }
        eprintln!(
            "forkbudget branch_published={commit} publication_ns={}",
            publishing.elapsed().as_nanos()
        );
    }
    match result {
        Ok(result) => {
            // Paths/ancestor values are bounded diagnostics on stderr, never child bytes.
            eprintln!(
                "forkbudget constrained job_id=1 owned_job={:?} cleanup=verified",
                result.job_path
            );
            for row in &result.ancestors.rows {
                eprintln!(
                    "forkbudget ancestor={:?} cpu.max={:?} memory.max={:?} pids.max={:?}",
                    row.path, row.cpu, row.memory, row.pids
                );
            }
            let exit = result.report.exit_code();
            let mut out = io::BufWriter::new(io::stdout().lock());
            summary(&mut out, &result, options.limits)?;
            out.flush()?;
            Ok(ExitCode::from(exit))
        }
        Err(e) => {
            eprintln!(
                "forkbudget: constrained startup/execution failed (no unconstrained fallback): {e}"
            );
            Ok(ExitCode::from(
                if e.kind() == io::ErrorKind::Interrupted && signals.cancellation() != 0 {
                    (128 + signals.cancellation()) as u8
                } else {
                    125
                },
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    #[test]
    fn private_exec_status_requires_exact_record() {
        for (data, expected) in [
            (Vec::new(), Some(None)),
            (2_i32.to_ne_bytes().to_vec(), Some(Some(2))),
            (vec![1], None),
            (vec![1; 8], None),
        ] {
            let (reader, mut writer) = linux::exec_channel().unwrap();
            writer.write_all(&data).unwrap();
            drop(writer);
            let result = exec_error(reader);
            match expected {
                Some(v) => assert_eq!(result.unwrap(), v),
                None => assert!(result.is_err()),
            }
        }
    }
    #[test]
    fn structured_summary_is_valid_json_with_separate_binary_output() {
        let limits = Limits::parse("50000/100000", "67108864", None, "16").unwrap();
        let before = Counters::parse(
            "usage_usec 0\nnr_throttled 0\n",
            "max 0\noom 0\noom_kill 0\n",
            "max 0\n",
        )
        .unwrap();
        let after = Counters::parse(
            "usage_usec 10\nnr_throttled 1\n",
            "max 2\noom 0\noom_kill 0\n",
            "max 1\n",
        )
        .unwrap();
        let delta = after.delta(&before).unwrap();
        let report = Report {
            pid: 10,
            status: std::process::ExitStatus::from_raw(0),
            duration: std::time::Duration::from_millis(10),
            cleanup: std::time::Duration::ZERO,
            early_cleanup: false,
            reason: crate::execution::Reason::Completed,
            stdout: crate::execution::Captured {
                bytes: vec![0, 255, b'"'],
                truncated: false,
                incomplete: false,
            },
            stderr: crate::execution::Captured {
                bytes: vec![],
                truncated: false,
                incomplete: false,
            },
            term_delivered: true,
            kill_delivered: true,
            leader_exited_before_kill: true,
        };
        let result = Outcome {
            report,
            telemetry: None,
            before,
            after,
            delta,
            exec_errno: None,
            isolation_established: false,
            workspace_path: None,
            memory_current: 0,
            memory_peak: Some(1024),
            swap_current: 0,
            pids_current: 0,
            pids_peak: Some(2),
            local_events: None,
            job_path: PathBuf::from("/fake/workloads/job-1"),
            ancestors: Ancestors {
                rows: vec![AncestorRow {
                    path: PathBuf::from("/fake"),
                    cpu: None,
                    memory: None,
                    pids: None,
                }],
                cpu_quota: 50000,
                cpu_period: 100000,
                memory: 67108864,
                pids: 16,
            },
        };
        let mut bytes = Vec::new();
        summary(&mut bytes, &result, limits).unwrap();
        let mut child=Command::new("/usr/bin/timeout").args(["--signal=KILL","5s","/usr/bin/python3","-c","import json,sys; d=json.load(sys.stdin); assert d['job_id']==1 and d['stdout_hex']=='00ff22' and d['stderr_hex']==''; assert d['cpu_throttling_observed'] and d['pid_rejection_observed'] and not d['oom_kill_events_observed']; assert d['exit_code']==0 and d['cleanup_verified']"]).stdin(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&bytes).unwrap();
        assert!(child.wait().unwrap().success());
    }
    #[test]
    fn configuration_rejects_duplicate_and_nonliteral_scope() {
        let args = [
            "--scope",
            "forkbudget-m22-1790000000.scope",
            "--cpu-max",
            "50000/100000",
            "--memory-max",
            "67108864",
            "--pids-max",
            "16",
            "--cpu-max",
            "50000/100000",
            "--",
            "/usr/bin/true",
        ]
        .map(OsString::from);
        assert!(parse(args.into_iter()).is_err());
    }
    #[test]
    fn helper_environment_excludes_preload_and_other_inherited_hooks() {
        let mut command = Command::new("/usr/bin/env");
        command.env("LD_PRELOAD", "/forkbudget-m22-no-such-preload");
        command.env("FORKBUDGET_OVERLAY_LIVE", "inherited");
        startup_environment(&mut command, false, false);
        let output = command.output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let env = String::from_utf8(output.stdout).unwrap();
        let pairs: std::collections::BTreeMap<_, _> = env
            .lines()
            .map(|line| line.split_once('=').unwrap())
            .collect();
        assert_eq!(
            pairs,
            [
                ("PATH", "/usr/bin:/bin"),
                ("LANG", "C"),
                ("FORKBUDGET_LIMIT_HELPER", "1")
            ]
            .into_iter()
            .collect()
        );
    }

    #[test]
    fn overlay_opt_in_is_restored_after_inherited_environment_is_cleared() {
        let mut command = Command::new("/usr/bin/env");
        command.env("FORKBUDGET_OVERLAY_LIVE", "inherited");
        startup_environment(&mut command, true, true);
        let output = command.output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let env = String::from_utf8(output.stdout).unwrap();
        let pairs: std::collections::BTreeMap<_, _> = env
            .lines()
            .map(|line| line.split_once('=').unwrap())
            .collect();
        assert_eq!(pairs.get("FORKBUDGET_ISOLATION_LIVE"), Some(&"1"));
        assert_eq!(pairs.get("FORKBUDGET_OVERLAY_LIVE"), Some(&"1"));
        assert_eq!(pairs.get("FORKBUDGET_LIMIT_HELPER"), Some(&"1"));
        assert_eq!(pairs.len(), 5);
    }
}
