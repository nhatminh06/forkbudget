use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crate::execution::{Captured, Execution, Reason, Report};
use crate::linux::{self, Signals};

const MAX_JOBS: usize = 32;
const MAX_INPUT: usize = 128 * 1024;
const MAX_ARGUMENT: usize = 16 * 1024;

struct Config {
    concurrency: usize,
    queue_capacity: usize,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid batch input or configuration",
    )
}

fn options(mut args: impl Iterator<Item = OsString>) -> io::Result<(Config, OsString)> {
    let mut config = Config {
        concurrency: 2,
        queue_capacity: 32,
    };
    let mut jobs_seen = false;
    let mut queue_seen = false;
    while let Some(option) = args.next() {
        if option == "--" {
            let path = args.next().ok_or_else(invalid)?;
            if path.is_empty() || args.next().is_some() {
                return Err(invalid());
            }
            return Ok((config, path));
        }
        let value = args.next().ok_or_else(invalid)?;
        let value = value.to_str().ok_or_else(invalid)?;
        if value.is_empty() || value.len() > 2 || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        let value: usize = value.parse().map_err(|_| invalid())?;
        if option == "--jobs" && !jobs_seen && (1..=4).contains(&value) {
            config.concurrency = value;
            jobs_seen = true;
        } else if option == "--queue-capacity" && !queue_seen && (1..=MAX_JOBS).contains(&value) {
            config.queue_capacity = value;
            queue_seen = true;
        } else {
            return Err(invalid());
        }
    }
    Err(invalid())
}

fn token<'a>(input: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let end = input
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(invalid)?;
    let result = &input[..end];
    *input = &input[end + 1..];
    Ok(result)
}

fn manifest(path: &OsStr, capacity: usize) -> io::Result<Vec<Vec<OsString>>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_INPUT as u64 {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(MAX_INPUT as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_INPUT {
        return Err(invalid());
    }
    let mut input = bytes.as_slice();
    let mut commands = Vec::new();
    while !input.is_empty() {
        if commands.len() >= MAX_JOBS || commands.len() >= capacity {
            return Err(invalid());
        }
        let count = token(&mut input)?;
        if count.is_empty()
            || count.len() > 2
            || count[0] == b'0'
            || !count.iter().all(u8::is_ascii_digit)
        {
            return Err(invalid());
        }
        let count: usize = std::str::from_utf8(count)
            .map_err(|_| invalid())?
            .parse()
            .map_err(|_| invalid())?;
        if !(1..=64).contains(&count) {
            return Err(invalid());
        }
        let mut argv = Vec::with_capacity(count);
        for index in 0..count {
            let argument = token(&mut input)?;
            if argument.len() > MAX_ARGUMENT || (index == 0 && argument.is_empty()) {
                return Err(invalid());
            }
            argv.push(OsString::from_vec(argument.to_vec()));
        }
        commands.push(argv);
    }
    if commands.is_empty() {
        return Err(invalid());
    }
    Ok(commands)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Queued,
    Starting,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            Self::Queued => "Queued",
            Self::Starting => "Starting",
            Self::Running => "Running",
            Self::Succeeded => "Succeeded",
            Self::Failed => "Failed",
            Self::TimedOut => "TimedOut",
            Self::Cancelled => "Cancelled",
        }
    }

    fn change(&mut self, next: Self) -> io::Result<()> {
        use State::*;
        if !matches!(
            (*self, next),
            (Queued, Starting | Cancelled)
                | (Starting, Running | Failed | Cancelled)
                | (Running, Succeeded | Failed | TimedOut | Cancelled)
        ) {
            return Err(io::Error::other("invalid job lifecycle transition"));
        }
        *self = next;
        Ok(())
    }
}

struct Job<'a> {
    argv: Vec<OsString>,
    state: State,
    active: Option<Execution<'a>>,
    report: Option<Report>,
    started: bool,
    pid: Option<i32>,
    admission: Option<usize>,
    queue_wait: Duration,
    began: Option<Instant>,
    duration: Option<Duration>,
    outcome: &'static str,
}

impl<'a> Job<'a> {
    fn new(argv: Vec<OsString>) -> Self {
        Self {
            argv,
            state: State::Queued,
            active: None,
            report: None,
            started: false,
            pid: None,
            admission: None,
            queue_wait: Duration::ZERO,
            began: None,
            duration: None,
            outcome: "queued",
        }
    }

    fn cancel_queued(&mut self, accepted: Instant) -> io::Result<()> {
        self.state.change(State::Cancelled)?;
        self.queue_wait = accepted.elapsed();
        self.outcome = "cancelled_before_start";
        Ok(())
    }

    fn admit(&mut self, signals: &'a Signals, accepted: Instant, order: usize) -> io::Result<i32> {
        self.state.change(State::Starting)?;
        self.queue_wait = accepted.elapsed();
        self.admission = Some(order);
        let request = signals.cancellation();
        if request != 0 {
            self.state.change(State::Cancelled)?;
            self.outcome = "cancelled_before_start";
            return Ok(request);
        }
        let began = Instant::now();
        self.began = Some(began);
        match Execution::start(
            &self.argv[0],
            self.argv[1..].iter().cloned(),
            signals,
            began,
        ) {
            Ok(execution) => {
                self.started = true;
                self.pid = Some(execution.id());
                self.state.change(State::Running)?;
                self.active = Some(execution);
            }
            Err(failure) => {
                self.started = failure.spawned;
                self.pid = failure.pid;
                self.duration = failure.spawned.then(|| began.elapsed());
                self.outcome = if failure.spawned {
                    "io_error"
                } else {
                    "spawn_error"
                };
                self.state.change(State::Failed)?;
            }
        }
        Ok(0)
    }

    fn advance(&mut self, request: i32) -> io::Result<()> {
        let progress = match self.active.as_mut() {
            Some(execution) => execution.step(request),
            None => return Ok(()),
        };
        if matches!(progress, Ok(false)) {
            return Ok(());
        }
        let execution = self
            .active
            .take()
            .ok_or_else(|| io::Error::other("missing active job"))?;
        let completion = match progress {
            Ok(true) => execution.finish(),
            Err(error) => {
                drop(execution);
                Err(error)
            }
            Ok(false) => unreachable!(),
        };
        match completion {
            Ok(report) => {
                let terminal = match report.reason {
                    Reason::Cancelled(_) => State::Cancelled,
                    Reason::Timeout => State::TimedOut,
                    Reason::Completed if report.exit_code() == 0 => State::Succeeded,
                    Reason::Completed => State::Failed,
                };
                self.state.change(terminal)?;
                self.duration = Some(report.duration);
                self.outcome = report.outcome();
                self.report = Some(report);
            }
            Err(_) => {
                self.state.change(State::Failed)?;
                self.duration = self.began.map(|instant| instant.elapsed());
                self.outcome = "io_error";
            }
        }
        Ok(())
    }
}

fn active(jobs: &[Job<'_>]) -> usize {
    jobs.iter().filter(|job| job.active.is_some()).count()
}

pub fn run(args: impl Iterator<Item = OsString>) -> io::Result<ExitCode> {
    let started = Instant::now();
    let parsed = options(args).and_then(|(config, path)| {
        manifest(&path, config.queue_capacity).map(|commands| (config, commands))
    });
    let (config, commands) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            writeln!(
                io::stderr(),
                "forkbudget: batch input/configuration rejected ({:?}); see --help",
                error.kind()
            )?;
            return Ok(ExitCode::from(2));
        }
    };
    let signals = match Signals::install() {
        Ok(signals) => signals,
        Err(error) => {
            writeln!(
                io::stderr(),
                "forkbudget: batch setup failed ({:?})",
                error.kind()
            )?;
            return Ok(ExitCode::from(125));
        }
    };
    let accepted = Instant::now();
    let mut jobs: Vec<_> = commands.into_iter().map(Job::new).collect();
    let mut pending: VecDeque<_> = (0..jobs.len()).collect();
    let mut cancel_signal = 0;
    let mut supervisor_error = false;
    let mut maximum = 0;
    let mut admission = 0;
    while !pending.is_empty() || active(&jobs) != 0 {
        if cancel_signal == 0 {
            cancel_signal = signals.cancellation();
        }
        if cancel_signal != 0 || supervisor_error {
            while let Some(index) = pending.pop_front() {
                jobs[index].cancel_queued(accepted)?;
            }
        }
        let request = if cancel_signal != 0 {
            cancel_signal
        } else if supervisor_error {
            libc::SIGTERM
        } else {
            0
        };
        for job in &mut jobs {
            job.advance(request)?;
        }
        while cancel_signal == 0 && !supervisor_error && active(&jobs) < config.concurrency {
            cancel_signal = signals.cancellation();
            if cancel_signal != 0 {
                break;
            }
            let Some(index) = pending.pop_front() else {
                break;
            };
            let previous = active(&jobs);
            admission += 1;
            cancel_signal = jobs[index].admit(&signals, accepted, admission)?;
            if jobs[index].started {
                maximum = maximum.max(previous + 1);
            }
        }
        if active(&jobs) != 0 {
            if supervisor_error {
                std::thread::sleep(Duration::from_millis(5));
            } else {
                let descriptors: Vec<_> = jobs
                    .iter()
                    .filter_map(|job| job.active.as_ref())
                    .flat_map(Execution::fds)
                    .collect();
                if linux::poll(&descriptors).is_err() {
                    supervisor_error = true;
                }
            }
        }
    }
    let elapsed = started.elapsed();
    let exit = if supervisor_error {
        125
    } else if cancel_signal != 0 {
        (128 + cancel_signal) as u8
    } else if jobs.iter().all(|job| job.state == State::Succeeded) {
        0
    } else {
        1
    };
    let mut output = io::BufWriter::new(io::stdout().lock());
    write_summary(
        &mut output,
        &jobs,
        &config,
        maximum,
        elapsed,
        cancel_signal,
        supervisor_error,
    )?;
    output.flush()?;
    Ok(ExitCode::from(exit))
}

pub(crate) fn hex(output: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    const DIGITS: &[u8] = b"0123456789abcdef";
    output.write_all(b"\"")?;
    for byte in bytes {
        output.write_all(&[DIGITS[(byte >> 4) as usize], DIGITS[(byte & 15) as usize]])?;
    }
    output.write_all(b"\"")
}

fn capture_json(output: &mut impl Write, name: &str, capture: Option<&Captured>) -> io::Result<()> {
    write!(output, ",\"{name}_hex\":")?;
    hex(
        output,
        capture.map_or(&[], |capture| capture.bytes.as_slice()),
    )?;
    write!(
        output,
        ",\"{name}_truncated\":{},\"{name}_incomplete\":{}",
        capture.is_some_and(|capture| capture.truncated),
        capture.is_some_and(|capture| capture.incomplete)
    )
}

fn number(value: Option<impl std::fmt::Display>) -> String {
    value.map_or_else(|| "null".into(), |value| value.to_string())
}

fn write_summary(
    output: &mut impl Write,
    jobs: &[Job<'_>],
    config: &Config,
    maximum: usize,
    elapsed: Duration,
    cancel_signal: i32,
    supervisor_error: bool,
) -> io::Result<()> {
    if jobs
        .iter()
        .any(|job| matches!(job.state, State::Queued | State::Starting | State::Running))
    {
        return Err(io::Error::other("unfinished job at summary"));
    }
    let count = |state| jobs.iter().filter(|job| job.state == state).count();
    write!(
        output,
        "{{\"accepted_jobs\":{},\"started_jobs\":{},\"successful_jobs\":{},\"failed_jobs\":{},\"timed_out_jobs\":{},\"cancelled_jobs\":{},\"max_concurrent_jobs\":{maximum},\"elapsed_ms\":{},\"concurrency\":{},\"queue_capacity\":{},\"cancel_signal\":{cancel_signal},\"supervisor_error\":{supervisor_error},\"jobs\":[",
        jobs.len(),
        jobs.iter().filter(|job| job.started).count(),
        count(State::Succeeded),
        count(State::Failed),
        count(State::TimedOut),
        count(State::Cancelled),
        elapsed.as_millis(),
        config.concurrency,
        config.queue_capacity
    )?;
    for (index, job) in jobs.iter().enumerate() {
        if index != 0 {
            output.write_all(b",")?;
        }
        write!(
            output,
            "{{\"id\":{},\"state\":\"{}\",\"started\":{},\"admission_order\":{},\"queue_wait_ms\":{},\"execution_duration_ms\":{},\"pid\":{},\"outcome\":\"{}\",\"code\":{},\"signal\":{}",
            index + 1,
            job.state.name(),
            job.started,
            number(job.admission),
            job.queue_wait.as_millis(),
            number(job.duration.map(|duration| duration.as_millis())),
            number(job.pid),
            job.outcome,
            number(job.report.as_ref().and_then(|report| report.status.code())),
            number(
                job.report
                    .as_ref()
                    .and_then(|report| report.status.signal())
            )
        )?;
        capture_json(
            output,
            "stdout",
            job.report.as_ref().map(|report| &report.stdout),
        )?;
        capture_json(
            output,
            "stderr",
            job.report.as_ref().map(|report| &report.stderr),
        )?;
        output.write_all(b"}")?;
    }
    output.write_all(b"]}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_documented_lifecycle_edges_are_allowed() {
        use State::*;
        let states = [
            Queued, Starting, Running, Succeeded, Failed, TimedOut, Cancelled,
        ];
        let allowed = [
            (Queued, Starting),
            (Queued, Cancelled),
            (Starting, Running),
            (Starting, Failed),
            (Starting, Cancelled),
            (Running, Succeeded),
            (Running, Failed),
            (Running, TimedOut),
            (Running, Cancelled),
        ];
        for from in states {
            for to in states {
                let mut state = from;
                assert_eq!(
                    state.change(to).is_ok(),
                    allowed.contains(&(from, to)),
                    "{from:?} -> {to:?}"
                );
                if !allowed.contains(&(from, to)) {
                    assert_eq!(state, from);
                }
            }
        }
    }
}
