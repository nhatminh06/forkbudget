use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::process::ExitStatusExt;
use std::process::{ChildStderr, ChildStdout, Command, ExitCode, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::linux::{self, Group, Signals};

const CAPTURE_LIMIT: usize = 65536;
const CHILD_TIMEOUT: Duration = Duration::from_secs(2);
const TERMINATION_GRACE: Duration = Duration::from_millis(250);
const DRAIN_GRACE: Duration = Duration::from_millis(250);

struct Capture<R> {
    reader: R,
    bytes: Vec<u8>,
    truncated: bool,
    eof: bool,
}

impl<R: Read + AsFd> Capture<R> {
    fn new(reader: R) -> io::Result<Self> {
        linux::nonblocking(reader.as_fd())?;
        Ok(Self {
            reader,
            bytes: Vec::with_capacity(CAPTURE_LIMIT),
            truncated: false,
            eof: false,
        })
    }

    fn fd(&self) -> Option<BorrowedFd<'_>> {
        (!self.eof).then(|| self.reader.as_fd())
    }

    fn drain(&mut self) -> io::Result<()> {
        if self.eof {
            return Ok(());
        }
        let mut buffer = [0; 8192];
        // Fairness budget: continuous output must not starve signals or the other pipe.
        for _ in 0..8 {
            let count = match self.reader.read(&mut buffer) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            let retain = count.min(CAPTURE_LIMIT - self.bytes.len());
            self.bytes.extend_from_slice(&buffer[..retain]);
            self.truncated |= retain < count;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum Reason {
    Completed,
    Timeout,
    Cancelled(i32),
}

pub struct Captured {
    pub bytes: Vec<u8>,
    pub truncated: bool,
    pub incomplete: bool,
}

impl<R: Read + AsFd> Capture<R> {
    fn complete(self) -> Captured {
        Captured {
            bytes: self.bytes,
            truncated: self.truncated,
            incomplete: !self.eof,
        }
    }
}

pub struct Report {
    pub pid: i32,
    pub status: ExitStatus,
    pub duration: Duration,
    pub cleanup: Duration,
    pub early_cleanup: bool,
    pub reason: Reason,
    pub stdout: Captured,
    pub stderr: Captured,
    pub term_delivered: bool,
    pub kill_delivered: bool,
    pub leader_exited_before_kill: bool,
}

impl Report {
    pub fn outcome(&self) -> &'static str {
        match self.reason {
            Reason::Cancelled(_) => "cancelled",
            Reason::Timeout => "timeout",
            Reason::Completed if self.stdout.incomplete || self.stderr.incomplete => {
                "output_incomplete"
            }
            Reason::Completed if self.status.signal().is_some() => "signal",
            Reason::Completed if self.status.success() => "success",
            Reason::Completed => "nonzero_exit",
        }
    }

    pub fn exit_code(&self) -> u8 {
        match self.reason {
            Reason::Cancelled(signal) => (128 + signal) as u8,
            Reason::Timeout => 124,
            Reason::Completed if self.stdout.incomplete || self.stderr.incomplete => 125,
            Reason::Completed => self.status.signal().map_or_else(
                || self.status.code().unwrap_or(125) as u8,
                |signal| (128 + signal) as u8,
            ),
        }
    }

    fn write_single(&self, run_id: &str) -> io::Result<ExitCode> {
        io::stdout().write_all(&self.stdout.bytes)?;
        io::stderr().write_all(&self.stderr.bytes)?;
        let pid = self.pid;
        let outcome = self.outcome();
        let cancel_signal = match self.reason {
            Reason::Cancelled(signal) => signal,
            _ => 0,
        };
        writeln!(
            io::stderr(),
            "\nforkbudget run_id={run_id} pid={pid} pgid={pid} outcome={outcome} code={} signal={} cancel_signal={cancel_signal} term_delivered={} kill_delivered={} leader_exited_before_kill={} observation=waitid_wnowait duration_ms={} stdout_bytes={} stdout_truncated={} stdout_incomplete={} stderr_bytes={} stderr_truncated={} stderr_incomplete={}",
            self.status
                .code()
                .map_or_else(|| "none".into(), |code| code.to_string()),
            self.status
                .signal()
                .map_or_else(|| "none".into(), |signal| signal.to_string()),
            self.term_delivered,
            self.kill_delivered,
            self.leader_exited_before_kill,
            self.duration.as_millis(),
            self.stdout.bytes.len(),
            self.stdout.truncated,
            self.stdout.incomplete,
            self.stderr.bytes.len(),
            self.stderr.truncated,
            self.stderr.incomplete,
        )?;
        Ok(ExitCode::from(self.exit_code()))
    }
}

pub struct StartFailure {
    pub error: io::Error,
    pub spawned: bool,
    pub pid: Option<i32>,
}

pub struct Execution<'a> {
    group: Group<'a>,
    stdout: Capture<ChildStdout>,
    stderr: Capture<ChildStderr>,
    started: Instant,
    reason: Option<Reason>,
    kill_at: Option<Instant>,
    drain_until: Option<Instant>,
    term_delivered: bool,
    kill_delivered: bool,
    leader_exited_before_kill: bool,
    ready: bool,
    early_cleanup: bool,
}

impl<'a> Execution<'a> {
    pub fn start(
        program: &OsStr,
        args: impl IntoIterator<Item = OsString>,
        signals: &'a Signals,
        started: Instant,
    ) -> Result<Self, StartFailure> {
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Self::start_prepared(&mut command, signals, started, |_| Ok(()))
    }

    pub fn start_prepared(
        command: &mut Command,
        signals: &'a Signals,
        started: Instant,
        prepare: impl FnOnce(&mut Group<'a>) -> io::Result<()>,
    ) -> Result<Self, StartFailure> {
        let mut group = Group::spawn(command, signals).map_err(|error| StartFailure {
            error,
            spawned: false,
            pid: None,
        })?;
        let pid = group.id();
        prepare(&mut group).map_err(|error| StartFailure {
            error,
            spawned: true,
            pid: Some(pid),
        })?;
        let pipes = (|| -> io::Result<_> {
            Ok((
                Capture::new(group.stdout()?)?,
                Capture::new(group.stderr()?)?,
            ))
        })();
        let (stdout, stderr) = pipes.map_err(|error| StartFailure {
            error,
            spawned: true,
            pid: Some(pid),
        })?;
        Ok(Self {
            group,
            stdout,
            stderr,
            started,
            reason: None,
            kill_at: None,
            drain_until: None,
            term_delivered: false,
            kill_delivered: false,
            leader_exited_before_kill: false,
            ready: false,
            early_cleanup: false,
        })
    }

    pub fn id(&self) -> i32 {
        self.group.id()
    }

    pub fn running(&self) -> bool {
        self.reason.is_none()
    }

    pub fn fds(&self) -> [Option<BorrowedFd<'_>>; 2] {
        [self.stdout.fd(), self.stderr.fd()]
    }

    pub fn step(&mut self, request: i32) -> io::Result<bool> {
        self.advance(request, || None)
    }

    pub fn step_constrained(
        &mut self,
        request: i32,
        job: &crate::cgroup::OwnedChild<'_>,
    ) -> io::Result<bool> {
        self.advance(request, || job.populated().ok())
    }

    fn advance(
        &mut self,
        request: i32,
        populated: impl FnOnce() -> Option<bool>,
    ) -> io::Result<bool> {
        if self.ready {
            return Ok(true);
        }
        self.stdout.drain()?;
        self.stderr.drain()?;
        let exited = self.group.exited()?;
        let now = Instant::now();
        if self.reason.is_none() {
            self.reason = if request != 0 {
                Some(Reason::Cancelled(request))
            } else if exited {
                Some(Reason::Completed)
            } else if now >= self.started + CHILD_TIMEOUT {
                Some(Reason::Timeout)
            } else {
                None
            };
            if self.reason.is_some() {
                self.term_delivered = self.group.signal(libc::SIGTERM)?;
                self.kill_at = Some(now + TERMINATION_GRACE);
            }
        }
        if self.drain_until.is_none()
            && let Some(deadline) = self.kill_at
        {
            let drained = self.stdout.eof && self.stderr.eof;
            // The lease is still open. Only a verified empty owned hierarchy
            // can shorten a normal exit's grace, and the final sweep still runs.
            let early = now < deadline
                && exited
                && drained
                && self
                    .reason
                    .is_some_and(|reason| early_cleanup(reason, exited, drained, populated()));
            if now >= deadline || early {
                self.early_cleanup = early;
                self.leader_exited_before_kill = exited;
                self.kill_delivered = self.group.signal(libc::SIGKILL)?;
                self.drain_until = Some(now + DRAIN_GRACE);
            }
        }
        self.ready = self.drain_until.is_some_and(|deadline| {
            exited && ((self.stdout.eof && self.stderr.eof) || now >= deadline)
        });
        Ok(self.ready)
    }

    pub fn finish(mut self) -> io::Result<Report> {
        if !self.ready {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "execution is not ready to reap",
            ));
        }
        let pid = self.group.id();
        let status = self.group.reap()?;
        let cleanup_start = self
            .kill_at
            .ok_or_else(|| io::Error::other("missing termination deadline"))?
            - TERMINATION_GRACE;
        Ok(Report {
            pid,
            status,
            duration: self.started.elapsed(),
            cleanup: cleanup_start.elapsed(),
            early_cleanup: self.early_cleanup,
            reason: self
                .reason
                .ok_or_else(|| io::Error::other("missing termination reason"))?,
            stdout: self.stdout.complete(),
            stderr: self.stderr.complete(),
            term_delivered: self.term_delivered,
            kill_delivered: self.kill_delivered,
            leader_exited_before_kill: self.leader_exited_before_kill,
        })
    }
}

pub fn run(program: &OsStr, args: impl IntoIterator<Item = OsString>) -> io::Result<ExitCode> {
    let run_id = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let started = Instant::now();
    let signals = match Signals::install() {
        Ok(signals) => signals,
        Err(error) => {
            writeln!(
                io::stderr(),
                "forkbudget run_id={run_id} outcome=setup_error error_kind={:?}",
                error.kind()
            )?;
            return Ok(ExitCode::from(125));
        }
    };
    let mut execution = match Execution::start(program, args, &signals, started) {
        Ok(execution) => execution,
        Err(failure) => {
            let outcome = if failure.spawned {
                "io_error"
            } else {
                "spawn_error"
            };
            writeln!(
                io::stderr(),
                "forkbudget run_id={run_id} outcome={outcome} error_kind={:?} duration_ms={}",
                failure.error.kind(),
                started.elapsed().as_millis()
            )?;
            return Ok(ExitCode::from(if failure.spawned {
                125
            } else if failure.error.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            }));
        }
    };
    let progress = (|| -> io::Result<()> {
        while !execution.step(signals.cancellation())? {
            linux::poll(&execution.fds())?;
        }
        Ok(())
    })();
    let result = match progress {
        Ok(()) => execution.finish(),
        Err(error) => {
            drop(execution);
            Err(error)
        }
    };
    match result {
        Ok(report) => report.write_single(&run_id),
        Err(error) => {
            writeln!(
                io::stderr(),
                "\nforkbudget run_id={run_id} outcome=io_error error_kind={:?}",
                error.kind()
            )?;
            Ok(ExitCode::from(125))
        }
    }
}

fn early_cleanup(reason: Reason, exited: bool, drained: bool, population: Option<bool>) -> bool {
    matches!(reason, Reason::Completed) && exited && drained && population == Some(false)
}

#[cfg(test)]
mod cleanup_tests {
    use super::*;
    #[test]
    fn early_cleanup_requires_all_three_observations() {
        for exited in [true, false] {
            for drained in [true, false] {
                for population in [Some(true), Some(false), None] {
                    assert_eq!(
                        early_cleanup(Reason::Completed, exited, drained, population),
                        exited && drained && population == Some(false)
                    );
                }
            }
        }
        for reason in [Reason::Timeout, Reason::Cancelled(libc::SIGTERM)] {
            assert!(!early_cleanup(reason, true, true, Some(false)));
        }
    }
}
