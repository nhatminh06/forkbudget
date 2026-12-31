//! Linux-only unsafe boundary. One CLI run owns the signal guard and child lease.

#[cfg(not(target_os = "linux"))]
compile_error!("ForkBudget currently requires Linux");

use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

static CANCEL: AtomicI32 = AtomicI32::new(0);
static SIGNALS_INSTALLED: AtomicBool = AtomicBool::new(false);

extern "C" fn request_cancellation(signal: libc::c_int) {
    // Native lock-free atomic only: no allocation, locks, I/O, errno or unwinding.
    let _ = CANCEL.compare_exchange(0, signal, Ordering::Relaxed, Ordering::Relaxed);
}

pub struct Signals {
    previous: Vec<(libc::c_int, libc::sigaction)>,
    mask: Option<libc::sigset_t>,
    _thread: PhantomData<Rc<()>>, // Saved thread masks must be restored on this thread.
}

impl Signals {
    pub fn install() -> io::Result<Self> {
        if SIGNALS_INSTALLED
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "signal guard already installed",
            ));
        }
        CANCEL.store(0, Ordering::Relaxed);
        let mut guard = Self {
            previous: Vec::with_capacity(3),
            mask: None,
            _thread: PhantomData,
        };
        // SAFETY: sigset_t/sigaction are C integer/pointer aggregates; zero is valid.
        let mut cancellation_set: libc::sigset_t = unsafe { std::mem::zeroed() };
        // SAFETY: all set pointers are live, writable and correctly sized; signals valid.
        unsafe {
            check(libc::sigemptyset(&mut cancellation_set))?;
            check(libc::sigaddset(&mut cancellation_set, libc::SIGINT))?;
            check(libc::sigaddset(&mut cancellation_set, libc::SIGTERM))?;
        }
        for signal in [libc::SIGCHLD, libc::SIGINT, libc::SIGTERM] {
            // SAFETY: these C aggregates contain no Rust references or invalid zero enum.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: same aggregate invariant; sigaction writes the previous disposition.
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_mask = cancellation_set;
            if signal == libc::SIGCHLD {
                // Never auto-reap: the waitable leader is our numeric group-identity lease.
                action.sa_sigaction = libc::SIG_DFL;
            } else {
                action.sa_sigaction = request_cancellation as *const () as libc::sighandler_t;
                action.sa_flags = libc::SA_RESTART;
            }
            // SAFETY: handler has C ABI, static lifetime, signal-safe body; pointers valid.
            check(unsafe { libc::sigaction(signal, &action, &mut old) })?;
            guard.previous.push((signal, old));
        }
        // SAFETY: sigset_t has a valid zero representation and is writable below.
        let mut old_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        // SAFETY: sets are initialized and correctly sized. pthread_sigmask affects
        // only this thread, including when this boundary is tested by the Rust harness.
        let error =
            unsafe { libc::pthread_sigmask(libc::SIG_UNBLOCK, &cancellation_set, &mut old_mask) };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error));
        }
        guard.mask = Some(old_mask);
        Ok(guard)
    }

    pub fn cancellation(&self) -> i32 {
        CANCEL.load(Ordering::Relaxed)
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for (signal, action) in self.previous.iter().rev() {
            // SAFETY: saved kernel dispositions remain valid; all Group borrows ended.
            let _ = unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
        }
        if let Some(mask) = &self.mask {
            // SAFETY: initialized saved mask; !Send/!Sync keeps this guard on its thread.
            let _ = unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, mask, std::ptr::null_mut()) };
        }
        SIGNALS_INSTALLED.store(false, Ordering::Release);
    }
}

pub struct Group<'a> {
    child: Child,
    id: libc::pid_t,
    signals_open: bool,
    _signals: &'a Signals,
}

impl<'a> Group<'a> {
    pub fn spawn(command: &mut Command, signals: &'a Signals) -> io::Result<Self> {
        let child = command.process_group(0).spawn()?;
        // Linux child PIDs are positive pid_t values; the group is set before exec.
        let id = child.id() as libc::pid_t;
        Ok(Self {
            child,
            id,
            signals_open: true,
            _signals: signals,
        })
    }

    pub fn id(&self) -> i32 {
        self.id
    }

    pub fn stdout(&mut self) -> io::Result<ChildStdout> {
        self.child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("stdout pipe missing"))
    }

    pub fn stderr(&mut self) -> io::Result<ChildStderr> {
        self.child
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("stderr pipe missing"))
    }

    pub fn stdin(&mut self) -> io::Result<std::process::ChildStdin> {
        self.child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("startup pipe missing"))
    }
    pub fn attach(&mut self, group: &crate::cgroup::OwnedChild<'_>) -> io::Result<()> {
        self.validate()?;
        if self.exited()? {
            return Err(io::Error::other("startup helper exited before attachment"));
        }
        group.attach_waitable_pid(self.id as u32)
    }
    fn validate(&self) -> io::Result<()> {
        // SAFETY: getpgrp takes no pointers and only queries this process.
        let supervisor_group = unsafe { libc::getpgrp() };
        if !self.signals_open
            || self.id <= 1
            || self.id != self.child.id() as i32
            || self.id == supervisor_group
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "group lease is closed or invalid",
            ));
        }
        Ok(())
    }

    pub fn exited(&mut self) -> io::Result<bool> {
        self.validate()?;
        // SAFETY: zero initializes si_pid for WNOHANG; siginfo_t is a C aggregate.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: the positive PID belongs to our unreaped child; writable siginfo is
        // correctly sized. SIGCHLD default and the single reaper are pinned by Signals.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                self.id as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ECHILD) {
                self.signals_open = false;
            }
            if error.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(error);
        }
        // SAFETY: waitid's initialized SIGCHLD layout (or zero WNOHANG result) has si_pid.
        Ok(unsafe { info.si_pid() } == self.id)
    }

    pub fn signal(&mut self, signal: libc::c_int) -> io::Result<bool> {
        self.validate()?;
        self.exited()?; // Confirm waitability without releasing the PID, even on fast exits.
        // SAFETY: id > 1 and not the supervisor group; no reap occurred since spawn.
        // This lease is the only reaper, so -id cannot name a recycled unrelated group.
        let result = unsafe { libc::kill(-self.id, signal) };
        if result == 0 {
            return Ok(true); // Delivery to at least one member, not proof of group exit.
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(false)
        } else {
            Err(error)
        }
    }

    pub fn reap(&mut self) -> io::Result<ExitStatus> {
        self.validate()?;
        self.signals_open = false; // Irreversible: no group signal after any reaping attempt.
        self.child.wait()
    }
}

impl Drop for Group<'_> {
    fn drop(&mut self) {
        if self.signals_open {
            let _ = self.signal(libc::SIGKILL);
            self.signals_open = false;
            let _ = self.child.wait();
        }
    }
}

pub fn nonblocking(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: fd is borrowed and remains open; fcntl receives the correct integer ABI.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    check(flags)?;
    // SAFETY: same valid descriptor; only the owned read end's status flags are changed.
    check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) })
}

pub fn poll(readers: &[Option<BorrowedFd<'_>>]) -> io::Result<()> {
    if readers.len() > 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many polled streams",
        ));
    }
    let mut descriptors: Vec<_> = readers
        .iter()
        .map(|fd| libc::pollfd {
            fd: fd.map_or(-1, |fd| fd.as_raw_fd()), // poll explicitly ignores negative fds.
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    // SAFETY: at most eight initialized pollfd entries; borrowed descriptors stay open.
    // Empty slices have nfds=0 and are not dereferenced by poll. Five-ms
    // timeout permits cancellation checks even if a signal arrives just before poll.
    let result = unsafe {
        libc::poll(
            descriptors.as_mut_ptr(),
            descriptors.len() as libc::nfds_t,
            5,
        )
    };
    if result == -1 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    if descriptors
        .iter()
        .any(|fd| fd.revents & libc::POLLNVAL != 0)
    {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    Ok(())
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn owned_lease_preserves_waitability_and_rejects_invalid_or_stale_signals() {
        let signals = Signals::install().unwrap();
        let mut command = Command::new("/usr/bin/sleep");
        command.arg("0.05");
        let mut group = Group::spawn(&mut command, &signals).unwrap();
        assert_eq!(
            group.signal(i32::MAX).unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
        let valid = group.id;
        for invalid in [0, 1, -1] {
            group.id = invalid;
            assert_eq!(
                group.signal(libc::SIGKILL).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        group.id = valid;
        group.signal(libc::SIGKILL).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !group.exited().unwrap() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(group.exited().unwrap()); // WNOWAIT must allow repeated observation.
        let stat = std::fs::read_to_string(format!("/proc/{valid}/stat")).unwrap();
        assert!(
            stat.rsplit_once(')')
                .unwrap()
                .1
                .trim_start()
                .starts_with('Z')
        );
        group.signal(libc::SIGKILL).unwrap(); // Last signal while the leader is still pinned.
        group.reap().unwrap();
        assert_eq!(
            group.signal(libc::SIGKILL).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let mut command = Command::new("/usr/bin/true");
        let mut externally_reaped = Group::spawn(&mut command, &signals).unwrap();
        let mut status = 0;
        // SAFETY: test-only external reap of this exact independently owned child;
        // valid output pointer. No process is signalled or selected by a broad scan.
        assert_eq!(
            unsafe { libc::waitpid(externally_reaped.id, &mut status, 0) },
            externally_reaped.id
        );
        assert_eq!(
            externally_reaped.exited().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
        assert_eq!(
            externally_reaped.signal(libc::SIGKILL).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

// Cgroup filesystem boundary. These helpers never infer delegated authority.
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

#[derive(Debug)]
pub struct Directory(File);

fn relative(path: &Path) -> io::Result<CString> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a relative path without parent traversal",
        ));
    }
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))
}

fn secure_open(
    parent: BorrowedFd<'_>,
    path: &Path,
    directory: bool,
    no_xdev: bool,
) -> io::Result<File> {
    secure_open_number(parent, path, directory, no_xdev, libc::SYS_openat2, false)
}

fn secure_open_number(
    parent: BorrowedFd<'_>,
    path: &Path,
    directory: bool,
    no_xdev: bool,
    number: libc::c_long,
    writable: bool,
) -> io::Result<File> {
    let path = relative(path)?;
    // SAFETY: open_how is an integer-only C aggregate; zero initializes extensions.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_CLOEXEC
        | if writable {
            libc::O_WRONLY
        } else {
            libc::O_RDONLY
        }
        | libc::O_NONBLOCK
        | if directory { libc::O_DIRECTORY } else { 0 }) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    if no_xdev {
        how.resolve |= libc::RESOLVE_NO_XDEV;
    }
    // SAFETY: borrowed parent stays open, C string and initialized how are live;
    // argument layout/size match the cached Linux ABI. number is SYS_openat2,
    // or -1 only in the ENOSYS test (no valid syscall). No fd is owned on failure.
    let fd = unsafe {
        libc::syscall(
            number,
            parent.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat2 returns a fresh, solely-owned closeable descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    Ok(File::from(owned))
}

impl Directory {
    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute directory required",
            ));
        }
        let root = File::open("/")?;
        let relative = path.strip_prefix("/").map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "absolute directory required")
        })?;
        Ok(Self(secure_open(
            root.as_fd(),
            if relative.as_os_str().is_empty() {
                Path::new(".")
            } else {
                relative
            },
            true,
            false,
        )?))
    }
    pub fn child(&self, path: &Path) -> io::Result<Self> {
        Ok(Self(secure_open(self.0.as_fd(), path, true, true)?))
    }
    pub fn file(&self, path: &Path) -> io::Result<File> {
        let file = secure_open(self.0.as_fd(), path, false, true)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected regular file",
            ));
        }
        Ok(file)
    }
    pub fn membership_writer(&self) -> io::Result<File> {
        self.control_writer("cgroup.procs")
    }
    pub fn control_writer(&self, name: &str) -> io::Result<File> {
        if ![
            "cgroup.procs",
            "cgroup.subtree_control",
            "cpu.max",
            "memory.max",
            "memory.high",
            "memory.swap.max",
            "pids.max",
        ]
        .contains(&name)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported cgroup control file",
            ));
        }
        let file = secure_open_number(
            self.0.as_fd(),
            Path::new(name),
            false,
            true,
            libc::SYS_openat2,
            true,
        )?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected regular cgroup control",
            ));
        }
        Ok(file)
    }
    pub fn descriptor(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
    /// Only while the trusted, attached helper waits after pivot_root and
    /// before the exec token. The private procfs magic link is intentional:
    /// it pins the mount past child exit without exposing any host data fd.
    pub fn isolated_work(pid: i32) -> io::Result<Self> {
        Self::bounded_view(
            File::open(format!("/proc/{pid}/root/work"))?,
            libc::TMPFS_MAGIC,
        )
    }
    pub fn overlay_work(pid: i32, pin: i32) -> io::Result<(Self, Self)> {
        if pin < 3 {
            return Err(io::Error::other("invalid overlay pin"));
        }
        // Only at the same authenticated pre-exec barrier as isolated_work.
        let backing = Self::bounded_view(
            File::open(format!("/proc/{pid}/fd/{pin}"))?,
            libc::TMPFS_MAGIC,
        )?;
        let merged = Self::bounded_view(
            File::open(format!("/proc/{pid}/root/work"))?,
            libc::OVERLAYFS_SUPER_MAGIC,
        )?;
        Ok((merged, backing))
    }
    fn bounded_view(file: File, kind: libc::c_long) -> io::Result<Self> {
        let work = Self(file);
        let m = work.metadata()?;
        // SAFETY: initialized integer-only output buffer and a live directory fd.
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: fstatfs writes only the supplied statfs, retaining no pointer.
        check(unsafe { libc::fstatfs(work.0.as_raw_fd(), &mut stat) })?;
        if !m.is_dir()
            || stat.f_type != kind
            || (stat.f_blocks as u64).saturating_mul(stat.f_bsize as u64) != 8 * 1024 * 1024
            || stat.f_files != 64
            || m.uid() != current_ids().0
            || m.mode() & 0o7777 != 0o700
        {
            return Err(io::Error::other(
                "expected new private bounded workspace tmpfs",
            ));
        }
        Ok(work)
    }
    pub fn try_lock(&self) -> io::Result<()> {
        self.0.try_lock().map_err(Into::into)
    }
    pub fn unlock(&self) -> io::Result<()> {
        self.0.unlock()
    }
    pub fn sync_all(&self) -> io::Result<()> {
        self.0.sync_all()
    }
    pub fn available_bytes(&self) -> io::Result<u64> {
        // SAFETY: fstatvfs writes the initialized output structure for this live fd.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        check(unsafe { libc::fstatvfs(self.0.as_raw_fd(), &mut stat) })?;
        Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
    }
    pub fn publish(&self, from: &Path, to: &Path, replace_owned: bool) -> io::Result<()> {
        self.publish_into(from, self, to, replace_owned)
    }
    pub fn publish_into(
        &self,
        from: &Path,
        target: &Directory,
        to: &Path,
        replace_owned: bool,
    ) -> io::Result<()> {
        let from = single_component(from)?;
        let to = single_component(to)?;
        let flags = if replace_owned {
            libc::RENAME_EXCHANGE
        } else {
            libc::RENAME_NOREPLACE
        };
        // SAFETY: both single-component C strings and the common pinned parent
        // remain live. Exchange retains the displaced tree for verified cleanup.
        check(unsafe {
            libc::renameat2(
                self.0.as_raw_fd(),
                from.as_ptr(),
                target.0.as_raw_fd(),
                to.as_ptr(),
                flags,
            )
        })
    }
    pub fn metadata(&self) -> io::Result<std::fs::Metadata> {
        self.0.metadata()
    }
    pub fn create_file(&self, name: &Path) -> io::Result<File> {
        let name = single_component(name)?;
        // SAFETY: pinned directory, checked one-component C string; exclusive create.
        let fd = unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                0o700,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful openat returned a fresh uniquely owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
    pub fn unlink_file(&self, name: &Path) -> io::Result<()> {
        let name = single_component(name)?;
        // SAFETY: pinned directory and checked relative name; no recursive deletion.
        check(unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) })
    }
    pub fn identity(&self) -> io::Result<(u64, u64)> {
        let m = self.0.metadata()?;
        Ok((m.dev(), m.ino()))
    }
    pub fn is_cgroup2(&self) -> io::Result<bool> {
        // SAFETY: statfs is a C aggregate with valid zero representation.
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: fd is live and stat points to writable, correctly sized storage.
        check(unsafe { libc::fstatfs(self.0.as_raw_fd(), &mut stat) })?;
        Ok(stat.f_type == libc::CGROUP2_SUPER_MAGIC)
    }
    pub fn mkdir(&self, name: &Path) -> io::Result<()> {
        let name = single_component(name)?;
        // SAFETY: live borrowed directory and NUL-terminated relative name; fixed mode.
        check(unsafe { libc::mkdirat(self.0.as_raw_fd(), name.as_ptr(), 0o700) })
    }
    pub fn rmdir(&self, name: &Path) -> io::Result<()> {
        let name = single_component(name)?;
        // SAFETY: live directory and C string; AT_REMOVEDIR forbids file unlinking.
        check(unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) })
    }
}

fn single_component(path: &Path) -> io::Result<CString> {
    if path.as_os_str().as_bytes().contains(&b'/')
        || path.components().count() != 1
        || !matches!(path.components().next(), Some(Component::Normal(_)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "one normal directory name required",
        ));
    }
    relative(path)
}
#[cfg(test)]
mod filesystem_tests {
    use super::*;
    #[test]
    fn unsupported_secure_open_has_no_fallback() {
        let root = File::open("/").unwrap();
        assert_eq!(
            secure_open_number(root.as_fd(), Path::new("tmp"), true, false, -1, false)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOSYS)
        );
    }
}

/// Independent deadline for the opt-in, single-threaded diagnostic fixture.
pub fn probe_alarm() {
    // SAFETY: alarm has no pointers; installs a five-second timer only in the
    // fresh diagnostic process before it blocks. SIGALRM has default disposition.
    unsafe {
        libc::alarm(5);
    }
}

/// Used only by the single-threaded constrained launch to pass an exec-error
/// pipe into the fresh trusted helper. Successful workload exec closes it.
pub fn exec_channel_inherit(fd: BorrowedFd<'_>, inherit: bool) -> io::Result<()> {
    raw_cloexec(fd.as_raw_fd(), !inherit)
}
pub fn raw_cloexec(fd: i32, enabled: bool) -> io::Result<()> {
    if fd < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "private status fd required",
        ));
    }
    // SAFETY: fcntl receives integer arguments; invalid fds yield EBADF. This
    // changes flags only, without creating or duplicating descriptor ownership.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    check(flags)?;
    // SAFETY: same fd/ABI; known FD_CLOEXEC flag and integer flags argument.
    check(unsafe {
        libc::fcntl(
            fd,
            libc::F_SETFD,
            if enabled {
                flags | libc::FD_CLOEXEC
            } else {
                flags & !libc::FD_CLOEXEC
            },
        )
    })
}
pub fn write_exec_status(fd: i32, bytes: &[u8]) -> io::Result<()> {
    if fd < 3 || bytes.len() > 6 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid private exec record",
        ));
    }
    // SAFETY: bytes is a live readable slice; write does not take descriptor
    // ownership. The private inherited helper pipe has no Rust owning wrapper.
    // Invalid descriptors yield EBADF; no raw-pointer result is retained.
    let count = loop {
        let result = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if result < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        break result as usize;
    };
    if count != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial private exec record",
        ));
    }
    Ok(())
}
pub fn report_exec_error(fd: i32, errno: i32) {
    let _ = write_exec_status(fd, &errno.to_ne_bytes());
}

pub fn report_helper_error(fd: i32, stage: u8, errno: i32) {
    let mut record = [0; 6];
    record[0] = b'X';
    record[1] = stage;
    record[2..].copy_from_slice(&errno.to_ne_bytes());
    let _ = write_exec_status(fd, &record);
}

/// One-way exec readiness/error channel. Both ends start close-on-exec;
/// only the trusted helper's writer is explicitly inherited for one spawn.
pub fn exec_channel() -> io::Result<(File, File)> {
    let mut fds = [-1; 2];
    // SAFETY: fds points to two writable ints. On success pipe2 returns distinct
    // fresh descriptors owned only here; on failure none are adopted.
    check(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) })?;
    // SAFETY: each successful pipe endpoint is adopted exactly once and closes
    // via OwnedFd/File RAII, including if later setup fails.
    let reader = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: distinct fresh writer endpoint, same sole-ownership argument.
    let writer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((File::from(reader), File::from(writer)))
}

pub fn current_ids() -> (u32, u32) {
    // SAFETY: scalar identity calls have no pointer arguments or side effects.
    unsafe { (libc::getuid(), libc::getgid()) }
}

/// Runs only in the explicitly opted-in fresh helper after verified attachment.
/// No caller in ordinary tests invokes these namespace/mount operations.
pub fn isolate_workspace(
    fd: i32,
    phase: &mut u8,
    lower: Option<i32>,
) -> io::Result<Option<Directory>> {
    let mut backing = None;
    use crate::isolation::Stage;
    use std::os::unix::fs::MetadataExt;
    let old_user = std::fs::metadata("/proc/self/ns/user")?.ino();
    let old_mount = std::fs::metadata("/proc/self/ns/mnt")?.ino();
    let (uid, gid) = current_ids();
    crate::isolation::establish(|stage| {
        *phase = stage as u8;
        eprintln!("forkbudget isolation_setup={stage:?}");
        match stage {
            Stage::User => {
                // SAFETY: single-threaded fresh helper, fixed supported namespace flag.
                check(unsafe { libc::unshare(libc::CLONE_NEWUSER) })
            }
            Stage::Mapping => {
                std::fs::write("/proc/self/setgroups", b"deny")?;
                let u = format!("0 {uid} 1\n");
                let g = format!("0 {gid} 1\n");
                std::fs::write("/proc/self/uid_map", &u)?;
                std::fs::write("/proc/self/gid_map", &g)?;
                for (p, expected) in [("/proc/self/uid_map", uid), ("/proc/self/gid_map", gid)] {
                    let text = std::fs::read_to_string(p)?;
                    let parsed = text
                        .split_whitespace()
                        .map(str::parse::<u32>)
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(io::Error::other)?;
                    if parsed != [0, expected, 1] {
                        return Err(io::Error::other("single self-ID map verification failed"));
                    }
                }
                Ok(())
            }
            Stage::Mount => {
                // SAFETY: only helper receives a new mount namespace, after user mapping.
                check(unsafe { libc::unshare(libc::CLONE_NEWNS) })?;
                *phase = 5; // MountPrivate: fixed diagnostic code, not a new operation.
                mount(c"", c"/", c"", libc::MS_REC | libc::MS_PRIVATE, c"")?;
                *phase = Stage::Mount as u8;
                if std::fs::metadata("/proc/self/ns/user")?.ino() == old_user
                    || std::fs::metadata("/proc/self/ns/mnt")?.ino() == old_mount
                {
                    return Err(io::Error::other("namespace identity did not change"));
                }
                // SAFETY: fd is the inherited, pinned owned workspace directory.
                check(unsafe { libc::fchdir(fd) })?;
                let path = std::env::current_dir()?;
                let pinned = std::fs::metadata(".")?;
                crate::isolation::bind_workspace_view(
                    || {
                        // The inherited fd pins the previous namespace's mount;
                        // absolute lookup enters this namespace before binding.
                        // Repeat after binding to enter the new stacked root.
                        std::env::set_current_dir(&path)?;
                        let resolved = std::fs::metadata(".")?;
                        if (pinned.dev(), pinned.ino()) != (resolved.dev(), resolved.ino()) {
                            return Err(io::Error::other("workspace root replaced while mounting"));
                        }
                        Ok(())
                    },
                    || {
                        *phase = 6; // RootBind.
                        mount(c".", c".", c"", libc::MS_BIND, c"")
                    },
                )?;
                *phase = 7; // RootReadonlyRemount.
                // Preserve inherited restrictions/atime policy; unprivileged
                // remounts cannot clear flags locked by the parent namespace.
                // SAFETY: statvfs is a C output aggregate; valid writable storage.
                let mut inherited: libc::statvfs = unsafe { std::mem::zeroed() };
                // SAFETY: fixed existing C path and correctly sized output object.
                check(unsafe { libc::statvfs(c".".as_ptr(), &mut inherited) })?;
                mount(c"", c".", c"", readonly_bind_flags(inherited.f_flag), c"")?;
                *phase = 8; // WorkspaceTmpfs.
                mount(
                    c"tmpfs",
                    c"work",
                    c"tmpfs",
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    c"size=8388608,nr_inodes=64,mode=0700",
                )?;
                if let Some(source) = lower {
                    *phase = 9;
                    let started = std::time::Instant::now();
                    backing = Some(private_overlay(source)?);
                    eprintln!(
                        "forkbudget overlay_mount_ns={}",
                        started.elapsed().as_nanos()
                    );
                }
                Ok(())
            }
            Stage::Root => {
                // SAFETY: both C paths live; new root is a private bind mount with
                // owned empty oldroot directory, no arbitrary workload has executed.
                let result = unsafe {
                    libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c"oldroot".as_ptr())
                };
                if result < 0 {
                    return Err(io::Error::last_os_error());
                }
                std::env::set_current_dir("/")?;
                // SAFETY: fixed old-root mount, detached only in private namespace.
                check(unsafe { libc::umount2(c"/oldroot".as_ptr(), libc::MNT_DETACH) })?;
                std::env::set_current_dir("/work")?;
                // SAFETY: integer-only C output aggregates, valid writable storage.
                let mut root: libc::statvfs = unsafe { std::mem::zeroed() };
                // SAFETY: initialized writable aggregate and fixed existing C path.
                check(unsafe { libc::statvfs(c"/".as_ptr(), &mut root) })?;
                // SAFETY: statfs output is a valid zero-initialized C aggregate.
                let mut work: libc::statfs = unsafe { std::mem::zeroed() };
                // SAFETY: fixed live path and correctly sized output storage.
                check(unsafe { libc::statfs(c"/work".as_ptr(), &mut work) })?;
                if root.f_flag & libc::ST_RDONLY == 0
                    || work.f_type
                        != if lower.is_some() {
                            libc::OVERLAYFS_SUPER_MAGIC
                        } else {
                            libc::TMPFS_MAGIC
                        }
                    || (work.f_blocks as u64).saturating_mul(work.f_bsize as u64) > 8388608
                {
                    return Err(io::Error::other(
                        "readonly root or bounded tmpfs verification failed",
                    ));
                }
                if std::path::Path::new("/oldroot/etc").exists()
                    || std::path::Path::new("/proc").exists()
                {
                    return Err(io::Error::other("old root still reachable"));
                }
                Ok(())
            }
            Stage::Finalize => {
                // SAFETY: prctl integer arguments use libc c_ulong ABI. NOROOT and
                // its lock prevent uid 0 regaining namespace capabilities at exec.
                check(unsafe {
                    libc::prctl(
                        libc::PR_SET_SECUREBITS,
                        3 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    )
                })?;
                // SAFETY: irreversible no_new_privs applies only to this helper.
                check(unsafe {
                    libc::prctl(
                        libc::PR_SET_NO_NEW_PRIVS,
                        1 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    )
                })?;
                #[repr(C)]
                struct Header {
                    version: u32,
                    pid: i32,
                }
                #[repr(C)]
                #[derive(Clone, Copy)]
                struct Data {
                    effective: u32,
                    permitted: u32,
                    inheritable: u32,
                }
                let header = Header {
                    version: 0x20080522,
                    pid: 0,
                };
                let data = [Data {
                    effective: 0,
                    permitted: 0,
                    inheritable: 0,
                }; 2];
                // SAFETY: Linux v3 capset ABI is header plus two initialized data rows.
                let result = unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) };
                if result < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: mark nonstdio fds CLOEXEC, including pinned old-view fds;
                // status fd remains writable until exec closes it atomically.
                check(unsafe { libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) })
            }
        }
    })?;
    Ok(backing)
}

const LAYER_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
// Fixed relative names only. No caller path, escaping or separator parsing.
const OVERLAY_OPTIONS:&std::ffi::CStr=c"lowerdir=work/lower,upperdir=work/upper,workdir=work/scratch,userxattr,index=off,metacopy=off,redirect_dir=nofollow";
fn mount(
    src: &std::ffi::CStr,
    dst: &std::ffi::CStr,
    kind: &std::ffi::CStr,
    flags: libc::c_ulong,
    options: &std::ffi::CStr,
) -> io::Result<()> {
    // SAFETY: all arguments are live terminated strings, copied synchronously.
    check(unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            kind.as_ptr(),
            flags,
            options.as_ptr().cast(),
        )
    })
}

// Called only after fresh user and mount identities, recursive MS_PRIVATE,
// private read-only root and the bounded job tmpfs, in that order.
fn private_overlay(fd: i32) -> io::Result<Directory> {
    let pin = format!("/proc/self/fd/{fd}");
    let expected = std::fs::metadata(&pin)?;
    // Resolve in the new namespace, independently of the inherited mount view.
    let lower = Directory::open(&std::fs::read_link(pin)?)?;
    if lower.identity()? != (expected.dev(), expected.ino()) {
        return Err(io::Error::other("lower replaced"));
    }
    let layer = Directory(File::open("work")?);
    for name in ["lower", "upper", "scratch"] {
        layer.mkdir(Path::new(name))?;
    }
    let upper = layer.child(Path::new("upper"))?;
    let scratch = layer.child(Path::new("scratch"))?;
    if upper.identity()? == scratch.identity()?
        || upper.metadata()?.dev() != scratch.metadata()?.dev()
        || !crate::workspace::overlay::empty_pair(&upper, &scratch)?
    {
        return Err(io::Error::other(
            "fresh distinct upper and scratch on one tmpfs required",
        ));
    }
    // The bind has constant target and a kernel-generated numeric fd path.
    let src = CString::new(format!("/proc/self/fd/{}", lower.descriptor().as_raw_fd()))?;
    mount(&src, c"work/lower", c"", libc::MS_BIND, c"")?;
    // SAFETY: statvfs output has a valid all-zero state, fixed existing C path.
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: writable output object and fixed path live through the call.
    check(unsafe { libc::statvfs(c"work/lower".as_ptr(), &mut stats) })?;
    mount(
        c"",
        c"work/lower",
        c"",
        readonly_bind_flags(stats.f_flag) | LAYER_FLAGS,
        c"",
    )?;
    let bound = std::fs::metadata("work/lower")?;
    // SAFETY: same fixed path and valid output buffer as above.
    check(unsafe { libc::statvfs(c"work/lower".as_ptr(), &mut stats) })?;
    if (bound.dev(), bound.ino()) != lower.identity()? || stats.f_flag & libc::ST_RDONLY == 0 {
        return Err(io::Error::other("lower bind not verified"));
    }
    // Stack the merged view over the tmpfs. Only the supervisor retains a
    // bounded backing pin for post-exit lstat, never a writable guest handle.
    mount(
        c"overlay",
        c"work",
        c"overlay",
        LAYER_FLAGS,
        OVERLAY_OPTIONS,
    )?;
    // SAFETY: initialized writable statvfs and constant path to the stacked view.
    check(unsafe { libc::statvfs(c"work".as_ptr(), &mut stats) })?;
    if stats.f_flag & (libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC)
        != LAYER_FLAGS
    {
        return Err(io::Error::other("invalid merged mount flags"));
    }
    Ok(layer)
}

pub fn no_layer_attributes(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: zero capacity requests only length. No data is retained.
    match unsafe { libc::flistxattr(fd.as_raw_fd(), std::ptr::null_mut(), 0) } {
        -1 => Err(io::Error::last_os_error()),
        0 => Ok(()),
        _ => Err(io::Error::other("unexpected lower xattrs")),
    }
}

pub fn whiteout_marker(path: &Path) -> io::Result<bool> {
    let arg = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: fixed attribute name and live pinned path. Zero-size length query
    // avoids opening special files, reading attributes or following symlinks.
    let rc = unsafe {
        libc::lgetxattr(
            arg.as_ptr(),
            c"user.overlay.whiteout".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if rc >= 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::ENODATA) {
        Ok(false)
    } else {
        Err(e)
    }
}

fn readonly_bind_flags(current: libc::c_ulong) -> libc::c_ulong {
    let mut flags =
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV;
    for (status, mount) in [
        (libc::ST_NOEXEC, libc::MS_NOEXEC),
        (libc::ST_NOATIME, libc::MS_NOATIME),
        (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
        (libc::ST_RELATIME, libc::MS_RELATIME),
    ] {
        if current & status != 0 {
            flags |= mount;
        }
    }
    if current & (libc::ST_NOATIME | libc::ST_RELATIME) == 0 {
        flags |= libc::MS_STRICTATIME;
    }
    flags
}

#[cfg(test)]
mod readonly_bind_tests {
    use super::*;
    #[test]
    fn preserves_locked_noexec_and_atime_flags() {
        let current = libc::ST_NOEXEC | libc::ST_NOATIME | libc::ST_NODIRATIME;
        let flags = readonly_bind_flags(current);
        for flag in [
            libc::MS_NOEXEC,
            libc::MS_NOATIME,
            libc::MS_NODIRATIME,
            libc::MS_RDONLY,
            libc::MS_NOSUID,
            libc::MS_NODEV,
        ] {
            assert_ne!(flags & flag, 0);
        }
    }
    #[test]
    fn converts_relatime_and_keeps_strict_atime() {
        assert_ne!(
            readonly_bind_flags(libc::ST_RELATIME) & libc::MS_RELATIME,
            0
        );
        assert_ne!(readonly_bind_flags(0) & libc::MS_STRICTATIME, 0);
        assert_eq!(
            readonly_bind_flags(libc::ST_RELATIME) & libc::MS_STRICTATIME,
            0
        );
    }
}

/// Process-wide supervisor accounting, excluding the supervised children.
pub fn supervisor_usage() -> io::Result<(i64, i64, i64)> {
    // SAFETY: rusage is a zero-initializable C output structure.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: RUSAGE_SELF writes only to the initialized, exclusively borrowed buffer.
    check(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) })?;
    let micros = |time: libc::timeval| time.tv_sec * 1_000_000 + time.tv_usec;
    Ok((
        micros(usage.ru_utime),
        micros(usage.ru_stime),
        usage.ru_maxrss,
    ))
}
