//! Explicitly invoked diagnostic; never used by run, batch or ordinary tests.
use crate::{cgroup, linux};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn refused(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn validate_scope(scope: &str) -> io::Result<()> {
    let id = scope
        .strip_prefix("forkbudget-m212-")
        .and_then(|s| s.strip_suffix(".scope"));
    if !id.is_some_and(|s| s.len() >= 10 && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(refused(
            "dedicated scope must be forkbudget-m212-<timestamp>.scope",
        ));
    }
    Ok(())
}

// The sole fixture owns no descendants. Drop is a fallback, not a cleanup proof.
struct Fixture(Child);
impl Drop for Fixture {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
fn fixture() -> io::Result<ExitCode> {
    linux::probe_alarm();
    let mut token = [0];
    io::stdin().read_exact(&mut token)?;
    if token != *b"G" {
        return Err(refused("invalid fixture release"));
    }
    std::thread::sleep(Duration::from_millis(150));
    Ok(ExitCode::SUCCESS)
}

pub fn run(args: impl Iterator<Item = OsString>) -> io::Result<ExitCode> {
    let args: Vec<_> = args.collect();
    if args == ["--fixture"]
        && std::env::var_os("FORKBUDGET_PROBE_FIXTURE").as_deref()
            == Some(std::ffi::OsStr::new("1"))
    {
        return fixture();
    }
    if args.len() != 3
        || args[0] != "--live"
        || args[1] != "--scope"
        || std::env::var_os("FORKBUDGET_CGROUP_LIVE").as_deref() != Some(std::ffi::OsStr::new("1"))
    {
        eprintln!(
            "forkbudget: explicit opt-in required: FORKBUDGET_CGROUP_LIVE=1 forkbudget cgroup-probe --live --scope forkbudget-m212-<timestamp>.scope"
        );
        return Ok(ExitCode::from(2));
    }
    let expected = args[2]
        .to_str()
        .ok_or_else(|| refused("non-text dedicated scope name"))?;
    validate_scope(expected)?;
    let caps = cgroup::host()?;
    if caps.mount.as_ref().is_none_or(|m| m.read_only) {
        return Err(refused(
            "read-only cgroup mount; run from the normal host terminal",
        ));
    }
    let path = caps
        .resolved
        .as_ref()
        .ok_or_else(|| refused("unresolved dedicated scope"))?;
    if path.file_name() != Some(std::ffi::OsStr::new(expected)) {
        return Err(refused(
            "current hierarchy does not match the explicitly named dedicated scope",
        ));
    }
    if caps.cgroup_type.as_deref() != Some("domain") || !caps.enabled.is_empty() {
        return Err(refused(
            "probe requires domain scope without controllers enabled for children",
        ));
    }
    let root = cgroup::OwnedRoot::validate(path, path)?;
    // Short independent diagnostic deadline, not a production runtime policy.
    linux::probe_alarm();
    let name = format!(
        "probe-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_micros()
    );
    let group = root.create_child(&name)?;
    println!(
        "probe_version=1\nroot={path:?}\ncreated={:?}\ncontrollers_available={}\ncontrollers_enabled={}",
        group.path(),
        caps.available.iter().cloned().collect::<Vec<_>>().join(","),
        caps.enabled.iter().cloned().collect::<Vec<_>>().join(",")
    );
    let work = (|| -> io::Result<()> {
        if group.populated()? || !group.members()?.is_empty() {
            return Err(refused("new owned cgroup is not empty"));
        }
        println!("initial_populated=0");
        match root.create_child(&name) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                println!("collision_refused=true")
            }
            _ => return Err(refused("creation collision was not refused")),
        }
        let mut child = Fixture(
            Command::new(std::env::current_exe()?)
                .args(["cgroup-probe", "--fixture"])
                .env("FORKBUDGET_PROBE_FIXTURE", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let pid = child.0.id();
        group.attach_fixture(&mut child.0)?;
        if group.members()? != [pid] || !group.populated()? {
            return Err(refused("controlled fixture membership was not verified"));
        }
        println!("fixture_pid={pid}\nmembership_verified=true\nattached_populated=1");
        match group.remove() {
            Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => {
                println!("nonempty_removal_refused=true")
            }
            _ => return Err(refused("nonempty removal was not refused")),
        }
        child
            .0
            .stdin
            .take()
            .ok_or_else(|| refused("missing fixture gate"))?
            .write_all(b"G")?;
        let until = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let Some(status) = child.0.try_wait()? {
                break status;
            }
            if Instant::now() >= until {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "controlled fixture deadline",
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        if !status.success() {
            return Err(refused("controlled fixture did not finish normally"));
        }
        println!("fixture_exit=0\ndirect_child_reaped=true");
        Ok(())
    })();
    // work's Fixture drops before cleanup on every ordinary error, killing/reaping
    // only the exact unreaped child. No broad process-group search or kill occurs.
    let until = Instant::now() + Duration::from_millis(500);
    let cleanup = (|| -> io::Result<()> {
        while group.populated()? || !group.members()?.is_empty() {
            if Instant::now() >= until {
                return Err(refused(
                    "owned cgroup remains populated; manual inspection required",
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        group.remove()?;
        if group.path().try_exists()? {
            return Err(refused("removed owned cgroup still exists"));
        }
        println!("final_populated=0\nowned_child_removed=true\nowned_child_absent=true");
        Ok(())
    })();
    if let Err(error) = cleanup {
        eprintln!("cleanup=failed owned_path={:?}: {error}", group.path());
        return Err(error);
    }
    if let Err(error) = work {
        eprintln!("cleanup=passed_after_error");
        return Err(error);
    }
    println!(
        "PASS: Rust adapter owned cgroup lifecycle completed\nscope_cleanup=pending_host_verification\nenforcement_qualified=false"
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_requires_an_exact_dedicated_name() {
        assert!(validate_scope("forkbudget-m212-1790000000.scope").is_ok());
        for name in [
            "session-1.scope",
            "forkbudget-m212-.scope",
            "forkbudget-m212-1.scope",
            "forkbudget-m212-1790000000.service",
            "/forkbudget-m212-1790000000.scope",
            "forkbudget-m212-1790000000/../x.scope",
        ] {
            assert!(validate_scope(name).is_err());
        }
    }
}
