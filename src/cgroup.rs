#![cfg_attr(not(test), allow(dead_code))]
use crate::linux::Directory;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub root: PathBuf,
    pub mountpoint: PathBuf,
    pub read_only: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    pub mount: Option<Mount>,
    pub current: Option<PathBuf>,
    pub resolved: Option<PathBuf>,
    pub available: BTreeSet<String>,
    pub enabled: BTreeSet<String>,
    pub cgroup_type: Option<String>,
    pub delegated: bool,
    pub reason: Option<String>,
    pub delegation_status: &'static str,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn clean_absolute(path: &Path) -> bool {
    path.is_absolute()
        && !path.as_os_str().as_bytes().contains(&0)
        && !path
            .as_os_str()
            .as_bytes()
            .split(|b| *b == b'/')
            .any(|p| p == b".." || p == b".")
}
fn decode(bytes: &[u8]) -> io::Result<PathBuf> {
    let mut output = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 3 >= bytes.len()
                || bytes[i + 1] > b'3'
                || !bytes[i + 1..i + 4]
                    .iter()
                    .all(|b| (b'0'..=b'7').contains(b))
            {
                return Err(invalid("invalid mountinfo octal escape"));
            }
            output
                .push((bytes[i + 1] - b'0') * 64 + (bytes[i + 2] - b'0') * 8 + bytes[i + 3] - b'0');
            i += 4;
        } else {
            output.push(bytes[i]);
            i += 1;
        }
    }
    let path = PathBuf::from(OsString::from_vec(output));
    if !clean_absolute(&path) {
        return Err(invalid(
            "mount paths must be absolute without traversal or NUL",
        ));
    }
    Ok(path)
}
fn parse_mounts(bytes: &[u8]) -> io::Result<Vec<Mount>> {
    let mut result = Vec::new();
    for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let fields: Vec<_> = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|s| !s.is_empty())
            .collect();
        let separator = fields.iter().position(|s| *s == b"-");
        let Some(n) = separator else {
            return Err(invalid("mountinfo separator missing"));
        };
        if fields.get(n + 1) != Some(&b"cgroup2".as_slice()) {
            continue;
        }
        if n < 6
            || fields.len() != n + 4
            || !fields[0].iter().all(u8::is_ascii_digit)
            || !fields[1].iter().all(u8::is_ascii_digit)
        {
            return Err(invalid("malformed cgroup2 mountinfo"));
        }
        let device = std::str::from_utf8(fields[2]).map_err(|_| invalid("bad mount device"))?;
        let Some((major, minor)) = device.split_once(':') else {
            return Err(invalid("bad mount device"));
        };
        major
            .parse::<u32>()
            .map_err(|_| invalid("bad mount major"))?;
        minor
            .parse::<u32>()
            .map_err(|_| invalid("bad mount minor"))?;
        let options: Vec<_> = fields[5].split(|b| *b == b',').collect();
        if options.contains(&b"ro".as_slice()) == options.contains(&b"rw".as_slice()) {
            return Err(invalid("ambiguous mount access flags"));
        }
        result.push(Mount {
            root: decode(fields[3])?,
            mountpoint: decode(fields[4])?,
            read_only: options.contains(&b"ro".as_slice())
                || fields[n + 3].split(|b| *b == b',').any(|s| s == b"ro"),
        });
    }
    Ok(result)
}
pub fn parse_mountinfo(text: &str) -> io::Result<Option<Mount>> {
    let mounts = parse_mounts(text.as_bytes())?;
    if mounts.len() > 1 {
        return Err(invalid(
            "multiple mounts require membership and descriptor validation",
        ));
    }
    Ok(mounts.into_iter().next())
}
fn membership_bytes(bytes: &[u8]) -> io::Result<PathBuf> {
    let mut result = None;
    for line in bytes.split(|b| *b == b'\n') {
        if let Some(path) = line.strip_prefix(b"0::") {
            let path = PathBuf::from(OsString::from_vec(path.to_vec()));
            if result.is_some() || !clean_absolute(&path) {
                return Err(invalid("malformed unified membership"));
            }
            result = Some(path);
        }
    }
    result.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no unified cgroup membership"))
}
pub fn parse_membership(text: &str) -> io::Result<PathBuf> {
    membership_bytes(text.as_bytes())
}
fn mapping(mount: &Mount, current: &Path) -> io::Result<PathBuf> {
    if !clean_absolute(current) {
        return Err(invalid("invalid membership path"));
    }
    let suffix = current
        .strip_prefix(&mount.root)
        .map_err(|_| invalid("membership incompatible with mount root or namespace view"))?;
    Ok(mount.mountpoint.join(suffix))
}
fn text(directory: &Directory, name: &str) -> io::Result<String> {
    let file = directory.file(Path::new(name))?;
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 * 1024 {
        return Err(invalid("cgroup interface exceeds 1 MiB read bound"));
    }
    String::from_utf8(bytes).map_err(|_| invalid("non-text cgroup interface"))
}
fn controllers(value: &str) -> io::Result<BTreeSet<String>> {
    let mut set = BTreeSet::new();
    for token in value.split_ascii_whitespace() {
        let name = token.strip_prefix('+').unwrap_or(token);
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(invalid("malformed controller name"));
        }
        set.insert(name.into());
    }
    Ok(set)
}
fn inspect(
    mount: Mount,
    current: PathBuf,
    resolved: PathBuf,
    directory: &Directory,
) -> io::Result<Capabilities> {
    let available = controllers(&text(directory, "cgroup.controllers")?)?;
    let enabled = controllers(&text(directory, "cgroup.subtree_control")?)?;
    if !enabled.is_subset(&available) {
        return Err(invalid(
            "inconsistent controller snapshots; retry inspection",
        ));
    }
    let cgroup_type = match text(directory, "cgroup.type") {
        Ok(s) => Some(s.trim().to_owned()),
        Err(e) if e.kind() == io::ErrorKind::NotFound && current == Path::new("/") => None,
        Err(e) => return Err(e),
    };
    let blocked = mount.read_only;
    Ok(Capabilities {
        mount: Some(mount),
        current: Some(current),
        resolved: Some(resolved),
        available,
        enabled,
        cgroup_type,
        delegated: false,
        delegation_status: if blocked { "blocked" } else { "unverified" },
        reason: Some(
            if blocked {
                "cgroup2 mount is read-only in this execution context"
            } else {
                "manager delegation and authorized live lifecycle not verified"
            }
            .into(),
        ),
    })
}
#[cfg(test)]
pub fn discover(mountinfo: &str, membership: &str, root: &Path) -> io::Result<Capabilities> {
    let mount = parse_mountinfo(mountinfo)?.ok_or_else(|| invalid("missing cgroup2 mount"))?;
    inspect(
        mount,
        parse_membership(membership)?,
        root.to_path_buf(),
        &Directory::open(root)?,
    )
}
fn select_candidate(
    mut candidates: Vec<(Mount, PathBuf, Directory)>,
) -> io::Result<(Mount, PathBuf, Directory)> {
    let identity = candidates
        .first()
        .ok_or_else(|| invalid("no validated cgroup2 mapping"))?
        .2
        .identity()?;
    for candidate in &candidates {
        if candidate.2.identity()? != identity {
            return Err(invalid(
                "ambiguous cgroup2 mappings identify different directories",
            ));
        }
    }
    // Aliases are accepted only after filesystem and membership validation in host().
    candidates.sort_by_key(|c| !c.0.read_only);
    Ok(candidates.remove(0))
}
pub fn host() -> io::Result<Capabilities> {
    let mounts = parse_mounts(&fs::read("/proc/self/mountinfo")?)?;
    let current = membership_bytes(&fs::read("/proc/self/cgroup")?)?;
    let mut candidates = Vec::new();
    let mut failures = Vec::new();
    for mount in mounts {
        let attempt = (|| -> io::Result<_> {
            let path = mapping(&mount, &current)?;
            let dir = Directory::open(&path)?;
            if !dir.is_cgroup2()? {
                return Err(invalid("mapped directory is not cgroup2"));
            }
            let members = parse_members(&text(&dir, "cgroup.procs")?)?;
            if !members.contains(&std::process::id()) {
                return Err(invalid(
                    "mapped hierarchy does not contain this process in its PID namespace",
                ));
            }
            Ok((mount, path, dir))
        })();
        match attempt {
            Ok(candidate) => candidates.push(candidate),
            Err(e) => failures.push(e.to_string()),
        }
    }
    if candidates.is_empty() {
        return Err(invalid(&format!(
            "no validated cgroup2 mapping: {}",
            failures.join("; ")
        )));
    }
    let (mount, path, dir) = select_candidate(candidates)?;
    let caps = inspect(mount, current.clone(), path, &dir)?;
    if membership_bytes(&fs::read("/proc/self/cgroup")?)? != current {
        return Err(invalid("process membership changed during inspection"));
    }
    Ok(caps)
}
fn parse_members(value: &str) -> io::Result<Vec<u32>> {
    value
        .lines()
        .map(|s| {
            s.parse::<u32>()
                .map_err(|_| invalid("malformed cgroup.procs"))
        })
        .collect()
}

/// Caller supplies a previously authorized, exclusive single-writer boundary.
/// Filesystem validation does not establish systemd delegation or live qualification.
pub struct OwnedRoot {
    directory: Directory,
    path: PathBuf,
}
impl OwnedRoot {
    pub fn validate(path: &Path, qualified: &Path) -> io::Result<Self> {
        if !clean_absolute(path) || !clean_absolute(qualified) {
            return Err(invalid("absolute paths without traversal required"));
        }
        let relative = path.strip_prefix(qualified).map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "outside explicit authority boundary",
            )
        })?;
        let parent = Directory::open(qualified)?;
        let directory = parent.child(if relative.as_os_str().is_empty() {
            Path::new(".")
        } else {
            relative
        })?;
        if !cfg!(test) && !directory.is_cgroup2()? {
            return Err(invalid("delegated root must be on cgroup2"));
        }
        directory.file(Path::new("cgroup.procs"))?;
        Ok(Self {
            directory,
            path: path.to_path_buf(),
        })
    }
    pub fn members(&self) -> io::Result<Vec<u32>> {
        self.unchanged()?;
        parse_members(&text(&self.directory, "cgroup.procs")?)
    }
    pub fn controllers(&self) -> io::Result<BTreeSet<String>> {
        self.unchanged()?;
        controllers(&text(&self.directory, "cgroup.controllers")?)
    }
    pub fn enabled(&self) -> io::Result<BTreeSet<String>> {
        self.unchanged()?;
        controllers(&text(&self.directory, "cgroup.subtree_control")?)
    }
    pub fn attach_self(&self) -> io::Result<()> {
        self.unchanged()?;
        self.control_record("cgroup.procs", &std::process::id().to_string())
    }
    fn control_record(&self, name: &str, value: &str) -> io::Result<()> {
        use std::io::Write;
        self.unchanged()?;
        if !cfg!(test) && !self.directory.is_cgroup2()? {
            return Err(invalid("control writes require cgroup2"));
        }
        if value.len() > 4096 || value.contains(['\0', '\n']) {
            return Err(invalid("invalid control record"));
        }
        let value = format!("{value}\n");
        let mut file = self.directory.control_writer(name)?;
        let count = loop {
            match file.write(value.as_bytes()) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if count != value.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial control record",
            ));
        }
        Ok(())
    }
    pub fn resource_read(&self, name: &str) -> io::Result<String> {
        self.unchanged()?;
        if ![
            "cpu.max",
            "cpu.stat",
            "cpu.pressure",
            "memory.pressure",
            "io.pressure",
            "io.stat",
            "memory.stat",
            "memory.max",
            "memory.high",
            "memory.swap.max",
            "memory.current",
            "memory.peak",
            "memory.events",
            "memory.events.local",
            "memory.swap.current",
            "pids.max",
            "pids.current",
            "pids.events",
            "pids.peak",
        ]
        .contains(&name)
        {
            return Err(invalid("unsupported resource interface"));
        }
        text(&self.directory, name)
    }
    pub fn resource_write(&self, name: &str, value: &str) -> io::Result<()> {
        if ![
            "cpu.max",
            "memory.max",
            "memory.high",
            "memory.swap.max",
            "pids.max",
        ]
        .contains(&name)
        {
            return Err(invalid("unsupported resource setting"));
        }
        self.control_record(name, value)
    }
    pub fn enable_domain_controllers(&self) -> io::Result<()> {
        if text(&self.directory, "cgroup.type")?.trim() != "domain" || !self.members()?.is_empty() {
            return Err(invalid("domain controllers require an empty domain parent"));
        }
        if !["cpu", "memory", "pids"]
            .iter()
            .all(|c| self.controllers().is_ok_and(|s| s.contains(*c)))
        {
            return Err(invalid("required domain controllers unavailable"));
        }
        if !self.enabled()?.is_empty() {
            return Err(invalid("refusing existing controller distribution"));
        }
        self.control_record("cgroup.subtree_control", "+cpu +memory +pids")?;
        if self.enabled()?
            != ["cpu", "memory", "pids"]
                .map(str::to_owned)
                .into_iter()
                .collect()
        {
            return Err(invalid("controller activation readback mismatch"));
        }
        Ok(())
    }
    pub fn require_empty_subtree(&self) -> io::Result<()> {
        self.unchanged()?;
        if !self.members()?.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::DirectoryNotEmpty,
                "workloads still has direct tasks; retaining limits",
            ));
        }
        let stat = text(&self.directory, "cgroup.stat")?;
        let mut descendants = None;
        for line in stat.lines() {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            if fields.first() == Some(&"nr_descendants") {
                if descendants.is_some() || fields.len() != 2 {
                    return Err(invalid("ambiguous descendant count"));
                }
                descendants = Some(
                    fields[1]
                        .parse::<u64>()
                        .map_err(|_| invalid("invalid descendant count"))?,
                );
            }
        }
        if descendants != Some(0) {
            return Err(io::Error::new(
                io::ErrorKind::DirectoryNotEmpty,
                "remaining/unverified job descendants; retaining parent limits",
            ));
        }
        let events = text(&self.directory, "cgroup.events")?;
        if events
            .lines()
            .filter(|line| line.split_ascii_whitespace().next() == Some("populated"))
            .collect::<Vec<_>>()
            != ["populated 0"]
        {
            return Err(io::Error::new(
                io::ErrorKind::DirectoryNotEmpty,
                "workloads population not verified empty; retaining limits",
            ));
        }
        Ok(())
    }
    pub fn disable_domain_controllers(&self) -> io::Result<()> {
        let enabled = self.enabled()?;
        if enabled
            .iter()
            .any(|c| !["cpu", "memory", "pids"].contains(&c.as_str()))
        {
            return Err(invalid("unexpected controller ownership change"));
        }
        if !enabled.is_empty() {
            self.control_record("cgroup.subtree_control", "-cpu -memory -pids")?;
        }
        if !self.enabled()?.is_empty() {
            return Err(invalid("controller deactivation readback mismatch"));
        }
        Ok(())
    }
    fn unchanged(&self) -> io::Result<()> {
        if Directory::open(&self.path)?.identity()? != self.directory.identity()? {
            return Err(invalid("owned root identity changed; refusing operation"));
        }
        Ok(())
    }
    pub fn create_child(&self, name: &str) -> io::Result<OwnedChild<'_>> {
        if name.is_empty()
            || name.len() > 48
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid child identifier",
            ));
        }
        self.unchanged()?;
        self.directory.mkdir(Path::new(name))?;
        self.pin_created(name)
    }
    fn pin_created(&self, name: &str) -> io::Result<OwnedChild<'_>> {
        // If pinning fails, ownership is ambiguous: never blindly unlink a replacement.
        let directory = self.directory.child(Path::new(name))?;
        Ok(OwnedChild {
            parent: self,
            directory,
            name: name.into(),
            path: self.path.join(name),
        })
    }
}
#[derive(Debug)]
pub struct OwnedChild<'a> {
    parent: &'a OwnedRoot,
    directory: Directory,
    name: String,
    path: PathBuf,
}
impl std::fmt::Debug for OwnedRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedRoot")
            .field("path", &self.path)
            .finish()
    }
}
impl OwnedChild<'_> {
    pub fn path(&self) -> &Path {
        &self.path
    }
    fn unchanged(&self) -> io::Result<()> {
        self.parent.unchanged()?;
        if self
            .parent
            .directory
            .child(Path::new(&self.name))?
            .identity()?
            != self.directory.identity()?
        {
            return Err(invalid("owned child identity changed; refusing operation"));
        }
        Ok(())
    }
    pub fn members(&self) -> io::Result<Vec<u32>> {
        self.unchanged()?;
        parse_members(&text(&self.directory, "cgroup.procs")?)
    }
    pub fn populated(&self) -> io::Result<bool> {
        self.unchanged()?;
        let value = text(&self.directory, "cgroup.events")?;
        let mut result = None;
        for line in value.lines() {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            if fields.first() == Some(&"populated") {
                if result.is_some() {
                    return Err(invalid("duplicate populated key"));
                }
                result = Some(match fields.as_slice() {
                    ["populated", "0"] => false,
                    ["populated", "1"] => true,
                    _ => return Err(invalid("malformed populated key")),
                });
            }
        }
        result.ok_or_else(|| invalid("missing populated key"))
    }
    /// Only a directly owned, still-unreaped controlled fixture may be attached.
    /// Production arbitrary-workload placement is outside M2.1.2.
    pub fn attach_fixture(&self, child: &mut std::process::Child) -> io::Result<()> {
        self.unchanged()?;
        if child.try_wait()?.is_some() {
            return Err(invalid("fixture exited before membership attachment"));
        }
        self.attach_waitable_pid(child.id())
    }
    /// Caller must hold the sole unreaped-child lease through the write.
    /// Group uses WNOWAIT instead of Child::try_wait to retain its signal lease.
    pub(crate) fn attach_waitable_pid(&self, pid: u32) -> io::Result<()> {
        use std::io::Write;
        self.unchanged()?;
        if pid <= 1 {
            return Err(invalid("invalid owned child PID"));
        }
        if !self.directory.is_cgroup2()? {
            return Err(invalid("membership requires actual cgroup2"));
        }
        let mut file = self.directory.membership_writer()?;
        let pid = format!("{pid}\n");
        // A controller write is one record: do not retry a partial PID fragment.
        let count = loop {
            match file.write(pid.as_bytes()) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if count != pid.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial cgroup.procs PID record",
            ));
        }
        Ok(())
    }
    pub fn remove(&self) -> io::Result<()> {
        self.unchanged()?;
        // Root interfaces are not synthesized automatically on ordinary fixture filesystems.
        if self.directory.is_cgroup2()? && (self.populated()? || !self.members()?.is_empty()) {
            return Err(io::Error::new(
                io::ErrorKind::DirectoryNotEmpty,
                "owned cgroup remains populated",
            ));
        }
        self.parent.directory.rmdir(Path::new(&self.name))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    fn fixture() -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "forkbudget-cgroup-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = base.join("delegated");
        fs::create_dir_all(&root).unwrap();
        (base, root)
    }
    fn put(p: &Path, n: &str, v: &str) {
        fs::write(p.join(n), v).unwrap()
    }
    #[test]
    fn mountinfo_cgroup2_and_readonly() {
        let m=parse_mountinfo("40 30 0:29 /tenant /sys/fs/cgroup rw,nosuid - cgroup2 cgroup rw,memory_recursiveprot\n").unwrap().unwrap();
        assert_eq!(m.root, PathBuf::from("/tenant"));
        assert_eq!(m.mountpoint, PathBuf::from("/sys/fs/cgroup"));
        assert!(!m.read_only);
        assert!(
            parse_mountinfo("40 30 0:29 / /cg ro - cgroup2 cgroup ro\n")
                .unwrap()
                .unwrap()
                .read_only
        );
        assert!(parse_mountinfo("x - cgroup2\n").is_err());
    }
    #[test]
    fn membership_requires_one_unified_entry() {
        assert_eq!(
            parse_membership("5:cpu:/x\n0::/user/a\n").unwrap(),
            PathBuf::from("/user/a")
        );
        assert!(parse_membership("1:cpu:/x\n").is_err());
        assert!(parse_membership("0::relative\n").is_err());
        assert!(parse_membership("0::/a\n0::/b\n").is_err());
    }
    #[test]
    fn discovery_distinguishes_available_enabled_and_ro() {
        let (base, root) = fixture();
        put(&root, "cgroup.controllers", "cpu memory pids\n");
        put(&root, "cgroup.subtree_control", "+cpu\n");
        put(&root, "cgroup.type", "domain\n");
        put(&root, "cgroup.procs", "42\n");
        let c = discover(
            "40 30 0:29 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
            "0::/delegated\n",
            &root,
        )
        .unwrap();
        assert_eq!(c.available.len(), 3);
        assert_eq!(c.enabled, BTreeSet::from(["cpu".into()]));
        assert!(!c.delegated);
        assert!(c.reason.is_some());
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn root_rejects_traversal_symlink_and_nonboundary() {
        let (base, root) = fixture();
        let child = root.join("jobs");
        fs::create_dir(&child).unwrap();
        assert!(OwnedRoot::validate(&child, &root).is_err());
        assert!(OwnedRoot::validate(&root.join("../else"), &root).is_err());
        let link = base.join("link");
        symlink(&root, &link).unwrap();
        assert!(OwnedRoot::validate(&link, &base).is_err());
        put(&child, "cgroup.procs", "");
        let _r = OwnedRoot::validate(&child, &root).unwrap();
        let other = base.join("other");
        fs::create_dir(&other).unwrap();
        assert!(OwnedRoot::validate(&other, &root).is_err());
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn child_collision_invalid_name_membership_and_cleanup() {
        let (base, root) = fixture();
        fs::create_dir_all(root.join("delegated")).unwrap();
        let delegated = root.join("delegated");
        put(&delegated, "cgroup.procs", "");
        let r = OwnedRoot::validate(&delegated, &root).unwrap();
        put(&delegated, "cgroup.procs", "");
        put(&delegated, "cgroup.events", "populated 0\nfrozen 0\n");
        let child = r.create_child("job_1").unwrap();
        put(child.path(), "cgroup.procs", "12\n14\n");
        put(child.path(), "cgroup.events", "populated 1\nfrozen 0\n");
        assert_eq!(child.members().unwrap(), vec![12, 14]);
        assert!(child.populated().unwrap());
        assert_eq!(
            r.create_child("job_1").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(r.create_child("../x").is_err());
        fs::remove_file(child.path().join("cgroup.procs")).unwrap();
        fs::remove_file(child.path().join("cgroup.events")).unwrap();
        child.remove().unwrap();
        assert!(!delegated.join("job_1").exists());
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn populated_remove_fails_without_recursive_cleanup() {
        let (base, root) = fixture();
        fs::create_dir_all(root.join("delegated/job")).unwrap();
        put(&root.join("delegated/job"), "cgroup.procs", "1\n");
        put(&root.join("delegated"), "cgroup.procs", "");
        let r = OwnedRoot::validate(&root.join("delegated"), &root).unwrap();
        let c = r.create_child("job2").unwrap();
        fs::create_dir(c.path().join("nested")).unwrap();
        let child_path = c.path().to_path_buf();
        assert_eq!(
            c.remove().unwrap_err().kind(),
            io::ErrorKind::DirectoryNotEmpty
        );
        assert!(child_path.exists());
        fs::remove_dir(child_path.join("nested")).unwrap();
        c.remove().unwrap();
        fs::remove_dir_all(base).unwrap();
    }
}

#[cfg(test)]
mod hardening_regressions {
    use super::*;
    #[test]
    fn invalid_octal_mount_escape_is_rejected_without_panicking() {
        assert!(parse_mountinfo("1 0 0:1 / /bad\\999 ro - cgroup2 cgroup2 rw").is_err());
    }
    #[test]
    fn membership_parent_traversal_is_rejected() {
        assert!(parse_membership("0::/tenant/../outside").is_err());
    }
    #[test]
    fn ambiguous_mounts_are_not_silently_selected() {
        assert!(
            parse_mountinfo(
                "1 0 0:1 / /a ro - cgroup2 cgroup2 rw\n2 0 0:1 / /b ro - cgroup2 cgroup2 rw"
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod ownership_regressions {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, symlink};
    pub(super) struct Fixture(pub(super) PathBuf);
    impl Fixture {
        pub(super) fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "forkbudget-m211-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            fs::create_dir(path.join("owned")).unwrap();
            fs::write(path.join("owned/cgroup.procs"), b"").unwrap();
            Self(path)
        }
        pub(super) fn root(&self) -> PathBuf {
            self.0.join("owned")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn telemetry_tracks_sampled_peak_and_unavailable_interfaces() {
        use crate::telemetry::{Mode, Telemetry};
        let fixture = Fixture::new();
        let path = fixture.root();
        let root = OwnedRoot::validate(&path, &fixture.0).unwrap();
        let mut sampler = Telemetry::start(Mode::parse("proc100").unwrap(), &root);
        fs::write(path.join("memory.current"), "4096").unwrap();
        fs::write(path.join("pids.current"), "1").unwrap();
        sampler.sample(&root, 0);
        fs::write(path.join("memory.peak"), "8192").unwrap();
        fs::write(path.join("memory.current"), "0").unwrap();
        sampler.finish(&root);
        let mut bytes = vec![];
        sampler.write(&mut bytes).unwrap();
        let json = String::from_utf8(bytes).unwrap();
        assert!(json.contains("\"sampled_memory_peak_bytes\":4096"));
        assert!(json.contains("\"proc_unavailable\":1"));
        assert!(json.contains("\"io_delta\":null"));
        assert!(json.contains("\"memory_stat_bytes\":null"));
        assert_eq!(root.resource_read("memory.peak").unwrap(), "8192");
    }
    #[test]
    fn population_transition_and_disappearance_in_fixture() {
        let fixture = Fixture::new();
        let root = OwnedRoot::validate(&fixture.root(), &fixture.0).unwrap();
        let child = root.create_child("job").unwrap();
        let events = child.path().join("cgroup.events");
        fs::write(&events, "populated 1\nfrozen 0\n").unwrap();
        assert!(child.populated().unwrap());
        fs::write(&events, "populated 0\nfrozen 0\n").unwrap();
        assert!(!child.populated().unwrap());
        fs::remove_file(events).unwrap();
        assert!(child.populated().is_err());
    }
    #[test]
    fn intermediate_symlink_cannot_establish_root() {
        let f = Fixture::new();
        symlink(f.root(), f.0.join("alias")).unwrap();
        assert!(OwnedRoot::validate(&f.0.join("alias/.. /bad"), &f.0).is_err());
        fs::create_dir(f.root().join("nested")).unwrap();
        fs::write(f.root().join("nested/cgroup.procs"), b"").unwrap();
        assert!(OwnedRoot::validate(&f.0.join("alias/nested"), &f.0).is_err());
    }
    #[test]
    fn replaced_root_refuses_creation() {
        let f = Fixture::new();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        fs::rename(f.root(), f.0.join("old")).unwrap();
        fs::create_dir(f.root()).unwrap();
        assert!(root.create_child("job").is_err());
        assert!(!f.root().join("job").exists());
    }
    #[test]
    fn replaced_child_is_not_removed() {
        let f = Fixture::new();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        let child = root.create_child("job").unwrap();
        fs::rename(child.path(), f.root().join("old-job")).unwrap();
        fs::create_dir(child.path()).unwrap();
        assert!(child.remove().is_err());
        assert!(f.root().join("job").exists());
    }
}

#[cfg(test)]
mod qualification_tests {
    use super::ownership_regressions::Fixture;
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    #[test]
    fn mapping_subtree_and_nondefault_mount() {
        let m = parse_mountinfo("1 0 0:1 /tenant /custom/cg rw - cgroup2 cg rw")
            .unwrap()
            .unwrap();
        assert_eq!(
            mapping(&m, Path::new("/tenant/job")).unwrap(),
            Path::new("/custom/cg/job")
        );
        assert_eq!(
            mapping(&m, Path::new("/tenant")).unwrap(),
            Path::new("/custom/cg/")
        );
        assert!(mapping(&m, Path::new("/tenant2/job")).is_err());
        assert!(mapping(&m, Path::new("/")).is_err());
    }
    #[test]
    fn mapping_namespaced_root_and_incompatible_candidates() {
        let mounts = parse_mounts(
            b"1 0 0:1 /other /a rw - cgroup2 cg rw\n2 0 0:1 /tenant /b ro - cgroup2 cg rw",
        )
        .unwrap();
        let paths: Vec<_> = mounts
            .iter()
            .filter_map(|m| mapping(m, Path::new("/tenant/job")).ok())
            .collect();
        assert_eq!(paths, vec![PathBuf::from("/b/job")]);
        let m = parse_mountinfo("1 0 0:1 / /cg rw - cgroup2 cg rw")
            .unwrap()
            .unwrap();
        assert_eq!(mapping(&m, Path::new("/")).unwrap(), PathBuf::from("/cg/"));
    }
    #[test]
    fn escaped_and_non_unicode_paths_are_preserved() {
        let m = parse_mountinfo(
            "1 0 0:1 /tenant\\040space /mount\\040space\\134slash ro - cgroup2 cg rw",
        )
        .unwrap()
        .unwrap();
        assert_eq!(m.root, Path::new("/tenant space"));
        assert_eq!(m.mountpoint, Path::new("/mount space\\slash"));
        let m = parse_mounts(b"1 0 0:1 / /cg\xff ro - cgroup2 cg rw")
            .unwrap()
            .remove(0);
        assert_eq!(m.mountpoint.as_os_str().as_bytes(), b"/cg\xff");
        assert!(parse_mounts(b"1 0 0:1 / /cg\\000 ro - cgroup2 cg rw").is_err());
    }
    #[test]
    fn malformed_or_missing_mounts_fail_closed() {
        assert!(parse_mountinfo("").unwrap().is_none());
        for line in [
            "no separator",
            "1 0 0:1 / /cg ro,rw - cgroup2 cg rw",
            "1 0 broken / /cg ro - cgroup2 cg rw",
            "1 0 0:1 /../bad /cg ro - cgroup2 cg rw",
        ] {
            assert!(parse_mountinfo(line).is_err(), "{line}");
        }
    }
    #[test]
    fn final_and_interface_symlinks_are_rejected() {
        let f = Fixture::new();
        symlink(f.root(), f.0.join("alias")).unwrap();
        assert!(OwnedRoot::validate(&f.0.join("alias"), &f.0).is_err());
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        let child = root.create_child("job").unwrap();
        symlink(
            f.root().join("cgroup.procs"),
            child.path().join("cgroup.procs"),
        )
        .unwrap();
        assert!(child.members().is_err());
    }
    #[test]
    fn invalid_names_and_collision_leave_existing_data() {
        let f = Fixture::new();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        let child = root.create_child("job").unwrap();
        fs::write(child.path().join("marker"), b"owned").unwrap();
        for name in ["../outside", "/absolute", "a/b", ".", "", "bad\0name"] {
            assert!(root.create_child(name).is_err());
        }
        assert_eq!(
            root.create_child("job").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(child.path().join("marker")).unwrap(), b"owned");
        assert!(child.remove().is_err());
    }
    #[test]
    fn denied_creation_leaves_no_partial_child() {
        let f = Fixture::new();
        if fs::metadata(f.root()).unwrap().uid() == 0 {
            return;
        }
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        fs::set_permissions(f.root(), fs::Permissions::from_mode(0o500)).unwrap();
        let result = root.create_child("job");
        fs::set_permissions(f.root(), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(!f.root().join("job").exists());
    }
    #[test]
    fn renamed_child_refuses_membership_and_cleanup() {
        let f = Fixture::new();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        let child = root.create_child("job").unwrap();
        fs::rename(child.path(), f.root().join("renamed")).unwrap();
        assert!(child.members().is_err());
        assert!(child.remove().is_err());
    }
    #[test]
    fn pinned_root_will_not_follow_new_symlink() {
        let f = Fixture::new();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        fs::rename(f.root(), f.0.join("original")).unwrap();
        symlink(f.0.join("original"), f.root()).unwrap();
        assert!(root.create_child("job").is_err());
        assert!(!f.0.join("original/job").exists());
    }
    #[test]
    fn populated_parser_rejects_ambiguous_and_missing_events() {
        let f = Fixture::new();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        let child = root.create_child("job").unwrap();
        for value in ["", "populated 2\n", "populated 0\npopulated 1\n"] {
            fs::write(child.path().join("cgroup.events"), value).unwrap();
            assert!(child.populated().is_err());
        }
        fs::write(
            child.path().join("cgroup.events"),
            "populated 0\nfrozen 0\n",
        )
        .unwrap();
        assert!(!child.populated().unwrap());
    }
    #[test]
    fn descriptor_cleanup_after_errors() {
        if std::env::var_os("FORKBUDGET_FD_PROBE").is_none() {
            let output = std::process::Command::new("/usr/bin/timeout")
                .args(["--signal=KILL", "8s"])
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cgroup::qualification_tests::descriptor_cleanup_after_errors",
                    "--nocapture",
                ])
                .env("FORKBUDGET_FD_PROBE", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let f = Fixture::new();
        fs::remove_file(f.root().join("cgroup.procs")).unwrap();
        let count = || fs::read_dir("/proc/self/fd").unwrap().count();
        let before = count();
        for _ in 0..64 {
            assert!(OwnedRoot::validate(&f.root(), &f.0).is_err());
        }
        assert_eq!(count(), before);
    }
}

#[cfg(test)]
mod selection_and_partial_tests {
    use super::ownership_regressions::Fixture;
    use super::*;
    use std::os::unix::fs::symlink;
    fn candidate(path: &Path, ro: bool) -> (Mount, PathBuf, Directory) {
        (
            Mount {
                root: PathBuf::from("/"),
                mountpoint: path.to_path_buf(),
                read_only: ro,
            },
            path.to_path_buf(),
            Directory::open(path).unwrap(),
        )
    }
    #[test]
    fn descriptor_aliases_are_justified_and_conservatively_readonly() {
        let f = Fixture::new();
        let selected = select_candidate(vec![
            candidate(&f.root(), false),
            candidate(&f.root(), true),
        ])
        .unwrap();
        assert!(selected.0.read_only);
    }
    #[test]
    fn different_pinned_directories_are_ambiguous() {
        let f = Fixture::new();
        assert!(
            select_candidate(vec![candidate(&f.root(), false), candidate(&f.0, false)]).is_err()
        );
        assert!(select_candidate(Vec::new()).is_err());
    }
    #[test]
    fn partial_creation_never_rolls_back_a_symlink_replacement() {
        let f = Fixture::new();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        root.directory.mkdir(Path::new("job")).unwrap();
        fs::rename(f.root().join("job"), f.root().join("original-job")).unwrap();
        symlink(f.root().join("original-job"), f.root().join("job")).unwrap();
        assert!(root.pin_created("job").is_err());
        assert!(
            fs::symlink_metadata(f.root().join("job"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(f.root().join("original-job").is_dir());
    }
    #[test]
    fn missing_controller_read_is_an_error_not_empty_capability() {
        let f = Fixture::new();
        let dir = Directory::open(&f.root()).unwrap();
        assert_eq!(
            text(&dir, "cgroup.controllers").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}

#[cfg(test)]
mod resource_configuration_tests {
    use super::ownership_regressions::Fixture;
    use super::*;
    use crate::limits::Limits;
    fn files(f: &Fixture) {
        fs::write(f.root().join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        for name in [
            "cpu.max",
            "memory.max",
            "memory.high",
            "memory.swap.max",
            "pids.max",
        ] {
            fs::write(f.root().join(name), "").unwrap();
        }
    }
    #[test]
    fn all_limits_are_written_and_verified_before_any_launch() {
        let f = Fixture::new();
        files(&f);
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        let config = Limits::parse("50000/100000", "67108864", Some("33554432"), "16").unwrap();
        config.apply(&root).unwrap();
        config.verify_group(&root).unwrap();
        assert_eq!(
            fs::read_to_string(f.root().join("memory.swap.max")).unwrap(),
            "0\n"
        );
        assert!(!f.root().join("launched").exists());
    }
    #[test]
    fn missing_controller_prevents_all_configuration_writes() {
        let f = Fixture::new();
        files(&f);
        fs::write(f.root().join("cgroup.controllers"), "cpu pids").unwrap();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        assert!(
            Limits::parse("50000/100000", "67108864", None, "16")
                .unwrap()
                .apply(&root)
                .is_err()
        );
        assert!(
            fs::read(f.root().join("memory.swap.max"))
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn partial_configuration_failure_is_explicit_and_owned() {
        let f = Fixture::new();
        files(&f);
        fs::remove_file(f.root().join("pids.max")).unwrap();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        assert_eq!(
            Limits::parse("50000/100000", "67108864", None, "16")
                .unwrap()
                .apply(&root)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert!(!f.root().join("pids.max").exists());
        assert!(fs::read(f.root().join("cpu.max")).unwrap().is_empty());
    }
    #[test]
    fn readback_mismatch_refuses_admission() {
        let f = Fixture::new();
        files(&f);
        fs::write(f.root().join("cpu.max"), "max 100000 trailing old content").unwrap();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        assert!(
            Limits::parse("50000/100000", "67108864", None, "16")
                .unwrap()
                .apply(&root)
                .is_err()
        );
    }
    #[test]
    fn populated_parent_cannot_distribute_domain_controllers() {
        let f = Fixture::new();
        files(&f);
        fs::write(f.root().join("cgroup.type"), "domain").unwrap();
        fs::write(f.root().join("cgroup.procs"), "42\n").unwrap();
        fs::write(f.root().join("cgroup.subtree_control"), "").unwrap();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        assert!(root.enable_domain_controllers().is_err());
        assert!(
            fs::read(f.root().join("cgroup.subtree_control"))
                .unwrap()
                .is_empty()
        );
    }
    #[test]
    fn resource_api_rejects_kill_and_unrelated_files() {
        let f = Fixture::new();
        files(&f);
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        assert!(root.resource_write("cgroup.kill", "1").is_err());
        assert!(root.resource_write("../memory.max", "1").is_err());
        assert!(root.resource_read("../../etc/passwd").is_err());
    }
}

#[cfg(test)]
mod startup_lease_regression {
    use super::ownership_regressions::Fixture;
    use super::*;
    use crate::linux::{Group, Signals};
    #[test]
    fn startup_attachment_never_reaps_the_group_leader() {
        if std::env::var_os("FORKBUDGET_LEASE_PROBE").is_none() {
            let result=std::process::Command::new("/usr/bin/timeout").args(["--signal=KILL","8s"]).arg(std::env::current_exe().unwrap()).args(["--exact","cgroup::startup_lease_regression::startup_attachment_never_reaps_the_group_leader","--nocapture"]).env("FORKBUDGET_LEASE_PROBE","1").output().unwrap();
            assert!(
                result.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            return;
        }
        let f = Fixture::new();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        let job = root.create_child("job").unwrap();
        let signals = Signals::install().unwrap();
        let mut command = std::process::Command::new("/usr/bin/true");
        let mut group = Group::spawn(&mut command, &signals).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while !group.exited().unwrap() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(group.attach(&job).is_err());
        assert!(
            group
                .exited()
                .expect("attachment must retain WNOWAIT lease")
        );
        assert!(group.reap().unwrap().success());
    }
}

#[cfg(test)]
mod cleanup_budget_regression {
    use super::ownership_regressions::Fixture;
    use super::*;
    #[test]
    fn failed_job_cleanup_keeps_parent_enforcement_enabled() {
        let f = Fixture::new();
        let root = OwnedRoot::validate(&f.root(), &f.0).unwrap();
        let workloads = root.create_child("workloads").unwrap();
        fs::write(workloads.path().join("cgroup.procs"), "").unwrap();
        fs::write(
            workloads.path().join("cgroup.subtree_control"),
            "cpu memory pids\n",
        )
        .unwrap();
        fs::write(workloads.path().join("cgroup.stat"), "nr_descendants 1\n").unwrap();
        fs::write(workloads.path().join("cgroup.events"), "populated 1\n").unwrap();
        assert!(crate::constrained::cleanup_workloads(&workloads, &f.0).is_err());
        assert_eq!(
            fs::read_to_string(workloads.path().join("cgroup.subtree_control")).unwrap(),
            "cpu memory pids\n"
        );
        assert!(workloads.path().exists());
    }
}
