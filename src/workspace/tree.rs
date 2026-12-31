//! A bounded snapshot of a quiescent tree. Only regular data crosses the boundary.
use super::{Directory, file_id, invalid};
use std::{
    fs::{self, File, Metadata, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub(super) const MAX_BYTES: u64 = 4 * 1024 * 1024;
const MAX_FILE: u64 = 2 * 1024 * 1024;
const ENTRIES: usize = 48;
type Id = (u64, u64);

pub(super) fn component(n: &str) -> io::Result<()> {
    if n.is_empty()
        || n.len() > 64
        || matches!(n, "." | "..")
        || !n
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return Err(invalid(
            "expected 1–64 ASCII letters, digits, dots, underscores or hyphens",
        ));
    }
    Ok(())
}

// Only enumerate or lstat through our pinned fd. Reopen actual entries via
// openat2 with no symlinks or mount crossings, including during rollback.
pub(super) fn pinned(d: &Directory) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}", d.descriptor().as_raw_fd()))
}
pub(super) fn names(d: &Directory, limit: usize) -> io::Result<Vec<String>> {
    let mut entries = vec![];
    for entry in fs::read_dir(pinned(d))? {
        if entries.len() == limit {
            return Err(invalid("too many entries"));
        }
        let n = entry?
            .file_name()
            .into_string()
            .map_err(|_| invalid("non-UTF-8 component"))?;
        component(&n)?;
        entries.push(n);
    }
    entries.sort_unstable();
    Ok(entries)
}
fn id(m: &Metadata) -> Id {
    (m.dev(), m.ino())
}
fn stamp(m: &Metadata) -> (Id, i64, i64, u64, u32) {
    (id(m), m.ctime(), m.ctime_nsec(), m.len(), m.mode())
}
fn owned(m: &Metadata) -> io::Result<()> {
    if m.uid() != crate::linux::current_ids().0 || m.mode() & 0o7022 != 0 {
        return Err(invalid(
            "tree must be self-owned, without special or group/other write bits",
        ));
    }
    Ok(())
}
pub(super) fn regular(dir: &Directory, name: &Path) -> io::Result<File> {
    let m = fs::symlink_metadata(pinned(dir).join(name))?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(invalid("expected single-link regular data"));
    }
    owned(&m)?;
    let f = dir.file(name)?;
    if file_id(&f)? != id(&m) {
        return Err(invalid("file changed while opening"));
    }
    Ok(f)
}

// Each invocation reads a bounded byte string on stdin. No shell, inherited
// environment, user filenames, or mutable file offsets enter the digest.
fn sha256(bytes: &[u8]) -> io::Result<String> {
    let mut hash = Command::new("/usr/bin/sha256sum")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = hash.stdin.take().expect("piped").write_all(bytes);
    let result = hash.wait_with_output()?;
    sent?;
    if !result.status.success()
        || result.stdout.len() != 68
        || !result.stdout.ends_with(b"  -\n")
        || !result.stdout[..64].iter().all(u8::is_ascii_hexdigit)
    {
        return Err(invalid("sha256sum failed or returned malformed output"));
    }
    Ok(String::from_utf8(result.stdout[..64].to_vec()).expect("checked ASCII"))
}

struct Item {
    path: PathBuf,
    bytes: Option<Vec<u8>>,
    identity: Id,
}
#[derive(Default)]
pub(crate) struct Tree {
    items: Vec<Item>,
    pub logical: u64,
    pub allocated: u64,
    pub files: usize,
    manifest: String,
    ownership: String,
    pub digest: String,
}
impl Tree {
    pub fn empty() -> io::Result<Self> {
        Ok(Self {
            digest: sha256(b"")?,
            ..Self::default()
        })
    }
    pub fn read(root: &Directory) -> io::Result<Self> {
        Self::scan(root, false)
    }
    pub fn merged(root: &Directory) -> io::Result<Self> {
        Self::scan(root, true)
    }
    fn scan(root: &Directory, merged: bool) -> io::Result<Self> {
        let mut t = Self::default();
        t.walk(root, Path::new(""), 0, merged)?;
        t.digest = sha256(t.manifest.as_bytes())?;
        Ok(t)
    }
    fn walk(&mut self, d: &Directory, prefix: &Path, depth: usize, merged: bool) -> io::Result<()> {
        let before = d.metadata()?;
        owned(&before)?;
        let entries = names(d, ENTRIES - self.items.len())?;
        for name in entries {
            if self.items.len() >= ENTRIES || depth == 6 {
                return Err(invalid("tree exceeds 48 entries or depth six"));
            }
            let path = prefix.join(name);
            let m = fs::symlink_metadata(pinned(d).join(path.file_name().unwrap()))?;
            owned(&m)?;
            // Overlay can report real st_dev for nondirectories on different
            // backing filesystems. NO_XDEV remains mandatory on every open.
            if m.dev() != before.dev() && !(merged && m.is_file()) {
                return Err(invalid("filesystem crossing"));
            }
            self.allocated += m.blocks() * 512;
            let label = path.to_str().expect("validated components");
            self.ownership.push_str(&format!(
                "{} {} {} {} {}\n",
                m.dev(),
                m.ino(),
                m.ctime(),
                m.ctime_nsec(),
                m.mode()
            ));
            let leaf = Path::new(path.file_name().unwrap());
            if m.is_dir() {
                let child = d.child(leaf)?;
                if stamp(&m) != stamp(&child.metadata()?) {
                    return Err(invalid("replaced directory"));
                }
                self.manifest.push_str(&format!("d 0700 0 - {label}\n"));
                self.items.push(Item {
                    path: path.clone(),
                    bytes: None,
                    identity: id(&m),
                });
                self.walk(&child, &path, depth + 1, merged)?;
            } else {
                if m.len() > MAX_FILE || self.logical + m.len() > MAX_BYTES {
                    return Err(invalid("file exceeds 2 MiB or tree exceeds 4 MiB"));
                }
                let f = regular(d, leaf)?;
                let mut bytes = Vec::with_capacity(m.len() as usize);
                (&f).take(m.len() + 1).read_to_end(&mut bytes)?;
                if bytes.len() as u64 != m.len() || stamp(&f.metadata()?) != stamp(&m) {
                    return Err(invalid("file changed during read"));
                }
                self.files += 1;
                self.logical += m.len();
                self.manifest.push_str(&format!(
                    "f 0600 {} {} {label}\n",
                    m.len(),
                    sha256(&bytes)?
                ));
                self.items.push(Item {
                    path,
                    bytes: Some(bytes),
                    identity: id(&m),
                });
            }
        }
        if stamp(&before) != stamp(&d.metadata()?) {
            return Err(invalid("directory changed during scan"));
        }
        Ok(())
    }
    pub fn records(&self) -> String {
        format!("{}--\n{}", self.manifest, self.ownership)
    }
    pub fn verify_lower(&self, root: &Directory) -> io::Result<()> {
        crate::linux::no_layer_attributes(root.descriptor())?;
        for item in self.items.iter().rev() {
            if item.bytes.is_some() {
                use std::os::fd::AsFd;
                let f = regular(root, &item.path)?;
                if file_id(&f)? != item.identity {
                    return Err(invalid("replaced lower file"));
                }
                crate::linux::no_layer_attributes(f.as_fd())?;
            } else {
                let d = root.child(&item.path)?;
                if d.identity()? != item.identity {
                    return Err(invalid("replaced lower directory"));
                }
                crate::linux::no_layer_attributes(d.descriptor())?;
            }
        }
        Ok(())
    }
    pub fn count(&self) -> usize {
        self.items.len()
    }
    pub fn sync_all(&self, root: &Directory) -> io::Result<()> {
        for item in &self.items {
            if item.bytes.is_some() {
                regular(root, &item.path)?.sync_all()?;
            } else {
                root.child(&item.path)?.sync_all()?;
            }
        }
        root.sync_all()
    }
    pub(super) fn copy_to(&self, d: &Directory, log: &mut Created) -> io::Result<()> {
        for item in &self.items {
            if let Some(bytes) = &item.bytes {
                log.file(d, &item.path, bytes)?;
            } else {
                log.dir(d, &item.path)?;
            }
        }
        Ok(())
    }
    pub(super) fn inventory(&self) -> Created {
        Created(
            self.items
                .iter()
                .map(|i| (i.path.clone(), i.identity, i.bytes.is_none()))
                .collect(),
        )
    }
}

// Reverse creation order is postorder. Only the recorded leaf can be
// removed, even when an earlier create failed before writing a full file.
#[derive(Default)]
pub(super) struct Created(Vec<(PathBuf, Id, bool)>);
fn parent<'a>(root: &Directory, path: &'a Path) -> io::Result<(Directory, &'a Path)> {
    let p = path.parent().ok_or_else(|| invalid("missing parent"))?;
    let leaf = path.file_name().ok_or_else(|| invalid("missing leaf"))?;
    Ok((
        root.child(if p.as_os_str().is_empty() {
            Path::new(".")
        } else {
            p
        })?,
        Path::new(leaf),
    ))
}
impl Created {
    pub fn dir(&mut self, root: &Directory, path: &Path) -> io::Result<Directory> {
        let (d, n) = parent(root, path)?;
        d.mkdir(n)?;
        let child = d.child(n)?;
        self.0.push((path.to_owned(), child.identity()?, true));
        Ok(child)
    }
    pub fn create(&mut self, root: &Directory, path: &Path) -> io::Result<File> {
        let (d, n) = parent(root, path)?;
        let f = d.create_file(n)?;
        self.0.push((path.to_owned(), file_id(&f)?, false));
        f.set_permissions(Permissions::from_mode(0o600))?;
        Ok(f)
    }
    pub fn file(&mut self, root: &Directory, path: &Path, data: &[u8]) -> io::Result<()> {
        let mut f = self.create(root, path)?;
        f.write_all(data)?;
        f.sync_data()
    }
    pub fn cleanup(&self, root: &Directory) -> io::Result<()> {
        for (path, expected, is_dir) in self.0.iter().rev() {
            let (d, n) = parent(root, path)?;
            if *is_dir {
                if d.child(n)?.identity()? != *expected {
                    return Err(invalid("owned directory replaced"));
                }
                d.rmdir(n)?;
            } else {
                if file_id(&regular(&d, n)?)? != *expected {
                    return Err(invalid("owned file replaced"));
                }
                d.unlink_file(n)?;
            }
        }
        Ok(())
    }
}
