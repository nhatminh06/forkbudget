//! Owned backing directories; filesystem visibility is a separate contract.
use crate::linux::Directory;
pub mod overlay;
pub mod store;
mod tree;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::MetadataExt;
use std::{
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub struct Workspace {
    parent: Directory,
    directory: Directory,
    name: String,
    identity: (u64, u64),
    files: Vec<(String, (u64, u64))>,
    dirs: Vec<(String, (u64, u64))>,
    path: PathBuf,
}
fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}
fn file_id(f: &File) -> io::Result<(u64, u64)> {
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(invalid("expected singly linked regular file"));
    }
    Ok((m.dev(), m.ino()))
}
impl Workspace {
    pub fn create(parent: &Path, name: &str, fixture: &Path, input: &[u8]) -> io::Result<Self> {
        if input.len() > 4096 {
            return Err(invalid("input exceeds 4096 bytes"));
        }
        let parent_fd = Directory::open(parent)?;
        let m = parent_fd.metadata()?;
        if m.uid() != crate::linux::current_ids().0 || m.mode() & 0o077 != 0 {
            return Err(invalid(
                "workspace parent must be private to current uid (0700)",
            ));
        }
        let source_parent =
            Directory::open(fixture.parent().ok_or_else(|| invalid("fixture parent"))?)?;
        let mut source = source_parent.file(Path::new(
            fixture
                .file_name()
                .ok_or_else(|| invalid("fixture filename"))?,
        ))?;
        if source.metadata()?.len() > 1024 * 1024 {
            return Err(invalid("fixture exceeds 1 MiB"));
        }
        let mut bytes = Vec::new();
        Read::by_ref(&mut source)
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 1024 * 1024 {
            return Err(invalid("fixture grew past 1 MiB"));
        }
        Self::populate(
            parent_fd,
            parent,
            name,
            &[("fixture", bytes.as_slice()), ("input", input)],
        )
    }
    fn populate(
        parent_fd: Directory,
        parent: &Path,
        name: &str,
        entries: &[(&str, &[u8])],
    ) -> io::Result<Self> {
        parent_fd.mkdir(Path::new(name))?;
        let directory = parent_fd.child(Path::new(name))?;
        let identity = directory.identity()?;
        let mut w = Self {
            parent: parent_fd,
            directory,
            name: name.into(),
            identity,
            files: vec![],
            dirs: vec![],
            path: parent.join(name),
        };
        let setup = (|| -> io::Result<()> {
            for n in ["work", "oldroot"] {
                w.directory.mkdir(Path::new(n))?;
                let id = w.directory.child(Path::new(n))?.identity()?;
                w.dirs.push((n.into(), id));
            }
            for &(n, b) in entries {
                let mut f = w.directory.create_file(Path::new(n))?;
                w.files.push((n.into(), file_id(&f)?));
                f.write_all(b)?;
            }
            Ok(())
        })();
        if let Err(e) = setup {
            return match w.cleanup() {
                Ok(()) => Err(e),
                Err(c) => Err(io::Error::other(format!(
                    "workspace setup: {e}; rollback: {c}"
                ))),
            };
        }
        Ok(w)
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn descriptor(&self) -> BorrowedFd<'_> {
        self.directory.descriptor()
    }
    pub fn cleanup_after(&self, lifecycle_verified: bool) -> io::Result<()> {
        if !lifecycle_verified {
            return Err(invalid(
                "process/cgroup cleanup unverified; workspace retained",
            ));
        }
        self.cleanup()
    }
    pub fn cleanup(&self) -> io::Result<()> {
        if self.parent.child(Path::new(&self.name))?.identity()? != self.identity {
            return Err(invalid("workspace replaced"));
        }
        for (n, id) in &self.files {
            if file_id(&self.directory.file(Path::new(n))?)? != *id {
                return Err(invalid("workspace file replaced"));
            }
        }
        for (n, id) in &self.dirs {
            if self.directory.child(Path::new(n))?.identity()? != *id {
                return Err(invalid("workspace directory replaced"));
            }
        }
        // Refuse unexpected files/nonempty dirs; never walk or recursively delete.
        for (n, _) in &self.dirs {
            self.directory.rmdir(Path::new(n))?;
        }
        for (n, _) in &self.files {
            self.directory.unlink_file(Path::new(n))?;
        }
        self.parent.rmdir(Path::new(&self.name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    pub(super) struct Fixture(pub(super) std::path::PathBuf);
    impl Fixture {
        pub(super) fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "fb-m23-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            fs::write(p.join("binary"), b"controlled fixture").unwrap();
            Self(p)
        }
        fn create(&self, name: &str, input: &[u8]) -> io::Result<Workspace> {
            Workspace::create(&self.0, name, &self.0.join("binary"), input)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn independent_inputs_and_owned_cleanup() {
        let f = Fixture::new();
        let a = f.create("job-a", b"alpha").unwrap();
        let b = f.create("job-b", b"beta").unwrap();
        assert_eq!(fs::read(f.0.join("job-a/input")).unwrap(), b"alpha");
        assert_eq!(fs::read(f.0.join("job-b/input")).unwrap(), b"beta");
        fs::write(f.0.join("job-a/work/state"), b"a").unwrap();
        fs::write(f.0.join("job-b/work/state"), b"b").unwrap();
        assert!(a.cleanup().is_err()); // Unknown artifacts are never recursively removed.
        fs::remove_file(f.0.join("job-a/work/state")).unwrap();
        fs::remove_file(f.0.join("job-b/work/state")).unwrap();
        a.cleanup().unwrap();
        b.cleanup().unwrap();
        assert!(f.0.join("binary").exists());
    }
    #[test]
    fn collision_and_traversal_refused() {
        let f = Fixture::new();
        let a = f.create("job", b"x").unwrap();
        assert!(f.create("job", b"y").is_err());
        for n in ["../outside", ".", "/tmp/bad", "a/b", ""] {
            assert!(f.create(n, b"").is_err());
        }
        a.cleanup().unwrap();
    }
    #[test]
    fn symlink_inputs_and_parents_refused() {
        let f = Fixture::new();
        symlink(f.0.join("binary"), f.0.join("alias")).unwrap();
        assert!(Workspace::create(&f.0, "job", &f.0.join("alias"), b"").is_err());
        assert!(!f.0.join("job").exists());
        symlink(&f.0, f.0.join("parent-link")).unwrap();
        assert!(
            Workspace::create(&f.0.join("parent-link"), "job", &f.0.join("binary"), b"").is_err()
        );
    }
    #[test]
    fn oversized_input_and_binary_refused_without_residue() {
        let f = Fixture::new();
        assert!(f.create("job", &vec![0; 4097]).is_err());
        let file = fs::File::create(f.0.join("large")).unwrap();
        file.set_len(1024 * 1024 + 1).unwrap();
        assert!(Workspace::create(&f.0, "job", &f.0.join("large"), b"").is_err());
        assert!(!f.0.join("job").exists());
    }
    #[test]
    fn replacement_is_not_deleted() {
        let f = Fixture::new();
        let w = f.create("job", b"x").unwrap();
        fs::rename(f.0.join("job/input"), f.0.join("saved")).unwrap();
        fs::write(f.0.join("job/input"), b"replacement").unwrap();
        assert!(w.cleanup().is_err());
        assert_eq!(fs::read(f.0.join("job/input")).unwrap(), b"replacement");
    }
    #[test]
    fn partial_setup_rolls_back_recorded_entries() {
        let f = Fixture::new();
        let parent = Directory::open(&f.0).unwrap();
        assert!(
            Workspace::populate(
                parent,
                &f.0,
                "job",
                &[("fixture", b"ok"), ("../outside", b"bad")]
            )
            .is_err()
        );
        assert!(!f.0.join("job").exists());
        assert!(f.0.join("binary").exists());
    }
    #[test]
    fn hardlinked_replacement_is_refused() {
        let f = Fixture::new();
        let w = f.create("job", b"x").unwrap();
        fs::hard_link(f.0.join("job/input"), f.0.join("link")).unwrap();
        assert!(w.cleanup().is_err());
        assert!(f.0.join("job/input").exists());
    }
    #[test]
    fn parent_root_replacement_is_refused() {
        let f = Fixture::new();
        let w = f.create("job", b"x").unwrap();
        fs::rename(f.0.join("job"), f.0.join("saved")).unwrap();
        fs::create_dir(f.0.join("job")).unwrap();
        assert!(w.cleanup().is_err());
        assert!(f.0.join("saved/input").exists());
    }
    #[test]
    fn uncertain_process_lifecycle_retains_workspace() {
        let f = Fixture::new();
        let w = f.create("job", b"x").unwrap();
        assert!(w.cleanup_after(false).is_err());
        assert!(f.0.join("job/input").exists());
        w.cleanup_after(true).unwrap();
    }
    #[test]
    fn writable_shared_parent_rejected() {
        let f = Fixture::new();
        fs::set_permissions(&f.0, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(f.create("job", b"").is_err());
    }
}
