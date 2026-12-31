//! Observation only. Never read, synthesize or replay raw layer data.
use super::{Directory, invalid, tree};
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
};

pub(crate) fn empty_pair(upper: &Directory, scratch: &Directory) -> io::Result<bool> {
    if upper.identity()? == scratch.identity()?
        || upper.metadata()?.dev() != scratch.metadata()?.dev()
    {
        return Err(invalid(
            "upper and scratch must be separate siblings on a single filesystem",
        ));
    }
    tree::names(upper, 0)?;
    tree::names(scratch, 0)?;
    Ok(true)
}

#[derive(Default, Debug)]
pub(super) struct Upper {
    pub logical: u64,
    pub allocated: u64,
    pub files: u64,
    pub whiteouts: u64,
    pub devices: u64,
    pub attributes: u64,
    pub dirs: u64,
    pub scratch_blocks: u64,
    pub scratch_entries: usize,
}

impl Upper {
    pub fn read(tmp: &Directory) -> io::Result<Self> {
        let upper = tmp.child(Path::new("upper"))?;
        let scratch = tmp.child(Path::new("scratch"))?;
        if upper.identity()? == scratch.identity()?
            || upper.metadata()?.dev() != scratch.metadata()?.dev()
        {
            return Err(invalid("layer mismatch"));
        }
        let mut out = Self::default();
        let entries = tree::names(&scratch, 64)?;
        out.scratch_entries = entries.len();
        out.scratch_blocks = scratch.metadata()?.blocks() * 512;
        for n in entries {
            out.scratch_blocks +=
                fs::symlink_metadata(tree::pinned(&scratch).join(n))?.blocks() * 512;
        }
        out.walk(&upper, 0)?;
        Ok(out)
    }
    fn walk(&mut self, d: &Directory, depth: usize) -> io::Result<()> {
        if depth > 6 {
            return Err(invalid("deep upper layer"));
        }
        self.allocated += d.metadata()?.blocks() * 512;
        for n in tree::names(d, 64)? {
            let path = tree::pinned(d).join(&n);
            let m = fs::symlink_metadata(&path)?;
            if m.is_dir() {
                self.dirs += 1;
                self.walk(&d.child(Path::new(&n))?, depth + 1)?;
                continue;
            }
            self.allocated += m.blocks() * 512;
            // Never open whiteouts. Observe via lstat or the kernel-exposed marker.
            if m.file_type().is_char_device() && m.rdev() == 0 {
                self.devices += 1;
            } else if m.is_file() && m.len() == 0 && crate::linux::whiteout_marker(&path)? {
                self.attributes += 1;
            } else if m.is_file() {
                self.logical += m.len();
                self.files += 1;
            } else {
                return Err(invalid("unqualified upper entry type"));
            }
        }
        self.whiteouts = self.devices + self.attributes;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::tests::Fixture;
    #[test]
    fn layers_must_be_fresh_and_cannot_alias() {
        let f = Fixture::new();
        let d = Directory::open(&f.0).unwrap();
        for name in ["upper", "scratch"] {
            d.mkdir(Path::new(name)).unwrap();
        }
        let upper = d.child(Path::new("upper")).unwrap();
        let work = d.child(Path::new("scratch")).unwrap();
        assert!(empty_pair(&upper, &work).unwrap());
        assert!(empty_pair(&upper, &upper).is_err());
        fs::write(f.0.join("upper/seed"), "stale").unwrap();
        assert!(empty_pair(&upper, &work).is_err());
        assert_eq!(Upper::read(&d).unwrap().logical, 5);
        fs::write(f.0.join("upper/empty"), "").unwrap();
        let view = Upper::read(&d).unwrap();
        assert_eq!((view.files, view.whiteouts), (2, 0));
        std::os::unix::fs::symlink("/", f.0.join("upper/refused")).unwrap();
        assert!(Upper::read(&d).is_err());
    }
}
