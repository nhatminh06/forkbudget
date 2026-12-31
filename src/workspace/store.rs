//! One private store, one immutable base, bounded branches and immutable checkpoints.
//! The directory lock spans admission, execution, verified cleanup and write-back.
use super::{
    Directory, file_id, invalid,
    tree::{self, Created, Tree},
};
use std::{
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Instant,
};

// FB31 entries stay byte-for-byte compatible. Prefix only the verified
// parent field: no guessed backend from filesystem layout or CLI spelling.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Layer {
    #[default]
    Copy,
    Shared,
    Private,
}
impl Layer {
    fn backend(self) -> &'static str {
        if self == Self::Copy {
            "full-copy"
        } else {
            "overlay"
        }
    }
    fn lineage(self, digest: &str) -> String {
        match self {
            Self::Copy => digest.to_owned(),
            Self::Shared => format!("shared:{digest}"),
            Self::Private => format!("private:{digest}"),
        }
    }
    fn decode(bytes: &[u8], parent: &str) -> Self {
        if parent != "-" {
            for kind in [Self::Shared, Self::Private] {
                if bytes.split(|c| *c == b' ').nth(2) == Some(kind.lineage(parent).as_bytes()) {
                    return kind;
                }
            }
        }
        Self::Copy
    }
    fn charge(self, stored: u64, base: u64) -> u64 {
        if self == Self::Shared { base } else { stored }
    }
}

pub fn backend(value: &str) -> io::Result<bool> {
    match value {
        "full-copy" => Ok(false),
        "overlay" => Ok(true),
        _ => Err(invalid("expected full-copy or overlay backend")),
    }
}

const BASE: &str = "base";
const STAGE: &str = ".building";
const MANIFEST: &str = "manifest";
const DATA: &str = "data";
const CHECKPOINTS: &str = ".checkpoints";
const CHECKPOINT_STAGE: &str = ".checkpoint-building";
const MAX_BRANCHES: usize = 8;
const MAX_CHECKPOINTS_PER_BRANCH: usize = 4;
const MAX_TOTAL: u64 = 16 * 1024 * 1024;
const MAX_MANIFEST: u64 = 32768;

pub fn branch_id(name: &str) -> io::Result<()> {
    tree::component(name)?;
    if name.starts_with('.') || name == BASE {
        return Err(invalid("reserved branch name"));
    }
    Ok(())
}

struct Store {
    parent: Directory,
    name: PathBuf,
    root: Directory,
}
impl Drop for Store {
    fn drop(&mut self) {
        // A concurrent spawn can briefly retain a CLOEXEC copy until exec.
        // Release this open description's flock at the actual lease boundary.
        if let Err(e) = self.root.unlock() {
            eprintln!("forkbudget store unlock failed: {e}");
        }
    }
}
impl Store {
    fn open(path: &Path, create: bool) -> io::Result<Self> {
        let parent = Directory::open(
            path.parent()
                .ok_or_else(|| invalid("missing store parent"))?,
        )?;
        if create {
            let m = parent.metadata()?;
            if m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0 {
                return Err(invalid("store parent must prevent foreign rename"));
            }
        }
        let name = PathBuf::from(
            path.file_name()
                .ok_or_else(|| invalid("missing store name"))?,
        );
        if create {
            parent.mkdir(&name)?;
            if let Err(error) = parent.sync_all() {
                return match parent.rmdir(&name) {
                    Ok(()) => Err(error),
                    Err(cleanup) => Err(io::Error::other(format!(
                        "store parent sync failed: {error}; created store cleanup failed: {cleanup}"
                    ))),
                };
            }
        }
        let root = parent.child(&name)?;
        let m = root.metadata()?;
        if m.uid() != crate::linux::current_ids().0 || m.mode() & 0o7777 != 0o700 {
            return Err(invalid("private self-owned 0700 store required"));
        }
        root.try_lock()?;
        Ok(Self { parent, name, root })
    }
    fn verify_root(&self) -> io::Result<()> {
        if self.parent.child(&self.name)?.identity()? != self.root.identity()? {
            return Err(invalid("workspace store replaced"));
        }
        Ok(())
    }
    fn remove_empty(&self) -> io::Result<()> {
        self.verify_root()?;
        self.parent.rmdir(&self.name)
    }
    fn entries(&self) -> io::Result<Vec<String>> {
        self.verify_root()?;
        let names = tree::names(&self.root, MAX_BRANCHES + 4)?;
        let mut branches = Vec::new();
        for n in &names {
            if n == CHECKPOINTS {
                self.checkpoint_dir(false)?;
            } else if n == CHECKPOINT_STAGE {
                return Err(invalid("checkpoint staging exists; run workspace recover"));
            } else if n != BASE {
                branch_id(n)?;
                branches.push(n.clone());
            }
        }
        Ok(branches)
    }
    fn load(&self, name: &str, parent: &str) -> io::Result<Entry> {
        self.verify_root()?;
        let entry = self.root.child(Path::new(name))?;
        if tree::names(&entry, 2)? != [DATA, MANIFEST] {
            return Err(invalid("unowned entry layout"));
        }
        let data = entry.child(Path::new(DATA))?;
        let mut meta = tree::regular(&entry, Path::new(MANIFEST))?;
        let mut bytes = Vec::new();
        Read::by_ref(&mut meta)
            .take(MAX_MANIFEST + 1)
            .read_to_end(&mut bytes)?;
        let tree = Tree::read(&data)?;
        let layer = Layer::decode(&bytes, parent);
        if layer == Layer::Shared && tree.count() != 0 {
            return Err(invalid("overlay reference contains unexpected data"));
        }
        let expected = self.record(
            name,
            &layer.lineage(parent),
            &entry,
            &data,
            file_id(&meta)?,
            &tree,
        )?;
        if bytes != expected.as_bytes() {
            return Err(invalid("manifest, ownership or content mismatch"));
        }
        Ok(Entry {
            layer,
            dir: entry,
            tree,
            metadata: file_id(&meta)?,
            data_id: data.identity()?,
        })
    }
    fn record(
        &self,
        name: &str,
        parent: &str,
        entry: &Directory,
        data: &Directory,
        meta: (u64, u64),
        tree: &Tree,
    ) -> io::Result<String> {
        let m = entry.metadata()?;
        let d = data.metadata()?;
        if [&m, &d]
            .iter()
            .any(|m| m.uid() != crate::linux::current_ids().0 || m.mode() & 0o7777 != 0o700)
        {
            return Err(invalid("invalid storage directory"));
        }
        let version = if parent.starts_with("shared:") {
            "FB32S"
        } else if parent.starts_with("private:") {
            "FB32P"
        } else {
            "FB31"
        };
        Ok(format!(
            "{version} {name} {parent} {} {:?} {:?} {:?} {:?} {} {}\n{}",
            tree.digest,
            self.root.identity()?,
            entry.identity()?,
            meta,
            data.identity()?,
            d.ctime(),
            d.ctime_nsec(),
            tree.records()
        ))
    }
    // Validate the inventory before budget admission, including every sibling.
    fn usage(&self, parent: &str, base_bytes: u64) -> io::Result<(usize, u64)> {
        let verified_base = self.load(BASE, "-")?;
        if verified_base.tree.digest != parent || verified_base.tree.logical != base_bytes {
            return Err(invalid("base identity changed during storage accounting"));
        }
        let names = self.entries()?;
        let mut bytes = base_bytes
            .checked_add(self.checkpoint_usage(parent, base_bytes)?)
            .ok_or_else(|| invalid("aggregate store limit exceeded"))?;
        for n in &names {
            let other = self.load(n, parent)?;
            bytes = bytes
                .checked_add(other.layer.charge(other.tree.logical, base_bytes))
                .ok_or_else(|| invalid("aggregate store limit exceeded"))?;
            if bytes > MAX_TOTAL {
                return Err(invalid("aggregate store limit exceeded"));
            }
        }
        if bytes > MAX_TOTAL {
            return Err(invalid("aggregate store limit exceeded"));
        }
        Ok((names.len(), bytes))
    }
    fn checkpoint_dir(&self, create: bool) -> io::Result<Option<Directory>> {
        match self.root.child(Path::new(CHECKPOINTS)) {
            Ok(dir) => {
                let m = dir.metadata()?;
                if m.uid() != crate::linux::current_ids().0 || m.mode() & 0o7777 != 0o700 {
                    return Err(invalid("invalid checkpoint directory ownership"));
                }
                Ok(Some(dir))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
                self.root.mkdir(Path::new(CHECKPOINTS))?;
                self.root.child(Path::new(CHECKPOINTS)).map(Some)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn checkpoint_usage(&self, base: &str, base_bytes: u64) -> io::Result<u64> {
        let Some(dir) = self.checkpoint_dir(false)? else {
            return Ok(0);
        };
        let names = tree::names(&dir, MAX_BRANCHES * MAX_CHECKPOINTS_PER_BRANCH + 1)?;
        let mut total = 0u64;
        let mut by_branch = std::collections::BTreeMap::<String, usize>::new();
        for name in names {
            let cp = self.load_checkpoint(&name, base, base_bytes)?;
            let count = by_branch.entry(cp.branch.clone()).or_default();
            *count += 1;
            if *count > MAX_CHECKPOINTS_PER_BRANCH {
                return Err(invalid("checkpoint retention limit exceeded"));
            }
            total = total
                .checked_add(cp.tree.logical)
                .ok_or_else(|| invalid("checkpoint storage limit exceeded"))?;
            if total > MAX_TOTAL {
                return Err(invalid("checkpoint storage limit exceeded"));
            }
        }
        Ok(total)
    }
    fn load_checkpoint(&self, id: &str, base: &str, _base_bytes: u64) -> io::Result<Checkpoint> {
        tree::component(id)?;
        let dir = self
            .checkpoint_dir(false)?
            .ok_or_else(|| invalid("checkpoint directory missing"))?
            .child(Path::new(id))?;
        let directory_meta = dir.metadata()?;
        if directory_meta.uid() != crate::linux::current_ids().0
            || directory_meta.mode() & 0o7777 != 0o700
        {
            return Err(invalid("invalid checkpoint entry ownership"));
        }
        if tree::names(&dir, 2)? != [DATA, MANIFEST] {
            return Err(invalid("checkpoint entry layout mismatch"));
        }
        let data = dir.child(Path::new(DATA))?;
        let data_meta = data.metadata()?;
        if data_meta.uid() != crate::linux::current_ids().0 || data_meta.mode() & 0o7777 != 0o700 {
            return Err(invalid("invalid checkpoint data ownership"));
        }
        let tree = Tree::read(&data)?;
        let mut manifest = tree::regular(&dir, Path::new(MANIFEST))?;
        if manifest.metadata()?.mode() & 0o7777 != 0o600 {
            return Err(invalid("checkpoint manifest permissions mismatch"));
        }
        let mut bytes = Vec::new();
        Read::by_ref(&mut manifest)
            .take(MAX_MANIFEST + 1)
            .read_to_end(&mut bytes)?;
        let text =
            std::str::from_utf8(&bytes).map_err(|_| invalid("invalid checkpoint manifest"))?;
        let mut fields = text.lines().next().unwrap_or("").split(' ');
        let (
            Some(magic),
            Some(schema),
            Some(recorded_id),
            Some(branch),
            Some(parent),
            Some(recorded_base),
            Some(digest),
            Some(logical),
            Some(_entry_id),
            Some(_data_id),
            Some(_meta_id),
            None,
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            return Err(invalid("malformed checkpoint manifest"));
        };
        branch_id(branch)?;
        if magic != "FB33" || schema != "1" {
            return Err(invalid("unsupported checkpoint schema"));
        }
        if parent.len() != 64 || !parent.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(invalid("invalid checkpoint parent identity"));
        }
        if recorded_id != id
            || recorded_base != base
            || digest != tree.digest
            || logical != tree.logical.to_string()
        {
            return Err(invalid("checkpoint identity, base or content mismatch"));
        }
        let expected = checkpoint_record(
            id,
            branch,
            parent,
            base,
            (dir.identity()?, data.identity()?, file_id(&manifest)?),
            &tree,
        );
        if bytes != expected.as_bytes() {
            return Err(invalid("checkpoint manifest or ownership mismatch"));
        }
        Ok(Checkpoint {
            dir,
            tree,
            branch: branch.to_owned(),
            parent: parent.to_owned(),
        })
    }
    fn create_checkpoint(
        &self,
        branch: &str,
        base: &str,
        source: &Tree,
        id: &str,
    ) -> io::Result<()> {
        let total_start = Instant::now();
        tree::component(id)?;
        if id.starts_with('.') || id == BASE {
            return Err(invalid("reserved checkpoint identity"));
        }
        let base_entry = self.load(BASE, "-")?;
        if base_entry.tree.digest != base {
            return Err(invalid("base changed before checkpoint"));
        }
        let current = self.load(branch, base)?;
        if current.tree.digest != source.digest && current.layer != Layer::Shared {
            return Err(invalid("branch changed before checkpoint"));
        }
        let existing = self
            .checkpoint_dir(false)?
            .map(|dir| tree::names(&dir, MAX_BRANCHES * MAX_CHECKPOINTS_PER_BRANCH + 1))
            .transpose()?
            .unwrap_or_default();
        if existing.iter().any(|n| n == id) {
            return Err(invalid("duplicate checkpoint identity"));
        }
        let mut branch_checkpoints = 0;
        for n in &existing {
            if self
                .load_checkpoint(n, base, base_entry.tree.logical)?
                .branch
                == branch
            {
                branch_checkpoints += 1;
            }
        }
        if branch_checkpoints >= MAX_CHECKPOINTS_PER_BRANCH {
            return Err(invalid("checkpoint retention limit exceeded"));
        }
        let (_, used) = self.usage(base, base_entry.tree.logical)?;
        if used
            .checked_add(source.logical)
            .is_none_or(|n| n > MAX_TOTAL)
        {
            return Err(invalid(
                "checkpoint exceeds aggregate logical storage limit",
            ));
        }
        if self.root.available_bytes()?
            < source
                .logical
                .saturating_mul(2)
                .saturating_add(MAX_MANIFEST)
        {
            return Err(invalid(
                "insufficient available space for checkpoint staging",
            ));
        }
        let stage = self.root.child(Path::new(CHECKPOINT_STAGE)).or_else(|e| {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
            self.root.mkdir(Path::new(CHECKPOINT_STAGE))?;
            self.root.child(Path::new(CHECKPOINT_STAGE))
        })?;
        if !tree::names(&stage, 1)?.is_empty() {
            return Err(invalid("checkpoint staging already exists; run recover"));
        }
        let mut marker = stage.create_file(Path::new("owner"))?;
        marker.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        marker.write_all(b"FB33 staging 1\n")?;
        marker.sync_all()?;
        stage.sync_all()?;
        self.root.sync_all()?;
        let mut owned = Created::default();
        let mut copy_ns = 0;
        let mut verify_ns = 0;
        let mut sync_ns = 0;
        let mut publication_ns = 0;
        let checkpoint = (|| {
            let cp = owned.dir(&stage, Path::new("checkpoint"))?;
            let data = owned.dir(&cp, Path::new(DATA))?;
            let mut files = Created::default();
            let copy_start = Instant::now();
            source.copy_to(&data, &mut files)?;
            copy_ns = copy_start.elapsed().as_nanos();
            let verify_start = Instant::now();
            let verified = Tree::read(&data)?;
            if verified.digest != source.digest {
                return Err(invalid("checkpoint staged digest mismatch"));
            }
            verify_ns = verify_start.elapsed().as_nanos();
            let sync_start = Instant::now();
            #[cfg(test)]
            checkpoint_test_failure(1)?;
            verified.sync_all(&data)?;
            let mut meta = owned.create(&cp, Path::new(MANIFEST))?;
            let parent = if current.layer == Layer::Shared {
                base_entry.tree.digest.as_str()
            } else {
                current.tree.digest.as_str()
            };
            meta.write_all(
                checkpoint_record(
                    id,
                    branch,
                    parent,
                    base,
                    (cp.identity()?, data.identity()?, file_id(&meta)?),
                    &verified,
                )
                .as_bytes(),
            )?;
            meta.sync_all()?;
            #[cfg(test)]
            checkpoint_test_failure(2)?;
            cp.sync_all()?;
            stage.sync_all()?;
            let checkpoints = self
                .checkpoint_dir(true)?
                .expect("created checkpoint directory");
            self.root.sync_all()?;
            sync_ns = sync_start.elapsed().as_nanos();
            let publication_start = Instant::now();
            stage.publish_into(Path::new("checkpoint"), &checkpoints, Path::new(id), false)?;
            #[cfg(test)]
            checkpoint_test_failure(3)?;
            checkpoints.sync_all()?;
            self.root.sync_all()?;
            publication_ns = publication_start.elapsed().as_nanos();
            Ok(())
        })();
        match checkpoint {
            Ok(()) => {
                let cleanup_start = Instant::now();
                stage.unlink_file(Path::new("owner"))?;
                self.root.rmdir(Path::new(CHECKPOINT_STAGE))?;
                self.root.sync_all()?;
                eprintln!(
                    "forkbudget checkpoint id={id} copy_ns={copy_ns} verify_ns={verify_ns} sync_ns={sync_ns} publication_ns={publication_ns} cleanup_ns={} total_ns={}",
                    cleanup_start.elapsed().as_nanos(),
                    total_start.elapsed().as_nanos()
                );
                Ok(())
            }
            Err(e) => Err(io::Error::other(format!(
                "checkpoint publication state requires recovery: {e}"
            ))),
        }
    }
    fn publish(
        &self,
        name: &str,
        parent: &str,
        source: &Tree,
        prior: Option<&Entry>,
    ) -> io::Result<Entry> {
        let layer = prior.map_or_else(
            || {
                if parent.starts_with("shared:") {
                    Layer::Shared
                } else {
                    Layer::Copy
                }
            },
            |old| {
                if old.layer == Layer::Copy {
                    Layer::Copy
                } else {
                    Layer::Private
                }
            },
        );
        let parent = if prior.is_some() {
            layer.lineage(parent)
        } else {
            parent.to_owned()
        };
        let mut owned = Created::default();
        let stage = owned.dir(&self.root, Path::new(STAGE))?;
        let mut content = Created::default();
        let mut published = false;
        let work = (|| {
            let data = content.dir(&stage, Path::new(DATA))?;
            let mut files = Created::default();
            let copy = source.copy_to(&data, &mut files);
            if let Err(e) = copy {
                return rollback(e, files.cleanup(&data));
            }
            let verified = (|| {
                let tree = Tree::read(&data)?;
                if tree.digest != source.digest {
                    return Err(invalid("publication digest mismatch"));
                }
                tree.sync_all(&data)?;
                let mut meta = content.create(&stage, Path::new(MANIFEST))?;
                let mid = file_id(&meta)?;

                let record = self.record(name, &parent, &stage, &data, mid, &tree)?;
                if record.len() > MAX_MANIFEST as usize {
                    return Err(invalid("manifest too large"));
                }
                meta.write_all(record.as_bytes())?;
                meta.sync_all()?;
                let mut persisted = Vec::new();
                tree::regular(&stage, Path::new(MANIFEST))?
                    .take(MAX_MANIFEST + 1)
                    .read_to_end(&mut persisted)?;
                if persisted != record.as_bytes() {
                    return Err(invalid("manifest readback failed"));
                }
                self.verify_root()?;
                if self.root.child(Path::new(STAGE))?.identity()? != stage.identity()? {
                    return Err(invalid("staging directory replaced"));
                }
                if let Some(old) = prior {
                    old.check_name(&self.root, name)?;
                }
                stage.sync_all()?;
                let data_id = data.identity()?;
                #[cfg(test)]
                workspace_test_failure(1)?;
                self.root
                    .publish(Path::new(STAGE), Path::new(name), prior.is_some())?;
                published = true;
                #[cfg(test)]
                workspace_test_failure(2)?;
                self.root.sync_all().map_err(|e| {
                    io::Error::other(format!(
                        "published but directory sync failed; recovery required: {e}"
                    ))
                })?;
                Ok((mid, data_id, tree))
            })();
            if let Err(e) = verified {
                // Refuse to clean a replaced staging root. No fallible step follows the rename.
                if self
                    .root
                    .child(Path::new(STAGE))
                    .and_then(|d| d.identity())
                    .ok()
                    != Some(stage.identity()?)
                {
                    return Err(io::Error::other(format!(
                        "publication state uncertain: {e}"
                    )));
                }
                return rollback(e, files.cleanup(&data));
            }
            verified
        })();
        let (metadata, data_id, tree) = match work {
            Ok(entry) => entry,
            Err(e) => {
                if published {
                    return Err(io::Error::other(format!(
                        "published but post-commit work failed; recovery required: {e}"
                    )));
                }
                return rollback(
                    e,
                    content
                        .cleanup(&stage)
                        .and_then(|_| owned.cleanup(&self.root)),
                );
            }
        };
        if let Some(old) = prior {
            old.erase(&self.root, STAGE).map_err(|e| {
                io::Error::other(format!("published, displaced tree retained: {e}"))
            })?;
        }
        Ok(Entry {
            layer,
            dir: stage,
            metadata,
            data_id,
            tree,
        })
    }
    fn recover(&self) -> io::Result<usize> {
        self.verify_root()?;
        let base = self.load(BASE, "-")?;
        let names = tree::names(&self.root, MAX_BRANCHES + 4)?;
        for name in &names {
            if name == BASE || name == CHECKPOINTS || name == CHECKPOINT_STAGE || name == STAGE {
                continue;
            }
            branch_id(name)?;
            self.load(name, &base.tree.digest)?;
        }
        self.checkpoint_usage(&base.tree.digest, base.tree.logical)?;
        let mut removed = 0;
        if let Ok(stage) = self.root.child(Path::new(CHECKPOINT_STAGE)) {
            let metadata = stage.metadata()?;
            if metadata.uid() != crate::linux::current_ids().0 || metadata.mode() & 0o7777 != 0o700
            {
                return Err(invalid("ambiguous checkpoint staging ownership; preserved"));
            }
            let names = tree::names(&stage, 3)?;
            if !names.iter().any(|n| n == "owner")
                || names.iter().any(|n| n != "owner" && n != "checkpoint")
            {
                return Err(invalid("ambiguous checkpoint staging layout; preserved"));
            }
            let mut owner = tree::regular(&stage, Path::new("owner"))?;
            if owner.metadata()?.mode() & 0o7777 != 0o600 {
                return Err(invalid("ambiguous checkpoint owner permissions; preserved"));
            }
            let mut marker = Vec::new();
            Read::by_ref(&mut owner).take(32).read_to_end(&mut marker)?;
            if marker != b"FB33 staging 1\n" {
                return Err(invalid("ambiguous checkpoint staging marker; preserved"));
            }
            if names.iter().any(|n| n == "checkpoint") {
                let pending = stage.child(Path::new("checkpoint"))?;
                let pending_names = tree::names(&pending, 3)?;
                if pending_names.iter().any(|n| n != DATA && n != MANIFEST) {
                    return Err(invalid("ambiguous checkpoint payload; preserved"));
                }
                if pending_names.iter().any(|n| n == DATA) {
                    let data = pending.child(Path::new(DATA))?;
                    let tree = Tree::read(&data).map_err(|e| {
                        io::Error::other(format!("incomplete checkpoint payload preserved: {e}"))
                    })?;
                    tree.inventory().cleanup(&data)?;
                    pending.rmdir(Path::new(DATA))?;
                }
                if pending_names.iter().any(|n| n == MANIFEST) {
                    tree::regular(&pending, Path::new(MANIFEST))?;
                    pending.unlink_file(Path::new(MANIFEST))?;
                }
                stage.rmdir(Path::new("checkpoint"))?;
            }
            stage.unlink_file(Path::new("owner"))?;
            self.root.rmdir(Path::new(CHECKPOINT_STAGE))?;
            self.root.sync_all()?;
            removed += 1;
        }
        if let Ok(_staged) = self.root.child(Path::new(STAGE)) {
            let entry = self.load_staged(&base.tree.digest).map_err(|e| {
                io::Error::other(format!("ambiguous workspace staging preserved: {e}"))
            })?;
            entry.erase(&self.root, STAGE)?;
            self.root.sync_all()?;
            removed += 1;
        }
        if let Some(checkpoints) = self.checkpoint_dir(false)?
            && tree::names(&checkpoints, MAX_BRANCHES * MAX_CHECKPOINTS_PER_BRANCH + 1)?.is_empty()
        {
            self.root.rmdir(Path::new(CHECKPOINTS))?;
            self.root.sync_all()?;
        }
        Ok(removed)
    }
    fn load_staged(&self, base: &str) -> io::Result<Entry> {
        let dir = self.root.child(Path::new(STAGE))?;
        if tree::names(&dir, 2)? != [DATA, MANIFEST] {
            return Err(invalid("incomplete staging layout"));
        }
        let data = dir.child(Path::new(DATA))?;
        let mut manifest = tree::regular(&dir, Path::new(MANIFEST))?;
        let mut bytes = Vec::new();
        Read::by_ref(&mut manifest)
            .take(MAX_MANIFEST + 1)
            .read_to_end(&mut bytes)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid("invalid staging manifest"))?;
        let mut fields = text.lines().next().unwrap_or("").split(' ');
        let (Some(version), Some(name), Some(parent)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Err(invalid("invalid staging record"));
        };
        if !matches!(version, "FB31" | "FB32S" | "FB32P") {
            return Err(invalid("unsupported staging record"));
        }
        branch_id(name)?;
        let tree = Tree::read(&data)?;
        let layer = Layer::decode(&bytes, parent);
        let expected = self.record(name, parent, &dir, &data, file_id(&manifest)?, &tree)?;
        if bytes != expected.as_bytes() {
            return Err(invalid("staging manifest or ownership mismatch"));
        }
        if version
            != if layer == Layer::Shared {
                "FB32S"
            } else if layer == Layer::Private {
                "FB32P"
            } else {
                "FB31"
            }
        {
            return Err(invalid("staging backend metadata mismatch"));
        }
        if !parent.starts_with("shared:") && parent != base && !parent.starts_with("private:") {
            return Err(invalid("staging base identity mismatch"));
        }
        Ok(Entry {
            layer,
            dir,
            metadata: file_id(&manifest)?,
            data_id: data.identity()?,
            tree,
        })
    }
}

fn rollback<T>(failure: io::Error, cleanup: io::Result<()>) -> io::Result<T> {
    match cleanup {
        Ok(()) => Err(failure),
        Err(e) => Err(io::Error::other(format!(
            "{failure}; incomplete owned cleanup: {e}"
        ))),
    }
}
fn checkpoint_record(
    id: &str,
    branch: &str,
    parent: &str,
    base: &str,
    ownership: ((u64, u64), (u64, u64), (u64, u64)),
    tree: &Tree,
) -> String {
    let (entry, data, meta) = ownership;
    format!(
        "FB33 1 {id} {branch} {parent} {base} {} {} {}:{} {}:{} {}:{}\n{}",
        tree.digest,
        tree.logical,
        entry.0,
        entry.1,
        data.0,
        data.1,
        meta.0,
        meta.1,
        tree.records()
    )
}
#[cfg(test)]
thread_local! {
    static CHECKPOINT_FAILPOINT: std::sync::atomic::AtomicU8 = const { std::sync::atomic::AtomicU8::new(0) };
}
#[cfg(test)]
fn checkpoint_test_failure(point: u8) -> io::Result<()> {
    use std::sync::atomic::Ordering;
    if CHECKPOINT_FAILPOINT
        .with(|p| p.compare_exchange(point, 0, Ordering::SeqCst, Ordering::SeqCst))
        .is_ok()
    {
        Err(io::Error::other(format!(
            "injected checkpoint failure point {point}"
        )))
    } else {
        Ok(())
    }
}
#[cfg(test)]
thread_local! {
    static WORKSPACE_FAILPOINT: std::sync::atomic::AtomicU8 = const { std::sync::atomic::AtomicU8::new(0) };
}
#[cfg(test)]
fn workspace_test_failure(point: u8) -> io::Result<()> {
    use std::sync::atomic::Ordering;
    if WORKSPACE_FAILPOINT
        .with(|p| p.compare_exchange(point, 0, Ordering::SeqCst, Ordering::SeqCst))
        .is_ok()
    {
        Err(io::Error::other(format!(
            "injected workspace failure point {point}"
        )))
    } else {
        Ok(())
    }
}
struct Checkpoint {
    dir: Directory,
    tree: Tree,
    branch: String,
    parent: String,
}
impl Checkpoint {
    fn erase(self, parent: &Directory, id: &str) -> io::Result<()> {
        let checkpoints = parent.child(Path::new(CHECKPOINTS))?;
        if checkpoints.child(Path::new(id))?.identity()? != self.dir.identity()? {
            return Err(invalid("checkpoint replaced"));
        }
        let data = self.dir.child(Path::new(DATA))?;
        self.tree.inventory().cleanup(&data)?;
        self.dir.rmdir(Path::new(DATA))?;
        self.dir.unlink_file(Path::new(MANIFEST))?;
        if checkpoints.child(Path::new(id))?.identity()? != self.dir.identity()? {
            return Err(invalid("checkpoint replaced during removal"));
        }
        checkpoints.rmdir(Path::new(id))?;
        if tree::names(&checkpoints, MAX_BRANCHES * MAX_CHECKPOINTS_PER_BRANCH + 1)?.is_empty() {
            parent.rmdir(Path::new(CHECKPOINTS))?;
        }
        parent.sync_all()
    }
}
struct Entry {
    layer: Layer,
    dir: Directory,
    tree: Tree,
    metadata: (u64, u64),
    data_id: (u64, u64),
}
impl Entry {
    fn check_name(&self, root: &Directory, name: &str) -> io::Result<()> {
        if root.child(Path::new(name))?.identity()? != self.dir.identity()? {
            return Err(invalid("entry replaced"));
        }
        Ok(())
    }
    fn erase(&self, root: &Directory, name: &str) -> io::Result<()> {
        self.check_name(root, name)?;
        let data = self.dir.child(Path::new(DATA))?;
        if data.identity()? != self.data_id
            || file_id(&tree::regular(&self.dir, Path::new(MANIFEST))?)? != self.metadata
            || tree::names(&self.dir, 2)? != [DATA, MANIFEST]
        {
            return Err(invalid("entry ownership changed"));
        }
        self.tree.inventory().cleanup(&data)?;
        self.dir.rmdir(Path::new(DATA))?;
        self.dir.unlink_file(Path::new(MANIFEST))?;
        self.check_name(root, name)?;
        root.rmdir(Path::new(name))
    }
    fn describe(&self, name: &str, parent: &str, base: Option<&Tree>) {
        let t = if self.layer == Layer::Shared {
            base.expect("verified shared base")
        } else {
            &self.tree
        };
        let state = match self.layer {
            Layer::Copy => "ready",
            Layer::Shared => "unmounted",
            Layer::Private => "materialized",
        };
        println!(
            r#"{{"name":"{name}","digest":"{}","parent":"{parent}","files":{},"directories":{},"logical_bytes":{},"allocated_bytes":{},"backend":"{}","state":"{state}","stored_bytes":{},"stored_allocation":{}}}"#,
            t.digest,
            t.files,
            t.count() - t.files,
            t.logical,
            t.allocated,
            self.layer.backend(),
            self.tree.logical,
            self.tree.allocated
        );
    }
}

pub fn disjoint(store: &Path, source: &Path) -> io::Result<()> {
    if store.starts_with(source) || source.starts_with(store) {
        return Err(invalid(
            "store must be separate from source and temporary workspace",
        ));
    }
    Ok(())
}
fn snapshot(store: &Path, path: &str) -> io::Result<Tree> {
    disjoint(store, Path::new(path))?;
    let d = Directory::open(Path::new(path))?;
    let first = Tree::read(&d)?;
    let reopened = Directory::open(Path::new(path))?;
    let second = Tree::read(&reopened)?;
    if first.records() != second.records() || d.identity()? != reopened.identity()? {
        return Err(invalid("source changed during import"));
    }
    Ok(first)
}

pub struct Branch {
    store: Store,
    name: String,
    base: String,
    entry: Entry,
    used: u64,
    work: Option<Directory>,
    pub(super) lower: Option<Directory>,
    pub(super) backing: Option<Directory>,
    pub(super) original: String,
}
impl Branch {
    pub fn acquire(path: &Path, name: &str) -> io::Result<Self> {
        branch_id(name)?;
        let store = Store::open(path, false)?;
        let base_entry = store.load(BASE, "-")?;
        let base = base_entry.tree;
        let (_, used) = store.usage(&base.digest, base.logical)?;
        let entry = store.load(name, &base.digest)?;
        let (lower, original) = match entry.layer {
            Layer::Copy => (None, entry.tree.digest.clone()),
            Layer::Shared | Layer::Private => {
                let (dir, tree) = if entry.layer == Layer::Shared {
                    (&base_entry.dir, &base)
                } else {
                    (&entry.dir, &entry.tree)
                };
                let lower = dir.child(Path::new(DATA))?;
                tree.verify_lower(&lower)?;
                (Some(lower), tree.digest.clone())
            }
        };
        Ok(Self {
            store,
            name: name.into(),
            base: base.digest,
            entry,
            used,
            work: None,
            lower,
            original,
            backing: None,
        })
    }
    // A fresh tmpfs disappears when the trusted supervisor drops this pin.
    pub fn admission(&self) -> (&str, &str, &str, u64, u64) {
        let t = &self.entry.tree;
        (
            &self.name,
            &self.base,
            &self.original,
            t.logical,
            t.allocated,
        )
    }
    pub fn overlay(&self) -> bool {
        self.entry.layer != Layer::Copy
    }
    pub fn lower_fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        self.lower.as_ref().map(Directory::descriptor)
    }
    pub fn check_backend(&self, requested: bool) -> io::Result<()> {
        if requested != self.overlay() {
            return Err(invalid(
                "backend mismatch; explicitly select stored backend",
            ));
        }
        Ok(())
    }
    pub fn seed(&mut self, dir: Directory) -> io::Result<()> {
        if self.overlay() || self.work.is_some() || !tree::names(&dir, 0)?.is_empty() {
            return Err(invalid("expected fresh workspace"));
        }
        self.entry.tree.copy_to(&dir, &mut Created::default())?;
        self.work = Some(dir);
        Ok(())
    }
    pub fn pin_overlay(&mut self, merged: Directory, backing: Directory) -> io::Result<()> {
        if !self.overlay() || self.work.is_some() || self.backing.is_some() {
            return Err(invalid("unexpected overlay ready barrier"));
        }
        let snapshot = Tree::merged(&merged)?;
        let stats = super::overlay::Upper::read(&backing)?;
        if snapshot.digest != self.original || stats.files + stats.dirs + stats.whiteouts != 0 {
            return Err(invalid(
                "new merged view or private upper does not match input",
            ));
        }
        self.work = Some(merged);
        self.backing = Some(backing);
        Ok(())
    }
    pub fn measured(&self) -> bool {
        self.work.is_some()
    }
    pub(crate) fn release_views(&mut self, clean: bool) -> io::Result<Option<Tree>> {
        let Some(work) = self.work.take() else {
            return Ok(None);
        };
        let backing = self.backing.take();
        if !clean {
            return Ok(None);
        }
        let snapshot = if let Some(pin) = backing {
            let u = super::overlay::Upper::read(&pin)?;
            eprintln!(
                "forkbudget upper_bytes={} upper_blocks_bytes={} upper_files={} upper_dirs={} whiteouts={} dev_whiteouts={} xattr_whiteouts={} scratch_entries={} scratch_blocks_bytes={}",
                u.logical,
                u.allocated,
                u.files,
                u.dirs,
                u.whiteouts,
                u.devices,
                u.attributes,
                u.scratch_entries,
                u.scratch_blocks
            );
            Tree::merged(&work)?
        } else {
            Tree::read(&work)?
        };
        eprintln!(
            "forkbudget merged_digest={} merged_logical={} merged_blocks_bytes={}",
            snapshot.digest, snapshot.logical, snapshot.allocated
        );
        Ok(Some(snapshot))
    }
    #[cfg(test)]
    pub fn finish(mut self, success: bool) -> io::Result<()> {
        let tree = self.release_views(success)?;
        self.commit(success, tree)
    }
    pub(crate) fn commit(&self, success: bool, tree: Option<Tree>) -> io::Result<()> {
        if success {
            let out = tree.ok_or_else(|| invalid("branch never admitted"))?;
            if self.overlay() && self.original == out.digest {
                self.unchanged()?;
                eprintln!("forkbudget publication=unchanged staged_logical=0");
            } else {
                let next = self.replace(&out)?;
                eprintln!(
                    "forkbudget publication=exchanged staged_logical={} stored_allocation={}",
                    next.tree.logical, next.tree.allocated
                );
            }
        } else {
            eprintln!("forkbudget publication=discarded");
        }
        Ok(())
    }
    fn unchanged(&self) -> io::Result<()> {
        let base = self.store.load(BASE, "-")?;
        let current = self.store.load(&self.name, &self.base)?;
        if base.tree.digest != self.base
            || current.layer != self.entry.layer
            || current.dir.identity()? != self.entry.dir.identity()?
            || current.tree.records() != self.entry.tree.records()
        {
            return Err(invalid("branch or parent changed during use"));
        }
        Ok(())
    }
    fn replace(&self, tree: &Tree) -> io::Result<Entry> {
        if self.used + tree.logical > MAX_TOTAL {
            return Err(invalid("aggregate limit including staging exceeds 16 MiB"));
        }
        self.unchanged()?;
        self.store
            .publish(&self.name, &self.base, tree, Some(&self.entry))
    }
}

fn command(args: &[String]) -> io::Result<()> {
    let [op, root, rest @ ..] = args else {
        return Err(invalid("expected workspace action and absolute store"));
    };
    let root = Path::new(root);
    match (op.as_str(), rest) {
        ("import", [source]) => {
            let tree = snapshot(root, source)?;
            let s = Store::open(root, true)?;
            match s.publish(BASE, "-", &tree, None) {
                Ok(entry) => entry.describe(BASE, "-", None),
                Err(e) => return rollback(e, s.remove_empty()),
            }
        }
        ("branch", [name]) | ("branch", [name, _, _]) => {
            let overlay = match rest {
                [_] => false,
                [_, flag, b] if flag == "--backend" => backend(b)?,
                _ => return Err(invalid("expected --backend full-copy|overlay")),
            };
            branch_id(name)?;
            let s = Store::open(root, false)?;
            let base = s.load(BASE, "-")?.tree;
            let (count, used) = s.usage(&base.digest, base.logical)?;
            if count >= MAX_BRANCHES || used + base.logical > MAX_TOTAL {
                return Err(invalid("branch count or aggregate limit exceeded"));
            }
            if overlay {
                s.publish(
                    name,
                    &Layer::Shared.lineage(&base.digest),
                    &Tree::empty()?,
                    None,
                )?
                .describe(name, &base.digest, Some(&base));
            } else {
                s.publish(name, &base.digest, &base, None)?
                    .describe(name, &base.digest, None);
            }
        }
        ("update", [name, source]) => {
            let branch = Branch::acquire(root, name)?;
            if branch.overlay() {
                return Err(invalid("overlay updates require isolated execution"));
            }
            branch
                .replace(&snapshot(root, source)?)?
                .describe(name, &branch.base, None);
        }
        ("inspect" | "remove", [name]) => {
            if name != BASE {
                branch_id(name)?;
            }
            let s = Store::open(root, false)?;
            let base = s.load(BASE, "-")?;
            let digest = base.tree.digest.clone();
            let parent = if name == BASE { "-" } else { &digest };
            let other;
            let entry = if name == BASE {
                &base
            } else {
                other = s.load(name, parent)?;
                &other
            };
            if op == "inspect" {
                entry.describe(name, parent, Some(&base.tree));
            } else {
                s.entries()?;
                let has_checkpoints = if let Some(d) = s.checkpoint_dir(false)? {
                    if tree::names(&d, MAX_BRANCHES * MAX_CHECKPOINTS_PER_BRANCH + 1)?.is_empty() {
                        s.root.rmdir(Path::new(CHECKPOINTS))?;
                        s.root.sync_all()?;
                        false
                    } else {
                        true
                    }
                } else {
                    false
                };
                if name == BASE && (!s.entries()?.is_empty() || has_checkpoints) {
                    return Err(invalid("base has remaining references"));
                }
                entry.erase(&s.root, name)?;
                if name == BASE {
                    s.remove_empty()?;
                }
            }
        }
        ("checkpoint", [branch, id]) => {
            branch_id(branch)?;
            let s = Store::open(root, false)?;
            let base = s.load(BASE, "-")?;
            let current = s.load(branch, &base.tree.digest)?;
            let source = if current.layer == Layer::Shared {
                &base.tree
            } else {
                &current.tree
            };
            s.create_checkpoint(branch, &base.tree.digest, source, id)?;
            println!(
                r#"{{"checkpoint":"{id}","branch":"{branch}","digest":"{}","logical_bytes":{},"published":true}}"#,
                source.digest, source.logical
            );
        }
        ("inspect-checkpoint", [id]) => {
            let s = Store::open(root, false)?;
            let base = s.load(BASE, "-")?;
            let cp = s.load_checkpoint(id, &base.tree.digest, base.tree.logical)?;
            println!(
                r#"{{"schema":1,"checkpoint":"{id}","branch":"{}","parent":"{}","base":"{}","digest":"{}","logical_bytes":{}}}"#,
                cp.branch, cp.parent, base.tree.digest, cp.tree.digest, cp.tree.logical
            );
        }
        ("remove-checkpoint", [id]) => {
            let s = Store::open(root, false)?;
            s.entries()?;
            let base = s.load(BASE, "-")?;
            let cp = s.load_checkpoint(id, &base.tree.digest, base.tree.logical)?;
            cp.erase(&s.root, id)?;
            println!(r#"{{"checkpoint":"{id}","removed":true}}"#);
        }
        ("restore", [id, branch]) => {
            branch_id(branch)?;
            let s = Store::open(root, false)?;
            let base = s.load(BASE, "-")?;
            let cp = s.load_checkpoint(id, &base.tree.digest, base.tree.logical)?;
            let (count, used) = s.usage(&base.tree.digest, base.tree.logical)?;
            if s.root.child(Path::new(branch)).is_ok() {
                let prior = s.load(branch, &base.tree.digest)?;
                if used
                    .checked_add(cp.tree.logical)
                    .is_none_or(|n| n > MAX_TOTAL)
                {
                    return Err(invalid("restore exceeds aggregate storage limit"));
                }
                if s.root.available_bytes()?
                    < cp.tree
                        .logical
                        .saturating_mul(2)
                        .saturating_add(MAX_MANIFEST)
                {
                    return Err(invalid("insufficient available space for restore staging"));
                }
                let next = s.publish(branch, &base.tree.digest, &cp.tree, Some(&prior))?;
                println!(
                    r#"{{"checkpoint":"{id}","branch":"{branch}","digest":"{}","published":true,"backend":"{}"}}"#,
                    next.tree.digest,
                    next.layer.backend()
                );
            } else {
                if count >= MAX_BRANCHES
                    || used
                        .checked_add(cp.tree.logical)
                        .is_none_or(|n| n > MAX_TOTAL)
                {
                    return Err(invalid("restore exceeds branch or aggregate storage limit"));
                }
                if s.root.available_bytes()?
                    < cp.tree
                        .logical
                        .saturating_mul(2)
                        .saturating_add(MAX_MANIFEST)
                {
                    return Err(invalid("insufficient available space for restore staging"));
                }
                let next = s.publish(branch, &base.tree.digest, &cp.tree, None)?;
                println!(
                    r#"{{"checkpoint":"{id}","branch":"{branch}","digest":"{}","published":true,"backend":"{}"}}"#,
                    next.tree.digest,
                    next.layer.backend()
                );
            }
        }
        ("recover", []) => {
            let s = Store::open(root, false)?;
            let removed = s.recover()?;
            println!(r#"{{"recovered":true,"staging_removed":{removed}}}"#);
        }
        _ => {
            return Err(invalid(
                "expected import, branch, inspect, update, remove, checkpoint, inspect-checkpoint, restore, remove-checkpoint or recover; see --help",
            ));
        }
    }
    Ok(())
}
pub fn run(args: impl Iterator<Item = std::ffi::OsString>) -> io::Result<ExitCode> {
    let args = args
        .map(|s| {
            s.into_string()
                .map_err(|_| invalid("expected UTF-8 arguments"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    match command(&args) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) => {
            eprintln!("forkbudget workspace: {e}");
            Ok(ExitCode::FAILURE)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::tests::Fixture;
    use std::fs;

    #[test]
    fn lease_is_exclusive_and_only_clean_success_commits() {
        let f = Fixture::new();
        let src = f.0.join("source");
        let root = f.0.join("store");
        let work = f.0.join("work");
        fs::create_dir(&src).unwrap();
        fs::create_dir(&work).unwrap();
        fs::write(src.join("initial"), "seed").unwrap();
        let path = root.to_str().unwrap();
        command(&["import".into(), path.into(), src.to_str().unwrap().into()]).unwrap();
        for name in ["a", "b"] {
            command(&["branch".into(), path.into(), name.into()]).unwrap();
        }
        for ok in [false, true] {
            let mut a = Branch::acquire(&root, "a").unwrap();
            assert!(Branch::acquire(&root, "a").is_err());
            assert!(command(&["remove".into(), path.into(), "a".into()]).is_err());
            a.seed(Directory::open(&work).unwrap()).unwrap();
            assert_eq!(fs::read(work.join("initial")).unwrap(), b"seed");
            fs::remove_file(work.join("initial")).unwrap();
            fs::write(work.join("new"), "modified").unwrap();
            a.finish(ok).unwrap();
            fs::remove_file(work.join("new")).unwrap();
            assert_eq!(root.join("a/data/new").exists(), ok);
            assert_eq!(root.join("a/data/initial").exists(), !ok);
            for n in ["base", "b"] {
                assert_eq!(
                    fs::read(root.join(n).join("data/initial")).unwrap(),
                    b"seed"
                );
            }
        }
    }

    #[test]
    fn overlay_publication_is_success_only_and_reopens_the_committed_lower() {
        // Ordinary directory snapshots exercise the transaction, never a kernel mount.
        let f = Fixture::new();
        let root = f.0.join("store");
        let path = root.to_str().unwrap();
        let src = f.0.join("src");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("initial"), "before").unwrap();
        command(&["import".into(), path.into(), src.to_str().unwrap().into()]).unwrap();
        command(&[
            "branch".into(),
            path.into(),
            "cow".into(),
            "--backend".into(),
            "overlay".into(),
        ])
        .unwrap();
        let stage = || Tree::read(&Directory::open(&src).unwrap()).unwrap();
        {
            let lease = Branch::acquire(&root, "cow").unwrap();
            assert!(lease.check_backend(false).is_err());
            assert!(command(&["remove".into(), path.into(), "cow".into()]).is_err());
            assert!(lease.commit(true, None).is_err());
            lease.commit(true, Some(stage())).unwrap();
            fs::write(src.join("initial"), "after").unwrap();
            lease.commit(false, Some(stage())).unwrap();
            assert_eq!(fs::read_dir(root.join("cow/data")).unwrap().count(), 0);
            lease.commit(true, Some(stage())).unwrap();
        }
        let next = Branch::acquire(&root, "cow").unwrap();
        assert!(next.overlay());
        assert_eq!(next.original, stage().digest);
        assert_eq!(next.entry.layer, Layer::Private);
        fs::write(src.join("initial"), "discard").unwrap();
        next.commit(false, Some(stage())).unwrap();
        assert_eq!(fs::read(root.join("cow/data/initial")).unwrap(), b"after");
        assert_eq!(fs::read(root.join("base/data/initial")).unwrap(), b"before");
    }

    #[test]
    fn invalid_runtime_output_preserves_prior_version() {
        let f = Fixture::new();
        let root = f.0.join("store");
        let src = f.0.join("src");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("prior"), "before").unwrap();
        let path = root.to_str().unwrap();
        command(&["import".into(), path.into(), src.to_str().unwrap().into()]).unwrap();
        command(&["branch".into(), path.into(), "x".into()]).unwrap();
        let mut job = Branch::acquire(&root, "x").unwrap();
        let work = f.0.join("work");
        fs::create_dir(&work).unwrap();
        job.seed(Directory::open(&work).unwrap()).unwrap();
        std::os::unix::fs::symlink("/", work.join("unsafe")).unwrap();
        assert!(job.finish(true).is_err());
        assert_eq!(fs::read(root.join("x/data/prior")).unwrap(), b"before");
    }

    #[test]
    fn refused_lease_and_failed_write_back_release_every_store_descriptor() {
        let fixture = Fixture::new();
        let store = fixture.0.join("store");
        let src = fixture.0.join("src");
        let work = fixture.0.join("dir");
        fs::create_dir(&src).unwrap();
        fs::create_dir(&work).unwrap();
        let path = store.to_str().unwrap();
        command(&["import".into(), path.into(), src.to_str().unwrap().into()]).unwrap();
        command(&["branch".into(), path.into(), "job".into()]).unwrap();
        for _ in 0..3 {
            assert!(Branch::acquire(&store, "missing").is_err());
            let mut lease = Branch::acquire(&store, "job").unwrap();
            lease.seed(Directory::open(&work).unwrap()).unwrap();
            fs::write(work.join("invalid name"), []).unwrap();
            assert!(lease.finish(true).is_err());
            fs::remove_file(work.join("invalid name")).unwrap();
            let leaked = fs::read_dir("/proc/self/fd")
                .unwrap()
                .flatten()
                .filter_map(|fd| fs::read_link(fd.path()).ok())
                .any(|path| path.starts_with(&fixture.0));
            assert!(!leaked);
        }
    }
    #[test]
    fn replacement_of_locked_root_prevents_publication() {
        let f = Fixture::new();
        let store = f.0.join("store");
        let src = f.0.join("src");
        fs::create_dir(&src).unwrap();
        let path = store.to_str().unwrap();
        command(&["import".into(), path.into(), src.to_str().unwrap().into()]).unwrap();
        command(&["branch".into(), path.into(), "job".into()]).unwrap();
        let lease = Branch::acquire(&store, "job").unwrap();
        fs::rename(&store, f.0.join("retained")).unwrap();
        fs::create_dir(&store).unwrap();
        fs::write(store.join("foreign"), "preserve").unwrap();
        assert!(
            lease
                .replace(&Tree::read(&Directory::open(&src).unwrap()).unwrap())
                .is_err()
        );
        assert_eq!(
            fs::read_to_string(store.join("foreign")).unwrap(),
            "preserve"
        );
        assert!(f.0.join("retained/job/data").exists());
    }

    #[test]
    fn lease_ends_even_if_a_concurrent_spawn_still_holds_the_open_description() {
        // A fork in another thread temporarily shares even CLOEXEC fds until exec.

        let f = Fixture::new();
        let path = f.0.join("store");
        let first = Store::open(&path, true).unwrap();
        let inherited = first.root.descriptor().try_clone_to_owned().unwrap();
        assert!(Store::open(&path, false).is_err());
        drop(first);
        let next = Store::open(&path, false).unwrap();
        drop(inherited);
        assert!(Store::open(&path, false).is_err());
        next.remove_empty().unwrap();
    }

    #[test]
    fn checkpoint_failure_before_and_after_commit_has_recoverable_disposition() {
        use std::sync::atomic::Ordering;
        let f = Fixture::new();
        let root = f.0.join("store");
        let src = f.0.join("source");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("seed"), b"checkpoint source").unwrap();
        let path = root.to_str().unwrap();
        command(&["import".into(), path.into(), src.to_str().unwrap().into()]).unwrap();
        command(&["branch".into(), path.into(), "left".into()]).unwrap();

        for point in [1, 2] {
            CHECKPOINT_FAILPOINT.with(|p| p.store(point, Ordering::SeqCst));
            let id = format!("before{point}");
            assert!(
                command(&["checkpoint".into(), path.into(), "left".into(), id.clone()]).is_err()
            );
            assert!(command(&["inspect-checkpoint".into(), path.into(), id]).is_err());
            command(&["recover".into(), path.into()]).unwrap();
            command(&["inspect".into(), path.into(), "left".into()]).unwrap();
        }

        CHECKPOINT_FAILPOINT.with(|p| p.store(3, Ordering::SeqCst));
        assert!(
            command(&[
                "checkpoint".into(),
                path.into(),
                "left".into(),
                "after".into()
            ])
            .is_err()
        );
        command(&["inspect-checkpoint".into(), path.into(), "after".into()]).unwrap();
        command(&["recover".into(), path.into()]).unwrap();
        command(&["inspect-checkpoint".into(), path.into(), "after".into()]).unwrap();
        command(&["recover".into(), path.into()]).unwrap();
    }

    #[test]
    fn branch_publication_failures_preserve_the_last_committed_tree() {
        use std::sync::atomic::Ordering;
        let f = Fixture::new();
        let root = f.0.join("store");
        let src = f.0.join("source");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("seed"), b"old").unwrap();
        let path = root.to_str().unwrap();
        command(&["import".into(), path.into(), src.to_str().unwrap().into()]).unwrap();
        command(&["branch".into(), path.into(), "left".into()]).unwrap();
        fs::write(src.join("seed"), b"new").unwrap();
        let next = Tree::read(&Directory::open(&src).unwrap()).unwrap();

        WORKSPACE_FAILPOINT.with(|p| p.store(1, Ordering::SeqCst));
        let store = Store::open(&root, false).unwrap();
        let prior = store
            .load("left", &store.load(BASE, "-").unwrap().tree.digest)
            .unwrap();
        assert!(
            store
                .publish(
                    "left",
                    &store.load(BASE, "-").unwrap().tree.digest,
                    &next,
                    Some(&prior)
                )
                .is_err()
        );
        drop(store);
        assert_eq!(fs::read(root.join("left/data/seed")).unwrap(), b"old");
        assert!(!root.join(STAGE).exists());

        WORKSPACE_FAILPOINT.with(|p| p.store(2, Ordering::SeqCst));
        let store = Store::open(&root, false).unwrap();
        let base = store.load(BASE, "-").unwrap().tree.digest;
        let prior = store.load("left", &base).unwrap();
        assert!(store.publish("left", &base, &next, Some(&prior)).is_err());
        drop(store);
        assert_eq!(fs::read(root.join("left/data/seed")).unwrap(), b"new");
        assert_eq!(fs::read(root.join(".building/data/seed")).unwrap(), b"old");
        command(&["recover".into(), path.into()]).unwrap();
        assert_eq!(fs::read(root.join("left/data/seed")).unwrap(), b"new");
        assert!(!root.join(STAGE).exists());
    }
    #[test]
    fn fault_injection_is_owned_by_the_calling_test_thread() {
        use std::sync::atomic::Ordering;
        WORKSPACE_FAILPOINT.with(|p| p.store(1, Ordering::SeqCst));
        CHECKPOINT_FAILPOINT.with(|p| p.store(2, Ordering::SeqCst));
        let unrelated = std::thread::spawn(|| {
            (
                workspace_test_failure(1).is_ok(),
                checkpoint_test_failure(2).is_ok(),
            )
        })
        .join()
        .unwrap();
        let owner = (
            workspace_test_failure(1).is_err(),
            checkpoint_test_failure(2).is_err(),
        );
        assert_eq!(unrelated, (true, true));
        assert_eq!(owner, (true, true));
    }
}
