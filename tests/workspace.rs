//! Offline file and directory tests. No delegation or namespace privileges.
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::PathBuf,
    process::Command,
};
struct Case(PathBuf);
impl Case {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "fb-store-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(root.join("src/.dir/empty")).unwrap();
        fs::write(root.join("src/.dir/file"), b"initial").unwrap();
        fs::write(root.join("src/zero"), []).unwrap();
        Self(root)
    }
    fn path(&self, n: &str) -> PathBuf {
        self.0.join(n)
    }
    fn call(&self, cmd: &str, args: &[&str], ok: bool) -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_forkbudget"))
            .arg("workspace")
            .arg(cmd)
            .arg(self.path("store"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            ok,
            "{cmd} {args:?} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }
    fn import(&self, ok: bool) -> String {
        self.call("import", &[self.path("src").to_str().unwrap()], ok)
    }
    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path(&format!("store/{name}/data/.dir/file"))).unwrap()
    }
}
impl Drop for Case {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn digest(s: &str) -> &str {
    s.split("\"digest\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
}

#[test]
fn checkpoints_are_versioned_verified_and_restore_complete_trees() {
    let f = Case::new();
    f.import(true);
    f.call("branch", &["left"], true);
    f.call("branch", &["sibling", "--backend", "overlay"], true);
    let origin = f.call("checkpoint", &["left", "origin"], true);
    assert_eq!(digest(&origin), digest(&f.call("inspect", &["base"], true)));
    fs::write(f.path("src/.dir/file"), b"checkpoint A").unwrap();
    f.call("update", &["left", f.path("src").to_str().unwrap()], true);

    let a = f.call("checkpoint", &["left", "A"], true);
    assert!(a.contains("\"checkpoint\":\"A\""));
    let inspected = f.call("inspect-checkpoint", &["A"], true);
    assert!(inspected.contains("\"schema\":1"));
    let a_digest = digest(&inspected).to_owned();
    f.call("checkpoint", &["left", "A"], false);

    fs::remove_file(f.path("src/zero")).unwrap();
    fs::create_dir_all(f.path("src/new/empty")).unwrap();
    f.call("update", &["left", f.path("src").to_str().unwrap()], true);
    f.call("checkpoint", &["left", "B"], true);
    f.call("restore", &["A", "left"], true);
    assert_eq!(f.read("left"), "checkpoint A");
    assert!(f.path("store/left/data/zero").exists());
    assert!(!f.path("store/left/data/new").exists());
    assert_eq!(digest(&f.call("inspect", &["left"], true)), a_digest);

    f.call("restore", &["B", "restored"], true);
    assert!(!f.path("store/restored/data/zero").exists());
    assert!(f.path("store/restored/data/new/empty").is_dir());
    f.call("restore", &["A", "sibling"], true);
    assert!(
        f.call("inspect", &["sibling"], true)
            .contains("\"backend\":\"overlay\"")
    );
    assert_eq!(f.read("sibling"), "checkpoint A");
    let overlay_checkpoint = f.call("checkpoint", &["sibling", "C"], true);
    assert_eq!(digest(&overlay_checkpoint), a_digest);
    f.call("remove-checkpoint", &["origin"], true);
    f.call("remove-checkpoint", &["A"], true);
    f.call("remove-checkpoint", &["B"], true);
    f.call("remove-checkpoint", &["C"], true);
    f.call("remove", &["restored"], true);
    f.call("remove", &["left"], true);
    f.call("remove", &["sibling"], true);
    f.call("remove", &["base"], true);
}

#[test]
fn checkpoint_corruption_and_recovery_fail_closed() {
    let f = Case::new();
    f.import(true);
    f.call("branch", &["left"], true);
    f.call("checkpoint", &["left", "safe"], true);
    let committed = digest(&f.call("inspect-checkpoint", &["safe"], true)).to_owned();
    fs::create_dir(f.path("store/.checkpoint-building")).unwrap();
    fs::set_permissions(
        f.path("store/.checkpoint-building"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    fs::write(
        f.path("store/.checkpoint-building/owner"),
        b"FB33 staging 1\n",
    )
    .unwrap();
    fs::set_permissions(
        f.path("store/.checkpoint-building/owner"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::create_dir_all(f.path("store/.checkpoint-building/checkpoint/data")).unwrap();
    fs::write(
        f.path("store/.checkpoint-building/checkpoint/data/partial"),
        b"partial",
    )
    .unwrap();
    let recovered = f.call("recover", &[], true);
    assert!(recovered.contains("\"staging_removed\":1"), "{recovered}");
    assert_eq!(
        digest(&f.call("inspect-checkpoint", &["safe"], true)),
        committed
    );
    assert!(
        f.call("recover", &[], true)
            .contains("\"staging_removed\":0")
    );

    let manifest_path = f.path("store/.checkpoints/safe/manifest");
    let original_manifest = fs::read(&manifest_path).unwrap();
    let unsupported = String::from_utf8(original_manifest.clone())
        .unwrap()
        .replacen("FB33 1 ", "FB33 2 ", 1);
    fs::write(&manifest_path, unsupported).unwrap();
    f.call("inspect-checkpoint", &["safe"], false);
    fs::write(&manifest_path, original_manifest).unwrap();

    fs::rename(
        f.path("store/.checkpoints/safe/data"),
        f.path("store/.checkpoints/safe/held-data"),
    )
    .unwrap();
    f.call("inspect-checkpoint", &["safe"], false);
    fs::rename(
        f.path("store/.checkpoints/safe/held-data"),
        f.path("store/.checkpoints/safe/data"),
    )
    .unwrap();

    fs::write(f.path("store/.checkpoints/safe/data/.dir/file"), b"corrupt").unwrap();
    f.call("inspect-checkpoint", &["safe"], false);
    f.call("restore", &["safe", "left"], false);
    assert_eq!(f.read("left"), "initial");
    assert!(f.path("store/.checkpoints/safe").exists());
}

#[test]
fn active_branch_and_bounded_checkpoint_storage_are_refused() {
    let f = Case::new();
    fs::write(f.path("src/large"), vec![7; 2 * 1024 * 1024]).unwrap();
    f.import(true);
    f.call("branch", &["left"], true);
    let guard = fs::File::open(f.path("store")).unwrap();
    guard.try_lock().unwrap();
    f.call("checkpoint", &["left", "busy"], false);
    drop(guard);
    for id in ["one", "two", "three", "four"] {
        f.call("checkpoint", &["left", id], true);
    }
    f.call("checkpoint", &["left", "five"], false);
    for i in 0..1 {
        f.call(
            "branch",
            &[&format!("overlay{i}"), "--backend", "overlay"],
            true,
        );
    }
    f.call("checkpoint", &["left", "capacity"], false);
    assert!(f.path("store/.checkpoints/one").is_dir());
    assert!(f.path("store/left/data/large").exists());
}

#[test]
fn recovery_preserves_ambiguous_checkpoint_staging() {
    let f = Case::new();
    f.import(true);
    f.call("branch", &["left"], true);
    fs::create_dir(f.path("store/.checkpoint-building")).unwrap();
    fs::set_permissions(
        f.path("store/.checkpoint-building"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    fs::write(f.path("store/.checkpoint-building/foreign"), b"preserve").unwrap();
    f.call("recover", &[], false);
    assert_eq!(
        fs::read(f.path("store/.checkpoint-building/foreign")).unwrap(),
        b"preserve"
    );
}

#[test]
fn deterministic_base_and_independent_full_copies() {
    let f = Case::new();
    let a = f.import(true);
    let b = Case::new().import(true);
    assert_eq!(digest(&a), digest(&b));
    assert_eq!(digest(&a).len(), 64);
    f.import(false);
    for n in ["left", "right"] {
        let info = f.call("branch", &[n], true);
        assert_eq!(digest(&info), digest(&a));
        assert!(info.contains(&format!("\"parent\":\"{}\"", digest(&a))));
        assert!(f.path(&format!("store/{n}/data/.dir/empty")).is_dir());
        assert_eq!(
            fs::metadata(f.path(&format!("store/{n}/data/zero")))
                .unwrap()
                .len(),
            0
        );
        assert_ne!(
            fs::metadata(f.path(&format!("store/{n}/data/.dir/file")))
                .unwrap()
                .ino(),
            fs::metadata(f.path("store/base/data/.dir/file"))
                .unwrap()
                .ino()
        );
    }
    f.call("branch", &["left"], false);
    fs::write(f.path("src/.dir/file"), "changed").unwrap();
    fs::remove_file(f.path("src/zero")).unwrap();
    let updated = f.call("update", &["left", f.path("src").to_str().unwrap()], true);
    assert_ne!(digest(&a), digest(&updated));
    assert_eq!(f.read("left"), "changed");
    assert!(!f.path("store/left/data/zero").exists());
    for n in ["right", "base"] {
        assert_eq!(f.read(n), "initial");
        assert!(f.path(&format!("store/{n}/data/zero")).exists());
    }
    f.call("remove", &["base"], false);
    for n in ["left", "right", "base"] {
        f.call("remove", &[n], true);
    }
    assert!(!f.path("store").exists());
    assert!(!f.path("src/zero").exists());
}
#[test]
fn non_owned_or_busy_entries_are_preserved() {
    let f = Case::new();
    f.import(true);
    for n in ["..", "/", "a/b", "", "base", ".tmp", "a b"] {
        f.call("branch", &[n], false);
    }
    f.call("branch", &["one"], true);
    let guard = fs::File::open(f.path("store")).unwrap();
    guard.try_lock().unwrap();
    f.call("remove", &["one"], false);
    drop(guard);
    fs::rename(f.path("store/one"), f.path("saved")).unwrap();
    fs::create_dir(f.path("store/one")).unwrap();
    fs::write(f.path("store/one/foreign"), "keep").unwrap();
    f.call("remove", &["one"], false);
    assert!(f.path("store/one/foreign").exists());
    fs::rename(f.path("store/one"), f.path("other")).unwrap();
    fs::rename(f.path("saved"), f.path("store/one")).unwrap();
    fs::write(f.path("store/one/data/.dir/file"), "tamper!").unwrap();
    f.call("inspect", &["one"], false);
    f.call("remove", &["one"], false);
    assert_eq!(f.read("one"), "tamper!");
}
#[test]
fn changed_base_refuses_copy_and_admission() {
    let f = Case::new();
    f.import(true);
    f.call("branch", &["prior"], true);
    fs::write(f.path("store/base/data/.dir/file"), "changed").unwrap();
    f.call("inspect", &["base"], false);
    f.call("inspect", &["prior"], false);
    f.call("branch", &["after"], false);
    assert!(!f.path("store/after").exists());
}
#[test]
fn unsupported_objects_fail_before_publication() {
    use std::os::unix::{ffi::OsStrExt, net::UnixDatagram};
    for kind in [
        "link", "socket", "hardlink", "mode", "encoding", "depth", "count", "large", "bytes",
    ] {
        let f = Case::new();
        let path = f.path("src/z");
        match kind {
            "link" => symlink("../src/zero", path).unwrap(),
            "socket" => match UnixDatagram::bind(path) {
                Ok(socket) => drop(socket),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => continue,
                Err(e) => panic!("{e}"),
            },
            "hardlink" => fs::hard_link(f.path("src/zero"), path).unwrap(),
            "mode" => {
                fs::set_permissions(f.path("src/zero"), fs::Permissions::from_mode(0o666)).unwrap()
            }
            "encoding" => {
                fs::write(f.path("src").join(std::ffi::OsStr::from_bytes(&[0xff])), []).unwrap()
            }
            "depth" => fs::create_dir_all(f.path("src/a/b/c/d/e/f/g")).unwrap(),
            "count" => {
                for n in 0..49 {
                    fs::write(f.path(&format!("src/f{n}")), []).unwrap()
                }
            }
            "large" => fs::File::create(path)
                .unwrap()
                .set_len(2 * 1024 * 1024 + 1)
                .unwrap(),
            _ => {
                for n in 0..2 {
                    fs::File::create(f.path(&format!("src/f{n}")))
                        .unwrap()
                        .set_len(2 * 1024 * 1024)
                        .unwrap()
                }
            }
        }
        f.import(false);
        assert!(!f.path("store").exists(), "{kind}");
    }
}
#[test]
fn symlink_parent_and_unrelated_owner_refused() {
    let f = Case::new();
    symlink("src", f.path("alias")).unwrap();
    f.call("import", &[f.path("alias/.dir").to_str().unwrap()], false);
    fs::create_dir(f.path("store")).unwrap();
    f.import(false);
    f.call("remove", &["base"], false);
    assert!(f.path("store").exists());
}
#[test]
fn finite_branch_count_and_aggregate() {
    let f = Case::new();
    f.import(true);
    for i in 0..8 {
        f.call("branch", &[&format!("b{i}")], true);
    }
    f.call("branch", &["excess"], false);
    let big = Case::new();
    for n in 0..2 {
        fs::write(big.path(&format!("src/f{n}")), vec![5; 1_800_000]).unwrap();
    }
    big.import(true);
    for n in ["a", "b", "c"] {
        big.call("branch", &[n], true);
    }
    big.call("branch", &["too-many-bytes"], false);
    assert!(!big.path("store/too-many-bytes").exists());
}
#[test]
fn branch_requires_constrained_user_mount() {
    for extra in [
        vec!["--branch", "a"],
        vec!["--store", "/tmp"],
        vec!["--branch", "../base", "--store", "/tmp"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_forkbudget"))
            .args([
                "constrained",
                "--scope",
                "forkbudget-m22-1790000000.scope",
                "--cpu-max",
                "50000/100000",
                "--memory-max",
                "67108864",
                "--pids-max",
                "16",
            ])
            .args(extra)
            .args(["--", "/usr/bin/true"])
            .env_remove("FORKBUDGET_LIMITS_LIVE")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("configuration"));
    }
}
#[test]
fn source_and_storage_must_be_disjoint() {
    let f = Case::new();
    let output = Command::new(env!("CARGO_BIN_EXE_forkbudget"))
        .args(["workspace", "import"])
        .arg(f.path("src/nested"))
        .arg(f.path("src"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!f.path("src/nested").exists());
    f.import(true);
    f.call("branch", &["mine"], true);
    f.call(
        "update",
        &["mine", f.path("store/base/data").to_str().unwrap()],
        false,
    );
}
#[test]
fn metadata_mutation_and_orphans_fail_closed() {
    let f = Case::new();
    f.import(true);
    f.call("branch", &["mine"], true);
    fs::create_dir(f.path("store/.building")).unwrap();
    f.call("branch", &["other"], false);
    f.call("update", &["mine", f.path("src").to_str().unwrap()], false);
    assert!(f.path("store/.building").exists());
    fs::remove_dir(f.path("store/.building")).unwrap();
    fs::write(f.path("store/mine/manifest"), b"truncated").unwrap();
    f.call("remove", &["mine"], false);
    assert!(f.path("store/mine/data/zero").exists());
}
#[test]
fn constrained_admission_validates_all_selectors_before_opt_in() {
    let c = Case::new();
    c.import(true);
    c.call("branch", &["job"], true);
    for (args, expected) in [
        (vec!["--branch", "job"], "configuration"),
        (vec!["--branch", "base", "--store", "/tmp"], "configuration"),
        (
            vec!["--branch", "job", "--store", "relative"],
            "configuration",
        ),
        (
            vec![
                "--branch",
                "job",
                "--store",
                c.path("store").to_str().unwrap(),
            ],
            "opt-in",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_forkbudget"))
            .args([
                "constrained",
                "--scope",
                "forkbudget-m23-1790000000.scope",
                "--cpu-max",
                "50000/100000",
                "--memory-max",
                "67108864",
                "--pids-max",
                "16",
                "--isolation",
                "user-mount",
                "--workspace-root",
                "/tmp/peer",
                "--fixture",
                "/tmp/test",
            ])
            .args(args)
            .args(["--", "/fixture"])
            .env_remove("FORKBUDGET_LIMITS_LIVE")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains(expected));
    }
}
#[test]
fn failed_file_write_rolls_back_private_staging() {
    let f = Case::new();
    fs::write(f.path("src/z"), vec![1; 8192]).unwrap();
    let status = Command::new("/usr/bin/bash")
        .arg("-c")
        .arg(r#"trap '' XFSZ; ulimit -f 2; exec "$1" workspace import "$2" "$3""#)
        .arg("sh")
        .arg(env!("CARGO_BIN_EXE_forkbudget"))
        .arg(f.path("store"))
        .arg(f.path("src"))
        .output()
        .unwrap();
    assert!(!status.status.success());
    assert!(!f.path("store").exists());
}

#[test]
fn same_content_different_inode_cannot_be_adopted_for_cleanup() {
    let c = Case::new();
    c.import(true);
    c.call("branch", &["a"], true);
    let original = c.path("store/a/data/zero");
    fs::rename(&original, c.path("original")).unwrap();
    fs::write(&original, []).unwrap();
    fs::set_permissions(&original, fs::Permissions::from_mode(0o600)).unwrap();
    c.call("inspect", &["a"], false);
    c.call("remove", &["a"], false);
    assert!(original.exists());
    assert!(c.path("original").exists());
}

#[test]
fn empty_directories_and_valid_name_boundaries() {
    let c = Case::new();
    fs::remove_dir_all(c.path("src")).unwrap();
    fs::create_dir(c.path("src")).unwrap();
    let info = c.import(true);
    assert_eq!(
        digest(&info),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    c.call("branch", &[&"a".repeat(65)], false);
    let label = "a".repeat(64);
    c.call("branch", &[&label], true);
    fs::create_dir(c.path("src/new-dir")).unwrap();
    let edit = c.call("update", &[&label, c.path("src").to_str().unwrap()], true);
    assert_ne!(digest(&info), digest(&edit));
    c.call("remove", &[&label], true);
    c.call("remove", &["base"], true);
}

#[test]
fn writable_root_and_foreign_data_are_never_removed() {
    let c = Case::new();
    c.import(true);
    c.call("branch", &["a"], true);
    fs::set_permissions(c.path("store"), fs::Permissions::from_mode(0o750)).unwrap();
    c.call("remove", &["a"], false);
    fs::set_permissions(c.path("store"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(c.path("store/a/data/added"), "preserved").unwrap();
    c.call("remove", &["a"], false);
    assert_eq!(
        fs::read(c.path("store/a/data/added")).unwrap(),
        b"preserved"
    );
    assert_eq!(c.read("a"), "initial");
}

#[test]
fn interrupted_branch_copy_preserves_sibling() {
    let f = Case::new();
    fs::write(f.path("src/z"), vec![1; 8192]).unwrap();
    f.import(true);
    f.call("branch", &["kept"], true);
    let failed = Command::new("/usr/bin/bash")
        .arg("-c")
        .arg(r#"trap '' XFSZ; ulimit -f 2; exec "$1" workspace branch "$2" fault"#)
        .arg("sh")
        .arg(env!("CARGO_BIN_EXE_forkbudget"))
        .arg(f.path("store"))
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("File too large"));
    assert!(!f.path("store/fault").exists());
    assert!(!f.path("store/.building").exists());
    f.call("inspect", &["kept"], true);
    f.call("inspect", &["base"], true);
}

#[test]
fn overlay_reference_preserves_identity_and_refuses_implicit_conversion() {
    let f = Case::new();
    let original = f.import(true);
    let left = f.call("branch", &["left", "--backend", "overlay"], true);
    assert_eq!(digest(&original), digest(&left));
    assert!(left.contains("\"backend\":\"overlay\""));
    assert!(left.contains("\"state\":\"unmounted\""));
    assert!(left.contains("\"stored_bytes\":0"));
    assert!(!f.path("store/left/data/zero").exists());
    f.call("branch", &["left"], false);
    let right = f.call("branch", &["right", "--backend", "full-copy"], true);
    assert!(right.contains("\"backend\":\"full-copy\""));
    f.call("update", &["left", f.path("src").to_str().unwrap()], false);
    assert_eq!(f.call("inspect", &["left"], true), left);
    f.call("remove", &["base"], false);
    f.call("remove", &["left"], true);
    assert_eq!(f.call("inspect", &["right"], true), right);
    f.call("remove", &["right"], true);
    f.call("remove", &["base"], true);
}

#[test]
fn selection_and_corruption_have_no_fallback() {
    let f = Case::new();
    f.import(true);
    for backend in [
        "auto",
        "cow",
        "overlayfs",
        "reflink",
        "",
        "overlay,userxattr",
    ] {
        f.call("branch", &["ref", "--backend", backend], false);
        assert!(!f.path("store/ref").exists());
    }
    f.call("branch", &["ref", "--backend", "overlay"], true);
    f.call("branch", &["peer", "--backend", "overlay"], true);
    fs::write(f.path("store/ref/data/foreign"), b"unowned").unwrap();
    f.call("inspect", &["ref"], false);
    f.call("remove", &["ref"], false);
    assert!(f.path("store/ref/data/foreign").exists());
    f.call("inspect", &["peer"], true);
    fs::write(f.path("store/base/data/zero"), "modified").unwrap();
    f.call("inspect", &["peer"], false);
}

#[test]
fn overlay_counts_against_branch_and_logical_reservations() {
    let f = Case::new();
    fs::write(f.path("src/bytes"), vec![0u8; 2 * 1024 * 1024]).unwrap();
    f.import(true);
    for i in 0..6 {
        f.call(
            "branch",
            &[&format!("copy{i}"), "--backend", "overlay"],
            true,
        );
    }
    f.call("branch", &["excess", "--backend", "overlay"], false);
    assert!(!f.path("store/excess").exists());
}

#[test]
fn invalid_backend_and_parent_tamper_are_rejected_before_live_admission() {
    let c = Case::new();
    c.import(true);
    c.call("branch", &["item", "--backend", "overlay"], true);
    let p = c.path("store/item/manifest");
    let bytes = fs::read_to_string(&p).unwrap();
    assert!(bytes.starts_with("FB32S "));
    fs::write(&p, bytes.replace("shared:", "private:")).unwrap();
    c.call("inspect", &["item"], false);
    fs::write(&p, &bytes).unwrap();
    c.call("inspect", &["item"], true);
    c.call("update", &["item", c.path("src").to_str().unwrap()], false);
    for backend in ["overlay", "full-copy", "overlay,lowerdir=/tmp", "auto"] {
        let r = Command::new(env!("CARGO_BIN_EXE_forkbudget"))
            .args([
                "constrained",
                "--scope",
                "forkbudget-m22-1790000000.scope",
                "--cpu-max",
                "50000/100000",
                "--memory-max",
                "67108864",
                "--pids-max",
                "16",
                "--backend",
                backend,
                "--",
                "/usr/bin/true",
            ])
            .env_clear()
            .output()
            .unwrap();
        assert_eq!(r.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&r.stderr).contains("configuration"));
    }
}
