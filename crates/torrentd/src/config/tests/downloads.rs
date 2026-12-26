//! `download_dir`: off unless written, and disjoint from every other
//! directory the daemon keeps files in.

use super::*;

/// Two host profiles over a pool, everything under `d`, with `a` and `b`
/// written into the first and second profile's tables.
fn two_profiles(d: &Path, a: &str, b: &str) -> Config {
    let d = d.display();
    toml::from_str(&format!(
        r#"
default_save_path = "{d}/data"
resume_dir = "{d}/state/resume"
torrent_dir = "{d}/torrents"
registry_path = "{d}/registry/registry.db"
allow_unauthenticated = true

[pool]
roots = ["{d}/pool"]
library_dir = "{d}/library"
db_path = "{d}/db/pool.db"

[[profile]]
id = "a"
network = "host"
listen_interfaces = "eth0:6881"
{a}

[[profile]]
id = "b"
network = "host"
listen_interfaces = "eth0:6882"
resume_dir = "{d}/b-resume"
torrent_dir = "{d}/b-torrents"
{b}
"#
    ))
    .unwrap()
}

/// The refusal of profile `a` downloading to `dir`, if it is refused.
fn refusal(d: &Path, dir: &Path, mountinfo: Option<&str>) -> Option<String> {
    let cfg = two_profiles(d, &format!("download_dir = \"{}\"", dir.display()), "");
    cfg.validate_download_dirs(mountinfo)
        .err()
        .map(|e| format!("{e:#}"))
}

#[test]
fn a_download_dir_apart_from_everything_passes_the_whole_validation() {
    let dir = tempdir().unwrap();
    let d = dir.path();
    let cfg = two_profiles(
        d,
        &format!("download_dir = \"{}/dl/a\"", d.display()),
        &format!("download_dir = \"{}/dl/b\"", d.display()),
    );
    cfg.validate().unwrap();
    let two = two_profiles(d, "", "");
    assert!(two.profile.iter().all(|p| p.downloads.is_none()));
    two.validate().unwrap();
}

/// Inside, equal to and holding each directory the daemon manages, before
/// any of them exists.
#[test]
fn a_download_dir_overlapping_a_managed_directory_is_refused() {
    let dir = tempdir().unwrap();
    let d = dir.path();
    for (managed, named) in [
        ("pool", "managed root"),
        ("data", "default_save_path"),
        ("state/resume", "resume_dir"),
        ("state/other", "state directory"),
        ("torrents", "torrent_dir"),
        ("library", "library_dir"),
        ("b-resume", "\"b\" resume_dir"),
        ("b-torrents", "\"b\" torrent_dir"),
    ] {
        for at in [d.join(managed), d.join(managed).join("dl")] {
            let msg = refusal(d, &at, None).unwrap_or_else(|| panic!("{at:?} is refused"));
            assert!(msg.contains(named), "{at:?}: {msg}");
            assert!(msg.contains("\"a\" download_dir"), "{at:?}: {msg}");
        }
    }
    // Holding one: the directory above the two databases, and above it all.
    for (above, named) in [
        ("registry", "registry_path"),
        ("db", "db_path"),
        ("", "default_save_path"),
    ] {
        let msg = refusal(d, &d.join(above), None).unwrap_or_else(|| panic!("{above}"));
        assert!(msg.contains(named), "{above}: {msg}");
    }
}

#[test]
fn a_download_dir_overlapping_another_profiles_is_refused() {
    let dir = tempdir().unwrap();
    let d = dir.path();
    let at = |sub: &str| format!("download_dir = \"{}/{sub}\"", d.display());
    for (a, b) in [("dl", "dl"), ("dl/a", "dl"), ("dl", "dl/b")] {
        let msg = format!(
            "{:#}",
            two_profiles(d, &at(a), &at(b)).validate().unwrap_err()
        );
        assert!(msg.contains("\"b\" download_dir"), "{a} and {b}: {msg}");
    }
}

/// The link is the only thing relating the two: into a root, and onto one.
#[test]
fn a_download_dir_reaching_a_managed_root_through_a_symlink_is_refused() {
    let dir = tempdir().unwrap();
    let d = dir.path();
    std::fs::create_dir_all(d.join("pool/inner")).unwrap();
    std::os::unix::fs::symlink(d.join("pool"), d.join("link")).unwrap();
    for sub in ["link", "link/inner", "link/not-made-yet"] {
        let msg = refusal(d, &d.join(sub), None).unwrap_or_else(|| panic!("{sub}"));
        assert!(msg.contains("managed root"), "{sub}: {msg}");
    }
}

/// A bind mount relates the two trees only in the mount table: over the
/// download directory, over one above it, and inside it.
#[test]
fn a_download_dir_reaching_a_managed_root_through_a_bind_mount_is_refused() {
    let d = Path::new("/nonexistent-827");
    let mounts = |fs_root: &str, at: &str| {
        format!(
            "22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n\
             40 22 8:1 {fs_root} {at} rw,relatime - ext4 /dev/sda1 rw\n"
        )
    };
    for (fs_root, at) in [
        ("/nonexistent-827/pool", "/nonexistent-dl"),
        ("/nonexistent-827/pool/sub", "/nonexistent-dl"),
        ("/nonexistent-827", "/nonexistent-dl"),
        ("/nonexistent-827/pool/sub", "/nonexistent-dl/inner"),
        // The root is the bind mount, of what the download directory is.
        ("/nonexistent-dl/sub", "/nonexistent-827/pool"),
        ("/nonexistent-dl", "/nonexistent-827/pool/inner"),
    ] {
        let table = mounts(fs_root, at);
        assert!(
            refusal(d, Path::new("/nonexistent-dl"), Some(&table)).is_some(),
            "{fs_root} at {at}"
        );
    }
    let apart = mounts("/elsewhere", "/nonexistent-dl");
    assert_eq!(
        refusal(d, Path::new("/nonexistent-dl"), Some(&apart)),
        None,
        "a mount of something else is no overlap"
    );
}

/// The kernel gives every NFS mount `/` as its root and the exports of one
/// server filesystem one device: only the mount source tells them apart.
#[test]
fn nfs_exports_of_one_filesystem_overlap_only_where_their_sources_nest() {
    let d = Path::new("/nonexistent-827");
    let refused = |fs: &str, pool: &str, dl: &str| {
        let table = format!(
            "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
             40 22 0:50 / /nonexistent-827/pool rw shared:2 master:3 - {fs} {pool} rw,vers=4.2\n\
             41 22 0:50 / /nonexistent-dl rw - {fs} {dl} rw,vers=4.2\n"
        );
        refusal(d, Path::new("/nonexistent-dl"), Some(&table))
    };
    for (pool, dl) in [
        ("nas:/srv/pool", "nas:/srv/downloads"),
        ("[fd00::1]:/srv/pool", "[fd00::1]:/srv/pool\\040two"),
    ] {
        assert_eq!(refused("nfs4", pool, dl), None, "{pool} {dl}");
        assert_eq!(refused("nfs", pool, dl), None, "{pool} {dl}");
    }
    for (pool, dl) in [
        ("nas:/srv/pool", "nas:/srv/pool"),
        ("nas:/srv/pool", "nas:/srv/pool/dl"),
        ("nas:/srv/pool", "nas:/srv"),
        ("nas:/srv/pool", "nas:/"),
    ] {
        let msg = refused("nfs4", pool, dl).unwrap_or_else(|| panic!("{pool} {dl}"));
        assert!(msg.contains("managed root"), "{msg}");
    }
    // Any other filesystem's source says nothing: its root does.
    assert!(refused("cifs", "nas:/srv/pool", "nas:/srv/downloads").is_some());
}

/// Without the mount table, the same directory by another path is known by
/// its identity. A symlink `overlap` is handed unresolved stands in for the
/// bind mount a test may not make.
#[test]
fn the_same_directory_by_another_path_overlaps_by_identity() {
    use super::super::mounts::overlap;

    let dir = tempdir().unwrap();
    let (tree, alias) = (dir.path().join("tree"), dir.path().join("alias"));
    std::fs::create_dir_all(tree.join("inner")).unwrap();
    std::fs::create_dir_all(dir.path().join("apart")).unwrap();
    std::os::unix::fs::symlink(&tree, &alias).unwrap();
    for (a, b) in [
        (tree.join("inner"), alias.clone()),
        (alias, tree.join("inner")),
    ] {
        let how = overlap(&a, &b, None).unwrap_or_else(|| panic!("{a:?} {b:?}"));
        assert!(how.contains("reached by another path"), "{how}");
    }
    assert_eq!(
        overlap(&tree.join("inner"), &dir.path().join("apart"), None),
        None
    );
}
