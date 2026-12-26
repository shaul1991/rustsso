//! The scratch directory of a run: private to this user, holding nothing but copied
//! configuration documents, and gone when its guard goes out of scope.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use uuid::Uuid;

/// File name extensions of what a configuration directory is made of. Nothing else is
/// copied: a key, a dump or an editor backup that happens to lie next to the documents stays
/// where it is.
const ALLOWED_EXTENSIONS: [&str; 3] = ["yaml", "yml", "rego"];

/// How deep a configuration directory may nest (`apps/x.yaml` is depth 1).
const MAX_DEPTH: u8 = 4;

/// Largest document copied.
const MAX_DOCUMENT_BYTES: u64 = 1024 * 1024;

/// A directory with mode `0700` below the temporary directory, removed with everything in
/// it when the value is dropped: on success, on an early return, and while unwinding from a
/// panic.
#[derive(Debug)]
pub(crate) struct PrivateDir(PathBuf);

impl PrivateDir {
    /// Creates the directory. Its name is random and it must not exist yet.
    pub(crate) fn create() -> io::Result<Self> {
        // Canonical, because the temporary directory is a symbolic link on some systems and
        // the readers of the copies refuse to follow one.
        let base = fs::canonicalize(std::env::temp_dir())?;
        let path = base.join(format!("rustsso-verify-{}", Uuid::new_v4().simple()));
        create_private(&path)?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    /// Copies the configuration documents below `from` into a new directory `name` of this
    /// one and returns its path.
    ///
    /// Only regular files named `*.yaml`, `*.yml` or `*.rego` are copied, with mode `0600`,
    /// into directories with mode `0700`. Other regular files are left out.
    ///
    /// # Errors
    ///
    /// If `from`, any directory above it, or anything below it is a symbolic link (nothing
    /// is followed), if the path of `from` has a `..` in it, if something is neither a directory nor a regular file, or if the tree is deeper or a document
    /// larger than a configuration ever is.
    pub(crate) fn copy_config(&self, from: &Path, name: &str) -> io::Result<PathBuf> {
        let to = self.0.join(name);
        copy_allowed(from, &to)?;
        Ok(to)
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn is_allowed(name: &std::ffi::OsStr) -> bool {
    Path::new(name)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| ALLOWED_EXTENSIONS.contains(&extension))
}

#[cfg(unix)]
fn create_private(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

    fs::DirBuilder::new().mode(0o700).create(path)?;
    // The process umask can only have removed bits; this makes the mode exact.
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(unix)]
fn copy_allowed(from: &Path, to: &Path) -> io::Result<()> {
    use std::ffi::OsStr;
    use std::io::Read as _;
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, openat, statat};

    use crate::nofollow::{Missing, open_dir};

    const DIR_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    // NONBLOCK: nothing but regular files is opened, but a name can change hands between
    // the look and the open, and a FIFO must not hang the run.
    const FILE_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC)
        .union(OFlags::NONBLOCK);

    fn refused(what: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, what)
    }

    fn copy_dir(from: &OwnedFd, to: &Path, depth: u8) -> io::Result<()> {
        create_private(to)?;
        for entry in Dir::read_from(from)? {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let target = to.join(OsStr::from_bytes(name.to_bytes()));
            let stat = statat(from, name, AtFlags::SYMLINK_NOFOLLOW)?;
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory if depth > 0 => {
                    let below = openat(from, name, DIR_FLAGS, Mode::empty())?;
                    copy_dir(&below, &target, depth - 1)?;
                }
                FileType::Directory => return Err(refused("the directory nests too deeply")),
                FileType::RegularFile if is_allowed(OsStr::from_bytes(name.to_bytes())) => {
                    let source = fs::File::from(openat(from, name, FILE_FLAGS, Mode::empty())?);
                    let metadata = source.metadata()?;
                    if !metadata.is_file() {
                        return Err(refused("a document is not a regular file"));
                    }
                    if metadata.len() > MAX_DOCUMENT_BYTES {
                        return Err(refused("a document is too large"));
                    }
                    let mut copy = fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(target)?;
                    io::copy(&mut source.take(MAX_DOCUMENT_BYTES), &mut copy)?;
                }
                // Not a configuration document: it is not copied.
                FileType::RegularFile => {}
                FileType::Symlink => return Err(refused("a symbolic link is not followed")),
                _ => return Err(refused("neither a directory nor a regular file")),
            }
        }
        Ok(())
    }

    // Walked from the root of the file system: neither the root of the tree nor any
    // directory above it may be a link.
    let root = open_dir(from, Missing::Refuse)?;
    copy_dir(&root, to, MAX_DEPTH)
}

#[cfg(not(unix))]
fn create_private(_path: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(unix))]
fn copy_allowed(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    /// A configuration directory with documents, and with what must not travel.
    fn source(root: &PrivateDir) -> PathBuf {
        let source = root.path().join("source");
        fs::create_dir_all(source.join("realms")).unwrap();
        fs::create_dir_all(source.join("apps/nested")).unwrap();
        for (file, content) in [
            ("realms/admin.yaml", "realm"),
            ("apps/shop.yml", "app"),
            ("apps/nested/extra.rego", "package x"),
            ("realms/signing.pk8", "PRIVATE"),
            ("apps/.env", "TOKEN=1"),
            ("notes.txt", "notes"),
            ("apps/shop.yaml.bak", "backup"),
            ("yaml", "no extension"),
        ] {
            fs::write(source.join(file), content).unwrap();
        }
        // World-readable in the source; the copy is not.
        fs::set_permissions(
            source.join("realms/admin.yaml"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        source
    }

    fn files_below(dir: &Path) -> Vec<String> {
        fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, root, out);
                } else {
                    out.push(path.strip_prefix(root).unwrap().display().to_string());
                }
            }
        }
        let mut out = Vec::new();
        walk(dir, dir, &mut out);
        out.sort();
        out
    }

    #[test]
    fn only_configuration_documents_are_copied_into_a_private_directory() {
        let dir = PrivateDir::create().unwrap();
        assert_eq!(mode(dir.path()), 0o700);
        let copy = dir.copy_config(&source(&dir), "copy").unwrap();
        assert_eq!(
            files_below(&copy),
            [
                "apps/nested/extra.rego",
                "apps/shop.yml",
                "realms/admin.yaml"
            ]
        );
        assert_eq!(
            fs::read_to_string(copy.join("realms/admin.yaml")).unwrap(),
            "realm"
        );
        for directory in ["", "apps", "apps/nested", "realms"] {
            assert_eq!(mode(&copy.join(directory)), 0o700, "{directory}");
        }
        for file in files_below(&copy) {
            assert_eq!(mode(&copy.join(&file)), 0o600, "{file}");
        }
    }

    #[test]
    fn a_symbolic_link_anywhere_refuses_the_copy() {
        let dir = PrivateDir::create().unwrap();
        let source = source(&dir);
        let secret = dir.path().join("outside.yaml");
        fs::write(&secret, "somebody else's").unwrap();

        // The root of the tree.
        let alias = dir.path().join("alias");
        symlink(&source, &alias).unwrap();
        assert!(dir.copy_config(&alias, "from-alias").is_err());
        assert!(!dir.path().join("from-alias").exists());
        // A directory above the root of the tree.
        let parent = dir.path().join("parent");
        symlink(dir.path(), &parent).unwrap();
        assert!(parent.join("source/realms/admin.yaml").exists());
        assert!(
            dir.copy_config(&parent.join("source"), "from-parent")
                .is_err()
        );
        assert!(!dir.path().join("from-parent").exists());
        fs::remove_file(&parent).unwrap();

        // A document.
        symlink(&secret, source.join("realms/linked.yaml")).unwrap();
        assert!(dir.copy_config(&source, "with-linked-file").is_err());
        assert!(
            !files_below(dir.path())
                .iter()
                .any(|file| file.ends_with("linked.yaml") && file.starts_with("with-"))
        );
        fs::remove_file(source.join("realms/linked.yaml")).unwrap();

        // A directory. Even a link that is not named like a document is refused.
        symlink(dir.path(), source.join("partners")).unwrap();
        assert!(dir.copy_config(&source, "with-linked-dir").is_err());
        fs::remove_file(source.join("partners")).unwrap();
        symlink(&secret, source.join("apps/readme")).unwrap();
        assert!(dir.copy_config(&source, "with-linked-other").is_err());
        fs::remove_file(source.join("apps/readme")).unwrap();

        assert!(dir.copy_config(&source, "clean").is_ok());
        // An existing target is not written into.
        assert!(dir.copy_config(&source, "clean").is_err());
    }

    /// Leaves through `?` with a half-made copy in the directory.
    fn fails(seen: &mut Option<PathBuf>) -> io::Result<()> {
        let dir = PrivateDir::create()?;
        *seen = Some(dir.path().to_owned());
        let source = source(&dir);
        symlink("/nonexistent", source.join("realms/zz-linked.yaml"))?;
        dir.copy_config(&source, "copy")?;
        unreachable!("the copy must be refused");
    }

    #[test]
    fn the_directory_is_removed_on_every_way_out() {
        // Success.
        let dir = PrivateDir::create().unwrap();
        let path = dir.path().to_owned();
        dir.copy_config(&source(&dir), "copy").unwrap();
        assert!(path.join("copy/realms/admin.yaml").exists());
        drop(dir);
        assert!(!path.exists());

        // An early return after a copy that failed half-way.
        let mut seen = None;
        assert!(fails(&mut seen).is_err());
        assert!(!seen.unwrap().exists());

        // A panic.
        let mut seen = None;
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            let dir = PrivateDir::create().unwrap();
            seen = Some(dir.path().to_owned());
            dir.copy_config(&source(&dir), "copy").unwrap();
            panic!("a check blew up");
        }));
        assert!(panicked.is_err());
        assert!(!seen.unwrap().exists());
    }
}
