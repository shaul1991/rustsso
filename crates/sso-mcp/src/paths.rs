//! Reads a configuration bundle from below an allowed root, once, without ever following a
//! symbolic link, into memory. Everything after that works on those bytes.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use crate::Error;
use crate::snapshot::{KINDS, MAX_BUNDLE_BYTES, MAX_FILE_BYTES, MAX_FILES, VerifiedBundleSnapshot};

/// One allowed root: the path it is known by, and the directory that path named when the
/// roots were set up.
#[derive(Debug, Clone)]
struct Root {
    /// Only ever compared, lexically, with the path a caller asks for. Never opened again.
    path: PathBuf,
    /// The directory itself, held open for as long as the roots live.
    dir: Arc<File>,
}

/// The directories below which configuration bundles may be read.
///
/// Each root is opened once, here, and kept open. Reading a bundle starts from that open
/// directory, so the root's path and its ancestors are resolved exactly once, when the
/// service is set up: renaming the root, or replacing it or any directory above it with
/// another directory or a link afterwards, does not change which directory is read.
#[derive(Debug, Clone)]
pub struct AllowedRoots(Vec<Root>);

impl AllowedRoots {
    /// Canonicalises and opens `roots`, each of which must be an existing directory.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidArgument`] if `roots` is empty or one of them is not a directory that
    /// can be held open.
    pub fn new<P: AsRef<Path>>(roots: impl IntoIterator<Item = P>) -> Result<Self, Error> {
        let mut pinned = Vec::new();
        for root in roots {
            let path = std::fs::canonicalize(root)
                .map_err(|_| Error::InvalidArgument("a configuration root does not exist"))?;
            let dir = open_root(&path).ok_or(Error::InvalidArgument(
                "a configuration root is not a directory",
            ))?;
            pinned.push(Root {
                path,
                dir: Arc::new(dir),
            });
        }
        if pinned.is_empty() {
            return Err(Error::InvalidArgument("no configuration root is allowed"));
        }
        Ok(Self(pinned))
    }

    /// Reads the bundle in `bundle_dir` into memory.
    ///
    /// `bundle_dir` must be an absolute path that is, component by component and without
    /// `..`, an allowed root followed by directory names. The root is not opened here: its
    /// directory has been held open since [`AllowedRoots::new`], and every further directory
    /// and every document is opened relative to the handle of its parent with `O_NOFOLLOW`,
    /// so no path is resolved twice and a symbolic link anywhere below
    /// the root, whenever it was put there, is an error and not a redirection. Each
    /// `*.yaml` / `*.yml` document in `realms/`, `apps/`, `partners/` and `nhi/` must be a
    /// regular file within the size limits and is read exactly once.
    ///
    /// # Errors
    ///
    /// [`Error::PathNotAllowed`] for anything else. The cases are deliberately not told apart.
    pub fn read_bundle(&self, bundle_dir: &str) -> Result<VerifiedBundleSnapshot, Error> {
        let requested = Path::new(bundle_dir);
        let below_root = self
            .0
            .iter()
            .find_map(|root| Some((root, requested.strip_prefix(&root.path).ok()?)))
            .filter(|_| requested.is_absolute());
        let Some((root, relative)) = below_root else {
            return Err(Error::PathNotAllowed);
        };
        let mut names = Vec::new();
        for component in relative.components() {
            match component {
                Component::Normal(name) => names.push(name),
                _ => return Err(Error::PathNotAllowed),
            }
        }
        let files = read_tree(&root.dir, &names).ok_or(Error::PathNotAllowed)?;
        Ok(VerifiedBundleSnapshot::from_files(files))
    }
}

/// Opens a root directory to hold. The path is canonical, so its last component is not a
/// link; `O_NOFOLLOW` keeps it that way should it be swapped in between.
#[cfg(unix)]
fn open_root(path: &Path) -> Option<File> {
    use rustix::fs::{Mode, OFlags, open};

    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    open(path, flags, Mode::empty()).ok().map(File::from)
}

#[cfg(not(unix))]
fn open_root(_path: &Path) -> Option<File> {
    None
}

/// Reads the bundle `names` levels below the open directory `root`.
#[cfg(unix)]
fn read_tree(root: &File, names: &[&std::ffi::OsStr]) -> Option<BTreeMap<String, Vec<u8>>> {
    use std::io::Read as _;
    use std::os::fd::{AsFd as _, OwnedFd};

    use rustix::fs::{Dir, Mode, OFlags, openat};
    use rustix::io::Errno;

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    // NONBLOCK: opening a FIFO somebody planted must not hang; it is refused below.
    let file_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;

    // `.` relative to the held root: a handle of our own, without resolving any path.
    let mut dir: OwnedFd = openat(root.as_fd(), ".", dir_flags, Mode::empty()).ok()?;
    for name in names {
        dir = openat(&dir, *name, dir_flags, Mode::empty()).ok()?;
    }

    let mut files = BTreeMap::new();
    let mut total = 0_usize;
    for kind in KINDS {
        let kind_dir = match openat(&dir, kind.dir(), dir_flags, Mode::empty()) {
            Ok(kind_dir) => kind_dir,
            Err(Errno::NOENT) => continue,
            Err(_) => return None,
        };
        for entry in Dir::read_from(&kind_dir).ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name().to_str().ok()?;
            let is_yaml = Path::new(name)
                .extension()
                .is_some_and(|ext| ext == "yaml" || ext == "yml");
            if !is_yaml {
                continue;
            }
            let file =
                std::fs::File::from(openat(&kind_dir, name, file_flags, Mode::empty()).ok()?);
            let meta = file.metadata().ok()?;
            if !meta.is_file() || meta.len() > MAX_FILE_BYTES as u64 || files.len() >= MAX_FILES {
                return None;
            }
            // The one read. Bounded even if the file grows after the size was looked at.
            let mut bytes = Vec::new();
            file.take(MAX_FILE_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            total += bytes.len();
            if bytes.len() > MAX_FILE_BYTES || total > MAX_BUNDLE_BYTES {
                return None;
            }
            files.insert(format!("{}/{name}", kind.dir()), bytes);
        }
    }
    Some(files)
}

/// Without `openat` and `O_NOFOLLOW` there is no way to read a tree that cannot be redirected
/// while it is being read, so nothing is read.
#[cfg(not(unix))]
fn read_tree(_root: &File, _names: &[&std::ffi::OsStr]) -> Option<BTreeMap<String, Vec<u8>>> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    const REALM: &str = "realm_id: admin\n";

    /// `<tmp>/root/bundle/realms/admin.yaml` next to `<tmp>/outside/realms/admin.yaml`.
    struct Tree {
        base: PathBuf,
    }

    impl Tree {
        fn new(name: &str) -> Self {
            let base = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("sso-mcp-paths-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            for dir in ["root/bundle/realms", "outside/realms"] {
                fs::create_dir_all(base.join(dir)).unwrap();
                fs::write(base.join(dir).join("admin.yaml"), REALM).unwrap();
            }
            Self { base }
        }

        fn roots(&self) -> AllowedRoots {
            AllowedRoots::new([self.base.join("root")]).unwrap()
        }

        fn read(&self, relative: &str) -> Result<VerifiedBundleSnapshot, Error> {
            self.roots()
                .read_bundle(self.base.join(relative).to_str().unwrap())
        }

        fn refused(&self, relative: &str) {
            let result = self.read(relative);
            assert!(
                matches!(result, Err(Error::PathNotAllowed)),
                "{relative}: {result:?}"
            );
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn a_bundle_below_a_root_is_read_once_into_memory() {
        let tree = Tree::new("read");
        fs::write(tree.base.join("root/bundle/realms/notes.txt"), "ignored").unwrap();
        let snapshot = tree.read("root/bundle").unwrap();
        assert_eq!(snapshot.paths().collect::<Vec<_>>(), ["realms/admin.yaml"]);

        // What happens to the directory afterwards does not reach the snapshot.
        let digest = snapshot.manifest_sha256().to_owned();
        fs::write(
            tree.base.join("root/bundle/realms/admin.yaml"),
            "realm_id: x\n",
        )
        .unwrap();
        assert_eq!(snapshot.manifest_sha256(), digest);
        assert_ne!(tree.read("root/bundle").unwrap().manifest_sha256(), digest);
    }

    // The root's path is resolved once. Whatever is put at that path later, or above it,
    // reads go to the directory that was opened when the roots were set up.
    #[test]
    fn the_root_is_pinned_when_the_roots_are_created() {
        let tree = Tree::new("pinned");
        let roots = tree.roots();
        let shared = roots.clone();
        let bundle = tree.base.join("root/bundle");
        let bundle = bundle.to_str().unwrap();
        let original = roots.read_bundle(bundle).unwrap();

        // The root is moved away and an attacker's tree takes its name.
        fs::rename(tree.base.join("root"), tree.base.join("moved")).unwrap();
        fs::create_dir_all(tree.base.join("root/bundle/realms")).unwrap();
        fs::write(
            tree.base.join("root/bundle/realms/admin.yaml"),
            "realm_id: evil\n",
        )
        .unwrap();
        let read = roots.read_bundle(bundle).unwrap();
        assert_eq!(read.manifest_sha256(), original.manifest_sha256());
        assert_eq!(read, original);

        // The same with a link to the outside in its place, and with an ancestor replaced.
        fs::remove_dir_all(tree.base.join("root")).unwrap();
        symlink(tree.base.join("outside"), tree.base.join("root")).unwrap();
        assert_eq!(roots.read_bundle(bundle).unwrap(), original);
        // A change to the pinned directory itself is seen, under its old name.
        fs::write(
            tree.base.join("moved/bundle/realms/admin.yaml"),
            "realm_id: b\n",
        )
        .unwrap();
        assert_ne!(roots.read_bundle(bundle).unwrap(), original);
        // Clones share the pin; roots created now see what the path names now.
        assert_eq!(
            shared.read_bundle(bundle).unwrap(),
            roots.read_bundle(bundle).unwrap()
        );
        drop(roots);
        assert_ne!(shared.read_bundle(bundle).unwrap(), original);
        fs::remove_file(tree.base.join("root")).unwrap();
        assert!(AllowedRoots::new([tree.base.join("root")]).is_err());
    }

    #[test]
    fn everything_outside_the_roots_is_refused() {
        let tree = Tree::new("outside");
        tree.refused("outside");
        tree.refused("root/../outside");
        tree.refused("root/bundle/../../outside");
        tree.refused("root/missing");
        tree.refused("root/bundle/realms/admin.yaml");
        for odd in ["", "root/bundle", "relative/path", "/", "/etc", "\0"] {
            assert!(
                matches!(tree.roots().read_bundle(odd), Err(Error::PathNotAllowed)),
                "{odd:?}"
            );
        }
    }

    // The request names a path below the root; a link there must not lead anywhere, not
    // even to another place below the root.
    #[test]
    fn a_symbolic_link_at_any_component_is_refused() {
        let tree = Tree::new("links");
        let root = tree.base.join("root");

        symlink(tree.base.join("outside"), root.join("escape")).unwrap();
        tree.refused("root/escape");
        symlink(root.join("bundle"), root.join("alias")).unwrap();
        tree.refused("root/alias");
        fs::create_dir_all(root.join("nested")).unwrap();
        symlink(tree.base.join("outside"), root.join("nested/bundle")).unwrap();
        tree.refused("root/nested/bundle");

        // A kind directory that is a link.
        fs::create_dir_all(root.join("kind")).unwrap();
        symlink(tree.base.join("outside/realms"), root.join("kind/realms")).unwrap();
        tree.refused("root/kind");

        // A document that is a link, to the outside or to its own neighbour.
        for target in ["outside/realms/admin.yaml", "root/bundle/realms/admin.yaml"] {
            let link = root.join("bundle/realms/linked.yaml");
            symlink(tree.base.join(target), &link).unwrap();
            tree.refused("root/bundle");
            fs::remove_file(&link).unwrap();
        }
        tree.read("root/bundle").unwrap();
    }

    #[test]
    fn only_regular_files_within_the_limits_are_read() {
        let tree = Tree::new("limits");
        let realms = tree.base.join("root/bundle/realms");

        fs::create_dir(realms.join("dir.yaml")).unwrap();
        tree.refused("root/bundle");
        fs::remove_dir(realms.join("dir.yaml")).unwrap();

        let limit = MAX_FILE_BYTES;
        fs::write(realms.join("big.yaml"), vec![b'#'; limit + 1]).unwrap();
        tree.refused("root/bundle");
        fs::write(realms.join("big.yaml"), vec![b'#'; limit]).unwrap();
        tree.read("root/bundle").unwrap();
    }

    #[test]
    fn roots_must_exist() {
        let tree = Tree::new("roots");
        assert!(AllowedRoots::new([tree.base.join("missing")]).is_err());
        assert!(AllowedRoots::new([tree.base.join("root/bundle/realms/admin.yaml")]).is_err());
        assert!(AllowedRoots::new(Vec::<PathBuf>::new()).is_err());
    }
}
