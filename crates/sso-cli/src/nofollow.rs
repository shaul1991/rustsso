//! Opening a directory without following a symbolic link anywhere on the way to it.
//!
//! `O_NOFOLLOW` on its own guards the last component of a path only: `alias/out` is opened
//! happily if `alias` is a link. Resolving the path first (`canonicalize`) is no check
//! either: it follows every link and then reports a path that has none. Here the path is
//! walked from the root, one component at a time, each opened relative to the handle of the
//! one before it with `O_DIRECTORY | O_NOFOLLOW`. A link in any position ends the walk.
//!
//! The components walked are the ones that were written, none taken out and none put
//! together. A path with `..` in it is refused outright: `link/..` names the parent of what
//! the link points to, and taking the pair out by name would walk straight past the link
//! to a directory the path does not name.

use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Whether a missing directory on the way is an error or is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Missing {
    /// The directory must exist.
    Refuse,
    /// Missing directories are created (mode `0755` less the umask), each relative to the
    /// handle of its parent.
    Create,
}

/// The names [`open_dir`] walks for `path`, from the root: those of the working directory
/// if `path` is relative, then those of `path`, exactly as written. `.` names no step and
/// is left out; nothing else is.
///
/// # Errors
///
/// `InvalidInput` if `path` has a `..` component, wherever it is. The underlying error if
/// `path` is relative and the working directory cannot be determined.
pub(crate) fn components_from_root(path: &Path) -> io::Result<Vec<OsString>> {
    // Looked at before the path is touched by anything that could take a component out.
    if path
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(refused());
    }
    let base = if path.is_absolute() {
        PathBuf::new()
    } else {
        // What the system reports as the working directory has no link and no `..` in it.
        std::env::current_dir()?
    };
    let mut names = Vec::new();
    for component in base.components().chain(path.components()) {
        match component {
            Component::Normal(name) => names.push(name.to_owned()),
            Component::ParentDir => return Err(refused()),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    Ok(names)
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "a component of the path is `..`, a symbolic link or not a directory",
    )
}

/// Opens the directory `path`, walking from the root and following no symbolic link: not
/// in the last component and not in any before it.
///
/// # Errors
///
/// `InvalidInput` if a component is `..`, a symbolic link or not a directory; the underlying
/// error if one is missing (and `missing` is [`Missing::Refuse`]) or cannot be opened or
/// created.
#[cfg(unix)]
pub(crate) fn open_dir(path: &Path, missing: Missing) -> io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags, mkdirat, open, openat};
    use rustix::io::Errno;

    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let not_opened = |err: Errno| match err {
        // What `O_NOFOLLOW` (`ELOOP`) and `O_DIRECTORY` (`ENOTDIR`) answer for a link.
        Errno::LOOP | Errno::NOTDIR | Errno::MLINK => refused(),
        other => io::Error::from(other),
    };
    let names = components_from_root(path)?;
    let mut dir = open("/", flags, Mode::empty()).map_err(not_opened)?;
    for name in &names {
        let name = name.as_os_str();
        dir = match openat(&dir, name, flags, Mode::empty()) {
            Ok(next) => next,
            Err(Errno::NOENT) if missing == Missing::Create => {
                match mkdirat(&dir, name, Mode::from_raw_mode(0o755)) {
                    // Somebody else made it in between: whatever it is, it is opened
                    // without being followed.
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(err) => return Err(io::Error::from(err)),
                }
                openat(&dir, name, flags, Mode::empty()).map_err(not_opened)?
            }
            Err(err) => return Err(not_opened(err)),
        };
    }
    Ok(dir)
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            let base =
                std::env::temp_dir().join(format!("rustsso-nofollow-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(base.join("real/inner")).unwrap();
            Self(fs::canonicalize(base).unwrap())
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn is_linked(result: io::Result<std::os::fd::OwnedFd>) -> bool {
        result.is_err_and(|err| err.kind() == io::ErrorKind::InvalidInput)
    }

    fn is_refused<T>(result: &io::Result<T>) -> bool {
        result
            .as_ref()
            .is_err_and(|err| err.kind() == io::ErrorKind::InvalidInput)
    }

    #[test]
    fn the_components_walked_are_the_ones_written_and_dot_dot_is_refused() {
        let walked = |path: &str| components_from_root(Path::new(path));
        assert_eq!(walked("/a/./b/").unwrap(), ["a", "b"]);
        assert_eq!(walked("/").unwrap(), [] as [OsString; 0]);
        // Relative: the working directory first, then the path.
        let mut expected: Vec<OsString> = std::env::current_dir()
            .unwrap()
            .components()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(name.to_owned()),
                _ => None,
            })
            .collect();
        expected.extend(["x".into(), "y".into()]);
        assert_eq!(walked("./x/y").unwrap(), expected);

        // `..` in any position, absolute or relative: never taken out, always refused.
        for path in [
            "/a/b/../c",
            "/a/..",
            "/..",
            "/../a",
            "..",
            "../a",
            "a/../b",
            "a/b/..",
            "./../a",
        ] {
            assert!(is_refused(&walked(path)), "{path}");
        }
        // A name that merely has dots in it is a name.
        assert_eq!(
            walked("/a/..b/c../...").unwrap(),
            ["a", "..b", "c..", "..."]
        );
    }

    /// `link/..` is the parent of what the link points to, not the directory the link is
    /// in. Taken out by name it would be walked as if the link were not there.
    #[test]
    fn a_link_followed_by_dot_dot_is_not_walked_past() {
        let dir = Dir::new();
        let root = &dir.0;
        // elsewhere/target <- link;  link/../secret is elsewhere/secret, not root/secret.
        fs::create_dir_all(root.join("elsewhere/target")).unwrap();
        fs::create_dir_all(root.join("elsewhere/secret")).unwrap();
        fs::create_dir_all(root.join("secret")).unwrap();
        symlink(root.join("elsewhere/target"), root.join("link")).unwrap();
        let through = root.join("link/../secret");
        assert_eq!(
            fs::canonicalize(&through).unwrap(),
            root.join("elsewhere/secret")
        );

        for missing in [Missing::Refuse, Missing::Create] {
            assert!(is_refused(&open_dir(&through, missing)));
            assert!(is_refused(&open_dir(&root.join("link/.."), missing)));
            assert!(is_refused(&open_dir(
                &root.join("link/../new/deeper"),
                missing
            )));
            // No link involved: refused all the same, there is nothing to tell them apart by.
            assert!(is_refused(&open_dir(&root.join("real/../secret"), missing)));
            assert!(is_refused(&open_dir(&root.join("real/inner/.."), missing)));
        }
        // Nothing was made on either side of the link.
        assert!(!root.join("new").exists());
        assert!(!root.join("elsewhere/new").exists());
        assert_eq!(fs::read_dir(root.join("elsewhere")).unwrap().count(), 2);
    }

    #[test]
    fn a_link_in_any_position_ends_the_walk() {
        let dir = Dir::new();
        let root = &dir.0;
        assert!(open_dir(&root.join("real/inner"), Missing::Refuse).is_ok());
        assert!(open_dir(&root.join("real/./inner"), Missing::Refuse).is_ok());

        // The last component.
        symlink(root.join("real/inner"), root.join("last")).unwrap();
        assert!(is_linked(open_dir(&root.join("last"), Missing::Refuse)));
        // A component before the last, and one before that.
        symlink(root.join("real"), root.join("alias")).unwrap();
        assert!(fs::metadata(root.join("alias/inner")).unwrap().is_dir());
        assert!(is_linked(open_dir(
            &root.join("alias/inner"),
            Missing::Refuse
        )));
        fs::create_dir_all(root.join("real/inner/deep/deeper")).unwrap();
        let through = root.join("alias/inner/deep/deeper");
        assert!(is_linked(open_dir(&through, Missing::Refuse)));
        // A relative link, a dangling one, and a file where a directory should be.
        symlink("real", root.join("relative")).unwrap();
        assert!(is_linked(open_dir(
            &root.join("relative/inner"),
            Missing::Refuse
        )));
        symlink(root.join("nowhere"), root.join("dangling")).unwrap();
        assert!(is_linked(open_dir(&root.join("dangling"), Missing::Refuse)));
        fs::write(root.join("file"), b"").unwrap();
        assert!(is_linked(open_dir(
            &root.join("file/below"),
            Missing::Refuse
        )));

        let missing = open_dir(&root.join("real/absent"), Missing::Refuse).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn directories_are_made_only_below_real_directories() {
        let dir = Dir::new();
        let root = &dir.0;
        assert!(open_dir(&root.join("real/new/deeper"), Missing::Create).is_ok());
        assert!(root.join("real/new/deeper").is_dir());

        // Nothing is made through a link: not below it, and not where it dangles.
        symlink(root.join("real"), root.join("alias")).unwrap();
        assert!(is_linked(open_dir(
            &root.join("alias/made"),
            Missing::Create
        )));
        assert!(!root.join("real/made").exists());
        symlink(root.join("target"), root.join("dangling")).unwrap();
        assert!(is_linked(open_dir(
            &root.join("dangling/made"),
            Missing::Create
        )));
        assert!(is_linked(open_dir(&root.join("dangling"), Missing::Create)));
        assert!(!root.join("target").exists());
    }
}
