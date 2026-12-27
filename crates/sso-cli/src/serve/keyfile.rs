//! Reading key files for `serve`: only regular files nobody but their owner can reach, and
//! only keys that are not obviously a placeholder.

use std::collections::BTreeSet;
use std::path::Path;

use zeroize::Zeroizing;

/// Largest key file read. A PKCS#8 Ed25519 key in PEM is under 200 bytes.
const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

/// Fewest distinct byte values a symmetric key may consist of.
const MIN_DISTINCT_BYTES: usize = 8;

/// Longest repeating unit that makes a key a pattern, not a key.
const MAX_PATTERN_PERIOD: usize = 16;

pub(super) const UNREADABLE: &str = "the file cannot be read";

/// Reads `file` (a `/`-separated path) below `dir`.
///
/// Every component is opened relative to the handle of the one before it with `O_NOFOLLOW`,
/// so neither the directory, nor a directory on the way, nor the file may be a symbolic link.
/// The file must be a regular file whose mode grants nothing to group or others
/// (`mode & 0o077 == 0`, for example `0600` or `0400`); the check is made on the open handle,
/// which is then the one read from.
///
/// # Errors
///
/// A fixed description of what is wrong; never the content.
#[cfg(unix)]
pub(super) fn read(dir: &Path, file: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    const REASON: &str =
        "the file is accessible to group or others (its mode must be 0600 or 0400)";
    read_unless(dir, file, (0o077, REASON))
}

/// [`read`] for a file that may not be executable either: its mode is `0600`, `0400` or less.
///
/// # Errors
///
/// As [`read`].
#[cfg(unix)]
pub(super) fn read_plain(dir: &Path, file: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    const REASON: &str =
        "the file is executable or accessible to group or others (its mode must be 0600 or 0400)";
    read_unless(dir, file, (0o177, REASON))
}

/// [`read`], refusing a file with any of the mode bits `forbidden` for the reason given.
#[cfg(unix)]
fn read_unless(
    dir: &Path,
    file: &str,
    (forbidden, reason): (u32, &'static str),
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;

    use rustix::fs::{Mode, OFlags, open, openat};
    use rustix::io::Errno;

    const LINKED: &str =
        "the path goes through a symbolic link or something that is not a directory";
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    // NONBLOCK: a FIFO somebody planted must not hang the start; it is refused below.
    let file_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let refused = |err: Errno| match err {
        Errno::LOOP | Errno::NOTDIR | Errno::MLINK => LINKED,
        _ => UNREADABLE,
    };

    let mut handle = open(dir, dir_flags, Mode::empty()).map_err(refused)?;
    let (parents, name) = file.rsplit_once('/').unwrap_or(("", file));
    for parent in parents.split('/').filter(|parent| !parent.is_empty()) {
        handle = openat(&handle, parent, dir_flags, Mode::empty()).map_err(refused)?;
    }
    let opened = openat(&handle, name, file_flags, Mode::empty()).map_err(|err| match err {
        Errno::LOOP | Errno::MLINK => "the file is a symbolic link",
        _ => UNREADABLE,
    })?;

    let file = std::fs::File::from(opened);
    let metadata = file.metadata().map_err(|_| UNREADABLE)?;
    if !metadata.file_type().is_file() {
        return Err("the file is not a regular file");
    }
    if metadata.permissions().mode() & forbidden != 0 {
        return Err(reason);
    }
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err("the file is too large to be a key");
    }
    // Sized up front so that no partial copy of the key is left behind by a reallocation.
    let capacity = usize::try_from(metadata.len()).map_err(|_| UNREADABLE)? + 1;
    let mut content = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(MAX_KEY_FILE_BYTES)
        .read_to_end(&mut content)
        .map_err(|_| UNREADABLE)?;
    Ok(content)
}

/// The configuration file at the absolute `path`, by the rules of [`read_plain`]: at most
/// 64 KiB, mode `0600` or `0400`, and no component of its path is a symbolic link.
///
/// # Errors
///
/// As [`read`].
pub(super) fn read_config(path: &Path) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let path = path.to_str().and_then(|path| path.strip_prefix('/'));
    let path = path.filter(|path| !path.split('/').any(|part| part == ".."));
    let path = path.ok_or("it must be an absolute path without `..`")?;
    // From the root on, each component is opened relative to the one before, following none.
    read_plain(Path::new("/"), path)
}

/// Without a way to check who can read a key file, no key file is used.
#[cfg(not(unix))]
pub(super) fn read(_dir: &Path, _file: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    Err("this platform cannot check who may read a key file")
}

/// As [`read`].
#[cfg(not(unix))]
pub(super) fn read_plain(dir: &Path, file: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    read(dir, file)
}

/// Why `key` is not accepted as a symmetric key although it is long enough: it is one byte or
/// a short unit repeated, or it uses fewer than eight distinct byte values. `None` for a key
/// that shows neither sign.
///
/// This catches placeholders (`0x00…`, `"changeme"` repeated, `0123` repeated). It does not
/// measure entropy and cannot tell a generated key from a well-disguised constant.
pub(super) fn weakness(key: &[u8]) -> Option<&'static str> {
    let longest_period = MAX_PATTERN_PERIOD.min(key.len() / 2);
    let repeats = |period: usize| key.iter().zip(&key[period..]).all(|(a, b)| a == b);
    if (1..=longest_period).any(repeats) {
        return Some("the key is one short pattern repeated");
    }
    let distinct: BTreeSet<u8> = key.iter().copied().collect();
    if distinct.len() < MIN_DISTINCT_BYTES {
        return Some("the key has fewer than 8 distinct byte values");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(len: usize) -> Vec<u8> {
        std::iter::repeat_with(|| uuid::Uuid::new_v4().into_bytes())
            .flatten()
            .take(len)
            .collect()
    }

    #[test]
    fn a_repeated_byte_or_a_repeated_short_pattern_is_not_a_key() {
        let repeated = |unit: &[u8], len: usize| -> Vec<u8> {
            unit.iter().copied().cycle().take(len).collect()
        };
        for (what, key) in [
            ("zero bytes", vec![0u8; 32]),
            ("one byte", vec![0x41; 64]),
            ("a two byte unit", repeated(&[0xde, 0xad], 32)),
            ("a three byte unit", repeated(b"abc", 32)),
            ("a four byte unit", repeated(&[1, 2, 3, 4], 48)),
            ("a word", repeated(b"changeme", 32)),
            ("a sixteen byte unit", repeated(b"0123456789abcdef", 32)),
            ("a unit cut off mid-way", repeated(b"0123456789", 37)),
        ] {
            assert_eq!(
                weakness(&key),
                Some("the key is one short pattern repeated"),
                "{what}"
            );
        }
    }

    #[test]
    fn a_key_of_few_distinct_bytes_is_not_a_key() {
        // No period up to 16, but only seven values.
        let mut key: Vec<u8> = (0..40_u32)
            .map(|i| u8::try_from((i * i + i / 3) % 7).unwrap())
            .collect();
        key[39] = 6;
        assert!((1..=16).all(|p| key.iter().zip(&key[p..]).any(|(a, b)| a != b)));
        assert_eq!(
            weakness(&key),
            Some("the key has fewer than 8 distinct byte values")
        );
    }

    #[test]
    fn a_generated_key_is_accepted() {
        for len in [32, 48, 64] {
            assert_eq!(weakness(&random(len)), None, "{len}");
        }
        // Hex text of a generated key: sixteen symbols, no period.
        let hex =
            uuid::Uuid::new_v4().simple().to_string() + &uuid::Uuid::new_v4().simple().to_string();
        assert_eq!(hex.len(), 64);
        assert_eq!(weakness(hex.as_bytes()), None);
    }

    #[cfg(unix)]
    mod files {
        use std::fs;
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        use std::path::PathBuf;

        use super::super::*;

        struct Dir(PathBuf);

        impl Dir {
            fn new() -> Self {
                let base =
                    std::env::temp_dir().join(format!("rustsso-keyfile-{}", uuid::Uuid::new_v4()));
                fs::create_dir_all(base.join("secrets/realms/admin")).unwrap();
                Self(fs::canonicalize(base).unwrap())
            }

            fn secrets(&self) -> PathBuf {
                self.0.join("secrets")
            }

            fn write(&self, file: &str, mode: u32) {
                let path = self.secrets().join(file);
                let _ = fs::remove_file(&path);
                fs::write(&path, b"key material").unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
            }
        }

        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn only_owner_only_regular_files_are_read() {
            let dir = Dir::new();
            for mode in [0o600, 0o400] {
                dir.write("realms/admin/mac.key", mode);
                let read = read(&dir.secrets(), "realms/admin/mac.key").unwrap();
                assert_eq!(read.as_slice(), b"key material", "{mode:o}");
            }
            for mode in [0o644, 0o640, 0o604, 0o660, 0o610, 0o601, 0o620, 0o602] {
                dir.write("realms/admin/mac.key", mode);
                assert_eq!(
                    read(&dir.secrets(), "realms/admin/mac.key").unwrap_err(),
                    "the file is accessible to group or others (its mode must be 0600 or 0400)",
                    "{mode:o}"
                );
            }
            assert_eq!(read(&dir.secrets(), "absent.key").unwrap_err(), UNREADABLE);
            // A directory where the key should be.
            assert_eq!(
                read(&dir.secrets(), "realms/admin").unwrap_err(),
                "the file is not a regular file"
            );
        }

        #[test]
        fn a_symbolic_link_is_never_followed() {
            let dir = Dir::new();
            dir.write("realms/admin/mac.key", 0o600);
            let outside = dir.0.join("outside.key");
            fs::write(&outside, b"somebody else's").unwrap();
            fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();

            // The file itself.
            symlink(&outside, dir.secrets().join("linked.key")).unwrap();
            assert_eq!(
                read(&dir.secrets(), "linked.key").unwrap_err(),
                "the file is a symbolic link"
            );
            // A directory on the way.
            symlink(
                dir.secrets().join("realms/admin"),
                dir.secrets().join("realms/alias"),
            )
            .unwrap();
            assert!(read(&dir.secrets(), "realms/alias/mac.key").is_err());
            // The secrets directory.
            let alias = dir.0.join("secrets-alias");
            symlink(dir.secrets(), &alias).unwrap();
            assert!(read(&alias, "realms/admin/mac.key").is_err());
            assert!(read(&dir.secrets(), "realms/admin/mac.key").is_ok());
        }
    }
}
