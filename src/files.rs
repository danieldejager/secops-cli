//! Restricted file helpers for exports, logs and payload loading.

use crate::error::{Error, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn ensure_support_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    restrict_dir(dir)
}

pub fn restrict_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn restrict_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Create a new file with mode 0600. Never overwrite an existing path.
pub fn write_new_restricted(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    restrict_file(path)?;
    Ok(())
}

/// Append to a file, creating it with mode 0600.
pub fn append_restricted(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_support_dir(parent)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    restrict_file(path)?;
    Ok(())
}

pub fn write_restricted(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_support_dir(parent)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    restrict_file(path)?;
    Ok(())
}

/// Choose a path that does not already exist, adding -1, -2, ... before the extension.
pub fn unused_path(dir: &Path, stem: &str, ext: &str) -> PathBuf {
    let first = dir.join(format!("{stem}.{ext}"));
    if !first.exists() {
        return first;
    }
    for n in 1..=999 {
        let candidate = dir.join(format!("{stem}-{n}.{ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(format!("{stem}-overflow.{ext}"))
}

pub fn read_regular_file(path: &str) -> Result<String> {
    let path = Path::new(path);
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(Error::Invalid("payload path must be a regular file".into()));
    }
    Ok(fs::read_to_string(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unused_path_does_not_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let first = unused_path(dir.path(), "export", "csv");
        write_new_restricted(&first, b"one").unwrap();
        let second = unused_path(dir.path(), "export", "csv");
        assert_ne!(first, second);
        write_new_restricted(&second, b"two").unwrap();
        assert_eq!(fs::read_to_string(&first).unwrap(), "one");
    }

    #[test]
    fn rejects_directory_payload() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_regular_file(dir.path().to_str().unwrap()).is_err());
    }
}
