//! Filesystem, symlink (`O_NOFOLLOW`), permission, and Darwin ACL guards.

use crate::error::KeymakerError;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[cfg(windows)]
mod windows;

pub fn default_config_root() -> Result<PathBuf, KeymakerError> {
    if let Ok(explicit) = std::env::var("KEYMAKER_CONFIG_DIR") {
        if !explicit.trim().is_empty() {
            return Ok(PathBuf::from(explicit));
        }
    }
    #[cfg(windows)]
    {
        let base = std::env::var("LOCALAPPDATA")
            .map_err(|_| KeymakerError::Refusal("LOCALAPPDATA is unset".into()))?;
        Ok(PathBuf::from(base).join("keymaker"))
    }
    #[cfg(not(windows))]
    {
        let home =
            std::env::var("HOME").map_err(|_| KeymakerError::Refusal("HOME is unset".into()))?;
        Ok(PathBuf::from(home).join(".config").join("keymaker"))
    }
}

pub fn ensure_private_dir(dir: &Path, create: bool) -> Result<(), KeymakerError> {
    check_windows_profile_boundary(dir)?;
    #[cfg(windows)]
    windows::check_ancestors(dir)?;
    if !dir.exists() {
        if !create {
            return Err(KeymakerError::Refusal(format!(
                "protected directory missing: {}",
                dir.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(KeymakerError::Refusal(format!(
            "protected directory must be a real directory, not a symlink: {}",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid {
            return Err(KeymakerError::Refusal(format!(
                "protected directory is not owned by current user: {}",
                dir.display()
            )));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(KeymakerError::Refusal(format!(
                "protected directory has overly broad permissions ({mode:o}): {}",
                dir.display()
            )));
        }
        check_darwin_acl_path(dir, true)?;
    }
    #[cfg(windows)]
    windows::check_path(dir, true)?;
    Ok(())
}

pub fn read_private_file(path: &Path) -> Result<Vec<u8>, KeymakerError> {
    let mut file = open_private_file(path)?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

pub(crate) fn open_private_file(path: &Path) -> Result<File, KeymakerError> {
    check_windows_profile_boundary(path)?;
    #[cfg(windows)]
    windows::check_ancestors(path)?;
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent, false)?;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    windows::no_follow(&mut opts);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|e| {
        if e.raw_os_error() == Some(libc_eloop()) {
            KeymakerError::Refusal(format!(
                "refusing symlinked private file: {}",
                path.display()
            ))
        } else {
            KeymakerError::Refusal(format!(
                "cannot open protected file {}: {e}",
                path.display()
            ))
        }
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(KeymakerError::Refusal(format!(
            "protected path must be a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::os::unix::io::AsRawFd;
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid {
            return Err(KeymakerError::Refusal(format!(
                "protected file is not owned by current user: {}",
                path.display()
            )));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(KeymakerError::Refusal(format!(
                "protected file has overly broad permissions ({mode:o}): {}",
                path.display()
            )));
        }
        check_darwin_acl_fd(file.as_raw_fd(), true)?;
    }
    #[cfg(windows)]
    windows::check_handle(&file)?;
    Ok(file)
}

pub fn write_private_file_atomic(path: &Path, content: &[u8]) -> Result<(), KeymakerError> {
    check_windows_profile_boundary(path)?;
    #[cfg(windows)]
    windows::check_ancestors(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| KeymakerError::Refusal("private file has no parent directory".into()))?;
    ensure_private_dir(parent, true)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(KeymakerError::Refusal(format!(
                "refusing to overwrite symlinked private file: {}",
                path.display()
            )));
        }
        #[cfg(windows)]
        windows::check_path(path, false)?;
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| KeymakerError::Refusal("invalid file name".into()))?;
    let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    windows::no_follow(&mut opts);
    let mut f = opts.open(&tmp)?;
    #[cfg(windows)]
    if let Err(error) = windows::check_handle(&f) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    f.write_all(content)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(())
}

/// Keep the handle alive across the complete check-and-write operation.
pub fn try_backup_lock(root: &Path, name: &str) -> Result<File, KeymakerError> {
    let dir = root.join("backup-locks");
    ensure_private_dir(&dir, true)?;
    let path = dir.join(name);
    check_windows_profile_boundary(&path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let lock = opts.open(&path)?;
    if !lock.metadata()?.is_file() {
        return Err(KeymakerError::Refusal(
            "backup lock is not a regular file".into(),
        ));
    }
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(KeymakerError::Refusal(
            "another Keymaker process is working on this backup".into(),
        )),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

#[cfg(unix)]
fn libc_eloop() -> i32 {
    libc::ELOOP
}

#[cfg(not(unix))]
fn libc_eloop() -> i32 {
    -1
}

#[cfg(windows)]
fn check_windows_profile_boundary(path: &Path) -> Result<(), KeymakerError> {
    let profile = std::env::var("USERPROFILE")
        .map_err(|_| KeymakerError::Refusal("USERPROFILE is unset".into()))?;
    let profile_canon = fs::canonicalize(&profile).unwrap_or_else(|_| PathBuf::from(&profile));
    let mut probe = path.to_path_buf();
    while !probe.exists() {
        match probe.parent() {
            Some(parent) => probe = parent.to_path_buf(),
            None => break,
        }
    }
    let probe_canon = fs::canonicalize(&probe).unwrap_or(probe);
    let p_str = profile_canon.to_string_lossy().to_ascii_lowercase();
    let t_str = probe_canon.to_string_lossy().to_ascii_lowercase();
    let boundary_ok = t_str == p_str
        || t_str
            .strip_prefix(&p_str)
            .is_some_and(|rest| rest.starts_with('\\') || rest.starts_with('/'));
    if !boundary_ok {
        return Err(KeymakerError::Refusal(
            "Windows credential paths must stay inside the current user's profile".into(),
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn check_windows_profile_boundary(_path: &Path) -> Result<(), KeymakerError> {
    Ok(())
}

#[cfg(target_os = "macos")]
mod darwin_acl {
    use crate::error::KeymakerError;
    use std::ffi::{c_char, c_int, c_void, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    const ACL_TYPE_EXTENDED: c_int = 0x100;
    const ACL_FIRST_ENTRY: c_int = 0;
    const ACL_NEXT_ENTRY: c_int = -1;
    const ACL_EXTENDED_ALLOW: c_int = 1;
    const ACL_EXTENDED_DENY: c_int = 2;

    extern "C" {
        fn acl_get_file(path: *const c_char, kind: c_int) -> *mut c_void;
        fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
        fn acl_valid(acl: *mut c_void) -> c_int;
        fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry_p: *mut *mut c_void) -> c_int;
        fn acl_get_tag_type(entry: *mut c_void, tag_type_p: *mut c_int) -> c_int;
        fn acl_get_qualifier(entry: *mut c_void) -> *mut c_void;
        fn acl_get_permset_mask_np(entry: *mut c_void, mask_p: *mut u64) -> c_int;
        fn acl_free(obj: *mut c_void) -> c_int;
        fn mbr_uid_to_uuid(id: u32, uu: *mut u8) -> c_int;
    }

    fn audit_acl_ptr(acl: *mut c_void, private: bool) -> Result<(), KeymakerError> {
        if acl.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(KeymakerError::Refusal(format!(
                "macOS ACL inspection failed: {err}"
            )));
        }
        let mut root_uuid = [0u8; 16];
        let mut self_uuid = [0u8; 16];
        unsafe {
            if mbr_uid_to_uuid(0, root_uuid.as_mut_ptr()) != 0
                || mbr_uid_to_uuid(libc::geteuid(), self_uuid.as_mut_ptr()) != 0
            {
                acl_free(acl);
                return Err(KeymakerError::Refusal(
                    "macOS ACL owner UUID resolution failed".into(),
                ));
            }
            if acl_valid(acl) != 0 {
                acl_free(acl);
                return Err(KeymakerError::Refusal("macOS ACL validation failed".into()));
            }
            let mut denied_mask: u64 = (1 << 2)
                | (1 << 4)
                | (1 << 5)
                | (1 << 6)
                | (1 << 8)
                | (1 << 10)
                | (1 << 12)
                | (1 << 13);
            if private {
                denied_mask |= (1 << 1) | (1 << 3);
            }
            let mut entry: *mut c_void = std::ptr::null_mut();
            for idx in 0..129 {
                let next = if idx == 0 {
                    ACL_FIRST_ENTRY
                } else {
                    ACL_NEXT_ENTRY
                };
                if acl_get_entry(acl, next, &mut entry) != 0 {
                    break;
                }
                if idx == 128 {
                    acl_free(acl);
                    return Err(KeymakerError::Refusal(
                        "macOS ACL exceeds entry bound".into(),
                    ));
                }
                let mut tag: c_int = 0;
                if acl_get_tag_type(entry, &mut tag) != 0
                    || (tag != ACL_EXTENDED_ALLOW && tag != ACL_EXTENDED_DENY)
                {
                    acl_free(acl);
                    return Err(KeymakerError::Refusal(
                        "unknown macOS ACL entry type".into(),
                    ));
                }
                if tag == ACL_EXTENDED_DENY {
                    continue;
                }
                let qual = acl_get_qualifier(entry);
                if qual.is_null() {
                    acl_free(acl);
                    return Err(KeymakerError::Refusal(
                        "macOS ACL principal unavailable".into(),
                    ));
                }
                let slice = std::slice::from_raw_parts(qual as *const u8, 16);
                let owner = slice == root_uuid || slice == self_uuid;
                acl_free(qual);
                let mut mask: u64 = 0;
                if acl_get_permset_mask_np(entry, &mut mask) != 0 {
                    acl_free(acl);
                    return Err(KeymakerError::Refusal(
                        "macOS ACL permset unavailable".into(),
                    ));
                }
                if !owner && (mask & denied_mask) != 0 {
                    acl_free(acl);
                    return Err(KeymakerError::Refusal(
                        "macOS credential path ACL grants foreign access; preserve and review"
                            .into(),
                    ));
                }
            }
            acl_free(acl);
        }
        Ok(())
    }

    pub fn check_path(path: &Path, private: bool) -> Result<(), KeymakerError> {
        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| KeymakerError::Refusal("invalid path bytes".into()))?;
        let acl = unsafe { acl_get_file(cpath.as_ptr(), ACL_TYPE_EXTENDED) };
        audit_acl_ptr(acl, private)
    }

    pub fn check_fd(fd: c_int, private: bool) -> Result<(), KeymakerError> {
        let acl = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
        audit_acl_ptr(acl, private)
    }
}

#[cfg(target_os = "macos")]
fn check_darwin_acl_path(path: &Path, private: bool) -> Result<(), KeymakerError> {
    darwin_acl::check_path(path, private)
}

#[cfg(target_os = "macos")]
fn check_darwin_acl_fd(fd: std::os::unix::io::RawFd, private: bool) -> Result<(), KeymakerError> {
    darwin_acl::check_fd(fd, private)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn check_darwin_acl_path(_path: &Path, _private: bool) -> Result<(), KeymakerError> {
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn check_darwin_acl_fd(_fd: std::os::unix::io::RawFd, _private: bool) -> Result<(), KeymakerError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn backup_lock_serializes_local_writers() {
        let tmp = tempfile::tempdir().unwrap();
        let first = try_backup_lock(tmp.path(), "fixture").unwrap();
        assert!(try_backup_lock(tmp.path(), "fixture").is_err());
        drop(first);
        assert!(try_backup_lock(tmp.path(), "fixture").is_ok());
    }

    #[test]
    fn atomic_private_file_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("km-rt");
        ensure_private_dir(&dir, true).unwrap();
        let f = dir.join("token.txt");
        write_private_file_atomic(&f, b"hello-secret").unwrap();
        assert_eq!(read_private_file(&f).unwrap(), b"hello-secret");
    }

    #[cfg(windows)]
    #[test]
    fn windows_storage_checks_replacement_and_rejects_broad_acl() {
        let tmp = tempfile::tempdir().unwrap();
        let token = tmp.path().join("token");
        write_private_file_atomic(&token, b"old").unwrap();
        write_private_file_atomic(&token, b"new").unwrap();
        assert_eq!(read_private_file(&token).unwrap(), b"new");

        let status = std::process::Command::new("icacls.exe")
            .arg(&token)
            .args(["/grant", "*S-1-1-0:(R)"])
            .status()
            .unwrap();
        assert!(status.success());
        assert!(read_private_file(&token).is_err());
        assert!(write_private_file_atomic(&token, b"another").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_storage_rejects_directory_reparse_points() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        let link = tmp.path().join("link");
        ensure_private_dir(&real, true).unwrap();
        let status = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "New-Item -ItemType Junction -Path $env:KEYMAKER_TEST_LINK -Target $env:KEYMAKER_TEST_REAL -ErrorAction Stop | Out-Null"])
            .env("KEYMAKER_TEST_LINK", &link)
            .env("KEYMAKER_TEST_REAL", &real)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(ensure_private_dir(&link, false).is_err());
        fs::remove_dir(link).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_and_world_readable_files() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("km");
        ensure_private_dir(&dir, true).unwrap();
        let f = dir.join("secret.txt");
        write_private_file_atomic(&f, b"ok").unwrap();
        assert_eq!(read_private_file(&f).unwrap(), b"ok");

        let link = dir.join("link.txt");
        symlink(&f, &link).unwrap();
        assert!(read_private_file(&link).is_err());

        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private_file(&f).is_err());
    }
}
