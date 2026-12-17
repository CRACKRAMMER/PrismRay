// SPDX-License-Identifier: MPL-2.0

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use rand::RngCore;

/// Atomically writes `data` to `path` with mode 0600 (Unix) via temp file + sync + rename,
/// creating parent directories with mode 0700 and refusing to overwrite symlinks.
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to write through symlink: {}", path.display()),
            ));
        }
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(dir)?;

    let mut suffix = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut suffix);
    let base_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp_path = dir.join(format!(".{base_name}.tmp.{}", hex::encode(suffix)));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Ensures `dir` exists with mode 0700 on Unix, without ever mutating permissions on
/// shared/system/sticky directories such as `/tmp`, `/var/tmp`, `/run`, or `/`.
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    if dir.as_os_str().is_empty() || dir == Path::new(".") {
        return Ok(());
    }
    let existed = dir.exists();
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let is_shared_dir = |p: &Path| -> bool {
            let tmp = std::env::temp_dir();
            if p == Path::new("/")
                || p == Path::new("/tmp")
                || p == Path::new("/var/tmp")
                || p == Path::new("/run")
                || p == tmp
            {
                return true;
            }
            if let Ok(canon) = fs::canonicalize(p) {
                let tmp_canon = fs::canonicalize(&tmp).unwrap_or(tmp);
                if canon == Path::new("/")
                    || canon == Path::new("/tmp")
                    || canon == Path::new("/var/tmp")
                    || canon == Path::new("/run")
                    || canon == tmp_canon
                {
                    return true;
                }
            }
            false
        };
        if !is_shared_dir(dir) {
            if let Ok(meta) = fs::symlink_metadata(dir) {
                let mode = meta.permissions().mode();
                let my_uid = unsafe { libc::geteuid() };
                // Never strip sticky bits or alter directories not owned by us.
                if !meta.file_type().is_symlink()
                    && meta.uid() == my_uid
                    && (!existed || (mode & 0o1000) == 0)
                {
                    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = existed;
    }
    Ok(())
}

/// Sets mode 0600 on an existing file (no-op on non-Unix).
pub fn chmod_private(path: &Path) -> std::io::Result<()> {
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

/// Sets mode 0755 on an executable file (no-op on non-Unix).
pub fn chmod_executable(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_never_chmods_shared_or_sticky_dirs() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir();
        let before = fs::symlink_metadata(&tmp).unwrap().permissions().mode() & 0o7777;
        ensure_private_dir(&tmp).unwrap();
        let after = fs::symlink_metadata(&tmp).unwrap().permissions().mode() & 0o7777;
        assert_eq!(before, after, "shared temp dir permissions must not change");

        let scratch = tempfile::TempDir::new().unwrap();
        let private_sub = scratch.path().join("private-sub");
        ensure_private_dir(&private_sub).unwrap();
        let sub_mode = fs::symlink_metadata(&private_sub)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sub_mode, 0o700);
    }
}
