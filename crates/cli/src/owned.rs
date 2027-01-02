//! Tells whether only the user can change a file.
//!
//! A setting that makes a check looser counts only from such a file. A
//! repository, another user or a setting that moves the home folder could
//! otherwise turn the checks off.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const STICKY: u32 = 0o1000;
const SHARED: u32 = 0o022;

pub fn user() -> u32 {
    // SAFETY: the call has no conditions.
    unsafe { libc::geteuid() }
}

/// Where the links of `file` lead, if only the user can change what is there,
/// or why not.
pub fn check(file: &Path) -> Result<PathBuf, String> {
    let real = file
        .canonicalize()
        .map_err(|e| format!("it cannot be read: {e}"))?;
    let folder = real.parent().unwrap_or(&real);
    if folder.ancestors().any(|above| {
        let git = above.join(".git");
        git.exists() || git.is_symlink()
    }) {
        return Err("it is inside a Git repository".to_owned());
    }
    belongs_to(user(), &real, folder)?;
    Ok(real)
}

/// Whether `owner` alone can change a file that stands in this very folder, with
/// no link in place of either. The administrator of the computer has the owner
/// 0.
pub fn check_in_place(file: &Path, owner: u32) -> Result<(), String> {
    let folder = file.parent().unwrap_or(file);
    for path in [folder, file] {
        let meta = fs::symlink_metadata(path);
        let meta = meta.map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
        if meta.is_symlink() {
            return Err(format!("{} is a link", path.display()));
        }
    }
    let real = file
        .canonicalize()
        .map_err(|e| format!("it cannot be read: {e}"))?;
    belongs_to(owner, &real, real.parent().unwrap_or(&real))
}

// Whether a file and its folder belong to `owner`, and nobody but the
// administrator can change what is above them.
fn belongs_to(owner: u32, real: &Path, folder: &Path) -> Result<(), String> {
    for path in real.ancestors() {
        let failed = |e| format!("{} cannot be read: {e}", path.display());
        let meta = fs::metadata(path).map_err(failed)?;
        let own = path == real || path == folder;
        if path == real && !meta.is_file() {
            return Err("it is not a file".to_owned());
        }
        let shown = path.display();
        if meta.uid() != owner && (own || meta.uid() != 0) {
            return Err(format!("{shown} belongs to another user"));
        }
        let is_shared = meta.mode() & SHARED != 0 && (own || meta.mode() & STICKY == 0);
        if is_shared || lets_others_in(path) {
            return Err(format!("other users can change {shown}"));
        }
    }
    Ok(())
}

/// Whether an access control list may let somebody else in.
#[cfg(target_os = "macos")]
fn lets_others_in(path: &Path) -> bool {
    use std::ffi::{c_char, c_int, c_void};
    use std::ptr::null_mut;

    const EXTENDED: c_int = 0x100;
    const FIRST: c_int = 0;
    const NEXT: c_int = -1;
    const DENY: c_int = 2;

    unsafe extern "C" {
        fn acl_get_file(path: *const c_char, kind: c_int) -> *mut c_void;
        fn acl_get_entry(acl: *mut c_void, which: c_int, entry: *mut *mut c_void) -> c_int;
        fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
        fn acl_free(acl: *mut c_void) -> c_int;
    }

    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return true;
    };
    // SAFETY: `path` ends with a NUL, and `acl` is what `acl_get_file` made
    // until `acl_free`. Every entry belongs to it.
    unsafe {
        let acl = acl_get_file(path.as_ptr(), EXTENDED);
        // The usual answer: there is no list.
        if acl.is_null() {
            return std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT);
        }
        let mut which = FIRST;
        let mut entry = null_mut();
        let mut lets_in = false;
        while acl_get_entry(acl, which, &mut entry) == 0 {
            let mut tag = 0;
            lets_in |= acl_get_tag_type(entry, &mut tag) != 0 || tag != DENY;
            which = NEXT;
        }
        acl_free(acl);
        lets_in
    }
}

/// Whether an access control list may let somebody else in.
#[cfg(not(target_os = "macos"))]
fn lets_others_in(path: &Path) -> bool {
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return true;
    };
    let name = c"system.posix_acl_access";
    // SAFETY: both names end with a NUL, and a size of 0 asks for the length
    // alone.
    let length = unsafe { libc::getxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
    let error = std::io::Error::last_os_error().raw_os_error();
    length >= 0 || !matches!(error, Some(libc::ENODATA | libc::ENOTSUP))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::tests::Folder;

    #[test]
    fn a_file_counts_only_where_nobody_else_can_change_it() {
        let folder = Folder::new("owned");
        let file = folder.path().join("a/settings");
        let set = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        fs::create_dir(folder.path().join("a")).unwrap();
        fs::write(&file, "").unwrap();
        assert_eq!(check(&file), Ok(file.clone()));

        let link = folder.path().join("link");
        symlink(&file, &link).unwrap();
        assert_eq!(check(&link), Ok(file.clone()));

        set(&file, 0o620);
        assert!(check(&file).unwrap_err().contains("other users"));
        set(&file, 0o600);
        set(file.parent().unwrap(), 0o1777);
        assert!(check(&file).unwrap_err().contains("other users"));
        set(file.parent().unwrap(), 0o700);
        // A sticky folder above lets nobody replace what is in it.
        set(folder.path(), 0o1777);
        assert!(check(&file).is_ok());
        set(folder.path(), 0o777);
        assert!(check(&file).unwrap_err().contains("other users"));
        set(folder.path(), 0o700);

        fs::create_dir(folder.path().join(".git")).unwrap();
        assert!(check(&file).unwrap_err().contains("repository"));
        assert!(check(&folder.path().join("none")).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_access_control_list_counts_as_others() {
        let folder = Folder::new("owned-acl");
        let file = folder.path().join("settings");
        fs::write(&file, "").unwrap();
        let give = |rule| {
            let chmod = std::process::Command::new("/bin/chmod");
            { chmod }.args(["+a", rule]).arg(&file).status().unwrap()
        };
        assert!(give("everyone deny delete").success());
        assert!(check(&file).is_ok());
        assert!(give("everyone allow write").success());
        assert!(check(&file).unwrap_err().contains("other users"));
    }
}
