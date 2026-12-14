use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

use crate::deny::{check_deny_list, contains_appsettings_secrets};

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("invalid sandbox root {path}: {reason}")]
    InvalidRoot { path: String, reason: String },

    #[error("rejected unsafe path '{path}': {reason}")]
    UnsafePath { path: String, reason: String },

    #[error("path '{path}' is outside allowed root")]
    OutsideRoot { path: String },

    #[error("reparse point (symlink or junction) blocked at '{path}'")]
    ReparsePointBlocked { path: String },

    #[error("access permanently denied by hard deny-list ({rule}): {message}")]
    HardDenied { rule: &'static str, message: String },

    #[error("os error opening '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug)]
pub struct ValidatedOpenFile {
    pub file: File,
    pub final_path: PathBuf,
    pub display_path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathZone {
    GitHubRoot,
    NexiiWorkdir,
    OutsideRoot,
}

/// TOCTOU-safe, handle-verified Windows filesystem sandbox.
#[derive(Debug, Clone)]
pub struct PathSandbox {
    github_root: PathBuf,
    workdir: PathBuf,
    brain_state_dir: PathBuf,
}

impl PathSandbox {
    pub fn new(
        github_root: impl AsRef<Path>,
        workdir: impl AsRef<Path>,
        brain_state_dir: impl AsRef<Path>,
    ) -> Result<Self, SandboxError> {
        std::fs::create_dir_all(workdir.as_ref()).map_err(|e| SandboxError::InvalidRoot {
            path: workdir.as_ref().display().to_string(),
            reason: e.to_string(),
        })?;
        std::fs::create_dir_all(brain_state_dir.as_ref()).map_err(|e| {
            SandboxError::InvalidRoot {
                path: brain_state_dir.as_ref().display().to_string(),
                reason: e.to_string(),
            }
        })?;

        let github_root = canonical_dos_path(github_root.as_ref())?;
        let workdir = canonical_dos_path(workdir.as_ref())?;
        let brain_state_dir = canonical_dos_path(brain_state_dir.as_ref())?;

        Ok(Self {
            github_root,
            workdir,
            brain_state_dir,
        })
    }

    pub fn github_root(&self) -> &Path {
        &self.github_root
    }

    pub fn workdir(&self) -> &Path {
        &self.workdir
    }

    pub fn brain_state_dir(&self) -> &Path {
        &self.brain_state_dir
    }

    /// Validates raw model-supplied path syntax before any OS lookup and classifies zone.
    pub fn classify_input(&self, raw_input: &str) -> Result<(PathZone, PathBuf), SandboxError> {
        validate_model_path_syntax(raw_input)?;
        let candidate = Path::new(raw_input);
        let abs = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            self.github_root.join(candidate)
        };
        let normalized = expand_long_prefix_no_follow(&normalize_lexical(&abs));

        if let Some(reason) =
            check_deny_list(&normalized, &self.brain_state_dir, Some(&self.workdir))
        {
            return Err(SandboxError::HardDenied {
                rule: reason.rule,
                message: reason.message,
            });
        }

        if path_starts_with_ci(&normalized, &self.workdir) {
            Ok((PathZone::NexiiWorkdir, normalized))
        } else if path_starts_with_ci(&normalized, &self.github_root) {
            Ok((PathZone::GitHubRoot, normalized))
        } else {
            Ok((PathZone::OutsideRoot, normalized))
        }
    }

    /// Opens an existing file for reading strictly inside `github_root`,
    /// rejecting any reparse points along the path and validating the handle's final path.
    pub fn open_read_in_github(&self, raw_input: &str) -> Result<ValidatedOpenFile, SandboxError> {
        let (zone, normalized) = self.classify_input(raw_input)?;
        if zone == PathZone::OutsideRoot {
            return Err(SandboxError::OutsideRoot {
                path: normalized.display().to_string(),
            });
        }
        self.open_read_verified_under(&normalized, &self.github_root)
    }

    /// Opens an existing file for reading after explicit UI approval for an out-of-root path.
    /// Still enforces syntax checks, reparse-point safety, and the hard deny-list.
    pub fn open_read_approved_any(
        &self,
        raw_input: &str,
    ) -> Result<ValidatedOpenFile, SandboxError> {
        let (_, normalized) = self.classify_input(raw_input)?;
        let opened = open_existing_no_reparse(&normalized)?;
        let final_path = final_dos_path_from_file(&opened, &normalized)?;
        if let Some(reason) =
            check_deny_list(&final_path, &self.brain_state_dir, Some(&self.workdir))
        {
            return Err(SandboxError::HardDenied {
                rule: reason.rule,
                message: reason.message,
            });
        }
        check_appsettings_handle(&opened, &final_path)?;
        Ok(ValidatedOpenFile {
            file: opened,
            display_path: final_path.display().to_string(),
            final_path,
        })
    }

    /// Opens or creates a file for writing inside `NexiiWorkdir` (or another explicitly approved root).
    pub fn open_write_in_workdir(
        &self,
        raw_input: &str,
        create_new_only: bool,
    ) -> Result<ValidatedOpenFile, SandboxError> {
        validate_model_path_syntax(raw_input)?;
        let candidate = Path::new(raw_input);
        let abs = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            self.workdir.join(candidate)
        };
        let normalized = expand_long_prefix_no_follow(&normalize_lexical(&abs));
        if !path_starts_with_ci(&normalized, &self.workdir) {
            return Err(SandboxError::OutsideRoot {
                path: normalized.display().to_string(),
            });
        }
        self.open_write_verified_under(&normalized, &self.workdir, create_new_only)
    }

    /// Opens or creates a file for writing inside an approved target root (e.g. `github_root` after UI approval).
    pub fn open_write_approved(
        &self,
        raw_input: &str,
        create_new_only: bool,
    ) -> Result<ValidatedOpenFile, SandboxError> {
        let (_, normalized) = self.classify_input(raw_input)?;
        if let Some(reason) =
            check_deny_list(&normalized, &self.brain_state_dir, Some(&self.workdir))
        {
            return Err(SandboxError::HardDenied {
                rule: reason.rule,
                message: reason.message,
            });
        }
        let parent = normalized
            .parent()
            .ok_or_else(|| SandboxError::UnsafePath {
                path: normalized.display().to_string(),
                reason: "target has no parent directory".into(),
            })?;
        self.open_write_verified_under(&normalized, parent, create_new_only)
    }

    fn open_read_verified_under(
        &self,
        normalized: &Path,
        root: &Path,
    ) -> Result<ValidatedOpenFile, SandboxError> {
        verify_no_reparse_segments(root, normalized)?;
        let file = open_existing_no_reparse(normalized)?;
        let final_path = final_dos_path_from_file(&file, normalized)?;

        if !path_starts_with_ci(&final_path, root) {
            return Err(SandboxError::OutsideRoot {
                path: final_path.display().to_string(),
            });
        }
        if let Some(reason) =
            check_deny_list(&final_path, &self.brain_state_dir, Some(&self.workdir))
        {
            return Err(SandboxError::HardDenied {
                rule: reason.rule,
                message: reason.message,
            });
        }
        check_appsettings_handle(&file, &final_path)?;

        Ok(ValidatedOpenFile {
            file,
            display_path: final_path.display().to_string(),
            final_path,
        })
    }

    fn open_write_verified_under(
        &self,
        normalized: &Path,
        allowed_root: &Path,
        create_new_only: bool,
    ) -> Result<ValidatedOpenFile, SandboxError> {
        let parent = normalized
            .parent()
            .ok_or_else(|| SandboxError::UnsafePath {
                path: normalized.display().to_string(),
                reason: "missing parent directory".into(),
            })?;

        // Ensure no existing directory segment up to parent is a reparse point before creating subdirs.
        verify_existing_prefix_no_reparse(allowed_root, parent)?;
        if !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|source| SandboxError::Io {
                path: parent.display().to_string(),
                source,
            })?;
        }
        verify_no_reparse_segments(allowed_root, parent)?;
        let parent_dir = open_dir_no_reparse(parent)?;
        let final_parent = final_dos_path_from_file(&parent_dir, parent)?;
        if !path_starts_with_ci(&final_parent, allowed_root) {
            return Err(SandboxError::OutsideRoot {
                path: final_parent.display().to_string(),
            });
        }

        let file_name = normalized
            .file_name()
            .ok_or_else(|| SandboxError::UnsafePath {
                path: normalized.display().to_string(),
                reason: "missing file name".into(),
            })?;
        let target_via_verified_parent = final_parent.join(file_name);
        if let Some(reason) = check_deny_list(
            &target_via_verified_parent,
            &self.brain_state_dir,
            Some(&self.workdir),
        ) {
            return Err(SandboxError::HardDenied {
                rule: reason.rule,
                message: reason.message,
            });
        }

        let file = open_write_no_reparse(&target_via_verified_parent, create_new_only)?;
        let final_path = final_dos_path_from_file(&file, &target_via_verified_parent)?;
        if !path_starts_with_ci(&final_path, allowed_root) {
            return Err(SandboxError::OutsideRoot {
                path: final_path.display().to_string(),
            });
        }
        if let Some(reason) =
            check_deny_list(&final_path, &self.brain_state_dir, Some(&self.workdir))
        {
            return Err(SandboxError::HardDenied {
                rule: reason.rule,
                message: reason.message,
            });
        }

        Ok(ValidatedOpenFile {
            file,
            display_path: final_path.display().to_string(),
            final_path,
        })
    }
}

pub fn validate_model_path_syntax(raw: &str) -> Result<(), SandboxError> {
    if raw.trim().is_empty() {
        return Err(SandboxError::UnsafePath {
            path: raw.into(),
            reason: "empty path".into(),
        });
    }
    if raw.contains('\0') {
        return Err(SandboxError::UnsafePath {
            path: raw.into(),
            reason: "null byte in path".into(),
        });
    }
    if raw.starts_with(r"\\?\")
        || raw.starts_with(r"\\.\")
        || raw.starts_with(r"\\")
        || raw.starts_with("//")
    {
        return Err(SandboxError::UnsafePath {
            path: raw.into(),
            reason: "UNC or device namespace prefix rejected".into(),
        });
    }

    // Reject alternate data streams: any ':' other than the drive prefix `C:` at index 1.
    for (idx, ch) in raw.char_indices() {
        if ch == ':' {
            let is_drive_colon = idx == 1 && raw.as_bytes()[0].is_ascii_alphabetic();
            if !is_drive_colon {
                return Err(SandboxError::UnsafePath {
                    path: raw.into(),
                    reason: "alternate data stream or unexpected colon rejected".into(),
                });
            }
        }
    }

    for seg in raw.split(['\\', '/']) {
        if seg.is_empty() {
            continue;
        }
        if seg != "." && seg != ".." && (seg.ends_with(' ') || seg.ends_with('.')) {
            return Err(SandboxError::UnsafePath {
                path: raw.into(),
                reason: format!("trailing space or dot in segment '{seg}'"),
            });
        }
        let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        ) {
            return Err(SandboxError::UnsafePath {
                path: raw.into(),
                reason: format!("Windows reserved device name '{seg}' rejected"),
            });
        }
    }
    Ok(())
}

fn check_appsettings_handle(file: &File, final_path: &Path) -> Result<(), SandboxError> {
    let Some(name) = final_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(());
    };
    let lower = name.to_ascii_lowercase();
    if !(lower.starts_with("appsettings") && lower.ends_with(".json")) {
        return Ok(());
    }
    let mut cloned = file.try_clone().map_err(|source| SandboxError::Io {
        path: final_path.display().to_string(),
        source,
    })?;
    let mut buf = vec![0u8; 64 * 1024];
    let n = cloned.read(&mut buf).map_err(|source| SandboxError::Io {
        path: final_path.display().to_string(),
        source,
    })?;
    let _ = cloned.seek(SeekFrom::Start(0));
    let preview = String::from_utf8_lossy(&buf[..n]);
    if contains_appsettings_secrets(name, &preview) {
        return Err(SandboxError::HardDenied {
            rule: "appsettings_secrets",
            message: "appsettings*.json containing secret patterns is permanently denied".into(),
        });
    }
    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

pub fn path_starts_with_ci(candidate: &Path, root: &Path) -> bool {
    let c_comps: Vec<String> = candidate
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let r_comps: Vec<String> = root
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    c_comps.len() >= r_comps.len() && c_comps[..r_comps.len()] == r_comps[..]
}

fn strip_verbatim(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        PathBuf::from(raw)
    }
}

#[cfg(windows)]
fn expand_long_prefix_no_follow(path: &Path) -> PathBuf {
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;

    let mut probe = path;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !probe.exists() {
        if let Some(name) = probe.file_name() {
            tail.push(name.to_os_string());
        }
        match probe.parent() {
            Some(p) => probe = p,
            None => break,
        }
    }
    let wide = to_wide_null(probe);
    let mut out = vec![0u16; 1024];
    let len = unsafe { GetLongPathNameW(wide.as_ptr(), out.as_mut_ptr(), out.len() as u32) };
    let mut base = if len > 0 {
        let len = if (len as usize) >= out.len() {
            out.resize(len as usize + 1, 0);
            unsafe { GetLongPathNameW(wide.as_ptr(), out.as_mut_ptr(), out.len() as u32) }
        } else {
            len
        };
        PathBuf::from(String::from_utf16_lossy(&out[..len as usize]))
    } else {
        probe.to_path_buf()
    };
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    base
}

#[cfg(not(windows))]
fn expand_long_prefix_no_follow(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[cfg(windows)]
fn to_wide_null(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn canonical_dos_path(p: &Path) -> Result<PathBuf, SandboxError> {
    let f = open_dir_or_file_for_query(p)?;
    final_dos_path_from_file(&f, p)
}

#[cfg(windows)]
fn open_dir_or_file_for_query(p: &Path) -> Result<File, SandboxError> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide = to_wide_null(p);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(SandboxError::Io {
            path: p.display().to_string(),
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(unsafe { File::from_raw_handle(handle as _) })
}

#[cfg(windows)]
fn assert_handle_not_reparse(file: &File, path: &Path) -> Result<(), SandboxError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
    if ok == 0 {
        return Err(SandboxError::Io {
            path: path.display().to_string(),
            source: std::io::Error::last_os_error(),
        });
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(SandboxError::ReparsePointBlocked {
            path: path.display().to_string(),
        });
    }
    Ok(())
}

#[cfg(windows)]
fn final_dos_path_from_file(file: &File, path: &Path) -> Result<PathBuf, SandboxError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, VOLUME_NAME_DOS};

    let mut buf = vec![0u16; 1024];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle() as _,
            buf.as_mut_ptr(),
            buf.len() as u32,
            VOLUME_NAME_DOS,
        )
    };
    if len == 0 {
        return Err(SandboxError::Io {
            path: path.display().to_string(),
            source: std::io::Error::last_os_error(),
        });
    }
    let len = if (len as usize) >= buf.len() {
        buf.resize(len as usize + 1, 0);
        unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle() as _,
                buf.as_mut_ptr(),
                buf.len() as u32,
                VOLUME_NAME_DOS,
            )
        }
    } else {
        len
    };
    let s = String::from_utf16_lossy(&buf[..len as usize]);
    Ok(strip_verbatim(&s))
}

#[cfg(windows)]
fn open_dir_no_reparse(p: &Path) -> Result<File, SandboxError> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide = to_wide_null(p);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(SandboxError::Io {
            path: p.display().to_string(),
            source: std::io::Error::last_os_error(),
        });
    }
    let file = unsafe { File::from_raw_handle(handle as _) };
    assert_handle_not_reparse(&file, p)?;
    Ok(file)
}

#[cfg(windows)]
fn open_existing_no_reparse(p: &Path) -> Result<File, SandboxError> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide = to_wide_null(p);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(SandboxError::Io {
            path: p.display().to_string(),
            source: std::io::Error::last_os_error(),
        });
    }
    let file = unsafe { File::from_raw_handle(handle as _) };
    assert_handle_not_reparse(&file, p)?;
    Ok(file)
}

#[cfg(windows)]
fn open_write_no_reparse(p: &Path, create_new_only: bool) -> Result<File, SandboxError> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, OPEN_ALWAYS,
    };

    let disposition = if create_new_only {
        CREATE_NEW
    } else {
        OPEN_ALWAYS
    };
    let wide = to_wide_null(p);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ,
            std::ptr::null(),
            disposition,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(SandboxError::Io {
            path: p.display().to_string(),
            source: std::io::Error::last_os_error(),
        });
    }
    let file = unsafe { File::from_raw_handle(handle as _) };
    assert_handle_not_reparse(&file, p)?;
    Ok(file)
}

fn verify_no_reparse_segments(root: &Path, target: &Path) -> Result<(), SandboxError> {
    let rel = strip_prefix_ci(target, root).ok_or_else(|| SandboxError::OutsideRoot {
        path: target.display().to_string(),
    })?;
    let mut cur = root.to_path_buf();
    let _ = open_dir_no_reparse(&cur)?;
    let mut parts = rel.components().peekable();
    while let Some(part) = parts.next() {
        cur.push(part.as_os_str());
        if parts.peek().is_some() {
            let _ = open_dir_no_reparse(&cur)?;
        }
    }
    Ok(())
}

fn verify_existing_prefix_no_reparse(root: &Path, target_dir: &Path) -> Result<(), SandboxError> {
    let rel = strip_prefix_ci(target_dir, root).ok_or_else(|| SandboxError::OutsideRoot {
        path: target_dir.display().to_string(),
    })?;
    let mut cur = root.to_path_buf();
    let _ = open_dir_no_reparse(&cur)?;
    for part in rel.components() {
        cur.push(part.as_os_str());
        if cur.exists() {
            let _ = open_dir_no_reparse(&cur)?;
        } else {
            break;
        }
    }
    Ok(())
}

fn strip_prefix_ci(target: &Path, root: &Path) -> Option<PathBuf> {
    if !path_starts_with_ci(target, root) {
        return None;
    }
    let r_len = root.components().count();
    let mut out = PathBuf::new();
    for comp in target.components().skip(r_len) {
        out.push(comp.as_os_str());
    }
    Some(out)
}

#[cfg(not(windows))]
fn canonical_dos_path(p: &Path) -> Result<PathBuf, SandboxError> {
    std::fs::canonicalize(p).map_err(|source| SandboxError::Io {
        path: p.display().to_string(),
        source,
    })
}

#[cfg(not(windows))]
fn open_dir_no_reparse(p: &Path) -> Result<File, SandboxError> {
    let meta = std::fs::symlink_metadata(p).map_err(|source| SandboxError::Io {
        path: p.display().to_string(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(SandboxError::ReparsePointBlocked {
            path: p.display().to_string(),
        });
    }
    File::open(p).map_err(|source| SandboxError::Io {
        path: p.display().to_string(),
        source,
    })
}

#[cfg(not(windows))]
fn open_existing_no_reparse(p: &Path) -> Result<File, SandboxError> {
    let meta = std::fs::symlink_metadata(p).map_err(|source| SandboxError::Io {
        path: p.display().to_string(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(SandboxError::ReparsePointBlocked {
            path: p.display().to_string(),
        });
    }
    File::open(p).map_err(|source| SandboxError::Io {
        path: p.display().to_string(),
        source,
    })
}

#[cfg(not(windows))]
fn open_write_no_reparse(p: &Path, create_new_only: bool) -> Result<File, SandboxError> {
    if let Ok(meta) = std::fs::symlink_metadata(p) {
        if meta.file_type().is_symlink() {
            return Err(SandboxError::ReparsePointBlocked {
                path: p.display().to_string(),
            });
        }
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .create_new(create_new_only)
        .open(p)
        .map_err(|source| SandboxError::Io {
            path: p.display().to_string(),
            source,
        })
}

#[cfg(not(windows))]
fn final_dos_path_from_file(_file: &File, p: &Path) -> Result<PathBuf, SandboxError> {
    std::fs::canonicalize(p).map_err(|source| SandboxError::Io {
        path: p.display().to_string(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn enforces_syntax_boundaries_spaces_and_denylist() {
        let tmp = TempDir::new().unwrap();
        let github_root = tmp.path().join("TestUser").join("Documents").join("GitHub");
        let workdir = tmp
            .path()
            .join("LocalAppData")
            .join("nexii")
            .join("workdir");
        let state_dir = tmp.path().join("LocalAppData").join("nexii");
        let repo = github_root.join("NexInvo");
        let outside = tmp.path().join("Desktop");

        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let readme = repo.join("README.md");
        std::fs::write(&readme, "NexInvo docs").unwrap();
        std::fs::write(repo.join(".env"), "SECRET=123").unwrap();
        std::fs::write(
            repo.join("appsettings.Production.json"),
            r#"{"ConnectionStrings":{"Main":"Password=xyz"}}"#,
        )
        .unwrap();
        std::fs::write(outside.join("tax.txt"), "private").unwrap();

        let sb = PathSandbox::new(&github_root, &workdir, &state_dir).unwrap();

        // Allowed read inside repo with space in parent path
        let mut opened = sb.open_read_in_github(readme.to_str().unwrap()).unwrap();
        let mut s = String::new();
        opened.file.read_to_string(&mut s).unwrap();
        assert_eq!(s, "NexInvo docs");

        // Allowed write inside workdir
        let note_path = workdir.join("notes").join("standup.md");
        let mut w = sb
            .open_write_in_workdir(note_path.to_str().unwrap(), false)
            .unwrap();
        writeln!(w.file, "# Standup").unwrap();

        // Reject ADS, device names, UNC, verbatim prefix, trailing dot/space
        assert!(matches!(
            validate_model_path_syntax(r"C:\Users\TestUser\Documents\GitHub\NexInvo\a.txt:stream"),
            Err(SandboxError::UnsafePath { .. })
        ));
        assert!(matches!(
            validate_model_path_syntax(r"NexInvo\NUL.txt"),
            Err(SandboxError::UnsafePath { .. })
        ));
        assert!(matches!(
            validate_model_path_syntax(r"\\?\C:\Users\test"),
            Err(SandboxError::UnsafePath { .. })
        ));
        assert!(matches!(
            validate_model_path_syntax(r"\\evil\share\file.txt"),
            Err(SandboxError::UnsafePath { .. })
        ));
        assert!(matches!(
            validate_model_path_syntax(r"NexInvo\badname "),
            Err(SandboxError::UnsafePath { .. })
        ));

        // Traversal out of root -> OutsideRoot
        let esc = format!(r"{}\..\..\Desktop\tax.txt", repo.display());
        assert!(matches!(
            sb.open_read_in_github(&esc),
            Err(SandboxError::OutsideRoot { .. })
        ));

        // Hard deny-list hits
        assert!(matches!(
            sb.open_read_in_github(repo.join(".env").to_str().unwrap()),
            Err(SandboxError::HardDenied { .. })
        ));
        assert!(matches!(
            sb.open_read_in_github(repo.join("appsettings.Production.json").to_str().unwrap()),
            Err(SandboxError::HardDenied { .. })
        ));
    }

    #[cfg(windows)]
    #[test]
    fn blocks_ntfs_junction_escape() {
        let tmp = TempDir::new().unwrap();
        let github_root = tmp.path().join("GitHub");
        let workdir = tmp.path().join("State").join("workdir");
        let state_dir = tmp.path().join("State");
        let repo = github_root.join("NexInvo");
        let outside = tmp.path().join("OutsideSecret");

        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), "top secret").unwrap();

        let junction = repo.join("evil_junction");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&outside)
            .output()
            .unwrap();
        assert!(status.status.success(), "mklink /J failed: {:?}", status);

        let sb = PathSandbox::new(&github_root, &workdir, &state_dir).unwrap();
        let attempt = junction.join("secret.txt");
        let err = sb
            .open_read_in_github(attempt.to_str().unwrap())
            .unwrap_err();
        assert!(
            matches!(err, SandboxError::ReparsePointBlocked { .. }),
            "expected ReparsePointBlocked, got {err:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn expands_8_3_short_names_before_classification() {
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

        let tmp = TempDir::new().unwrap();
        let github_root = tmp.path().join("User With Space").join("GitHub");
        let workdir = tmp.path().join("State").join("workdir");
        let state_dir = tmp.path().join("State");
        let repo = github_root.join("NexInvo");
        std::fs::create_dir_all(&repo).unwrap();
        let readme = repo.join("README.md");
        std::fs::write(&readme, "short path test").unwrap();

        let wide = to_wide_null(&readme);
        let mut short_buf = vec![0u16; 1024];
        let len = unsafe {
            GetShortPathNameW(
                wide.as_ptr(),
                short_buf.as_mut_ptr(),
                short_buf.len() as u32,
            )
        };
        assert!(len > 0);
        let short_str = String::from_utf16_lossy(&short_buf[..len as usize]);

        let sb = PathSandbox::new(&github_root, &workdir, &state_dir).unwrap();
        let mut opened = sb.open_read_in_github(&short_str).unwrap();
        let mut content = String::new();
        opened.file.read_to_string(&mut content).unwrap();
        assert_eq!(content, "short path test");
    }
}
