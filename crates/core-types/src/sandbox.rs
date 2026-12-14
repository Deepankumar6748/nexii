use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessOperation {
    Read,
    Write,
    Shell,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum AccessDecision {
    Allow {
        canonical_path: PathBuf,
    },
    RequireApproval {
        canonical_path: PathBuf,
        display_path: String,
        operation: AccessOperation,
        reason: String,
    },
}

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox root does not exist or cannot be canonicalized: {0}")]
    InvalidRoot(String),
    #[error("failed to resolve path {path}: {source}")]
    ResolveFailed {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Canonicalizes target paths (including symlinks/junctions) and enforces the
/// strict `Documents\GitHub` security boundary.
#[derive(Debug, Clone)]
pub struct PathSandbox {
    github_root: PathBuf,
    writable_data_dir: PathBuf,
}

impl PathSandbox {
    pub fn new(
        github_root: impl AsRef<Path>,
        writable_data_dir: impl AsRef<Path>,
    ) -> Result<Self, SandboxError> {
        let canonical_github = std::fs::canonicalize(github_root.as_ref()).map_err(|e| {
            SandboxError::InvalidRoot(format!("{}: {e}", github_root.as_ref().display()))
        })?;
        std::fs::create_dir_all(writable_data_dir.as_ref()).map_err(|e| {
            SandboxError::InvalidRoot(format!("{}: {e}", writable_data_dir.as_ref().display()))
        })?;
        let canonical_data = std::fs::canonicalize(writable_data_dir.as_ref()).map_err(|e| {
            SandboxError::InvalidRoot(format!("{}: {e}", writable_data_dir.as_ref().display()))
        })?;
        Ok(Self {
            github_root: canonical_github,
            writable_data_dir: canonical_data,
        })
    }

    pub fn github_root(&self) -> &Path {
        &self.github_root
    }

    pub fn writable_data_dir(&self) -> &Path {
        &self.writable_data_dir
    }

    /// Reads are free anywhere inside `github_root`; outside requires approval.
    pub fn authorize_read(&self, target: impl AsRef<Path>) -> Result<AccessDecision, SandboxError> {
        let resolved = self.resolve_safely(target.as_ref())?;
        if resolved.starts_with(&self.github_root) {
            Ok(AccessDecision::Allow {
                canonical_path: resolved,
            })
        } else {
            Ok(AccessDecision::RequireApproval {
                display_path: strip_verbatim_prefix(&resolved),
                canonical_path: resolved,
                operation: AccessOperation::Read,
                reason: "Path is outside Documents\\GitHub sandbox".to_string(),
            })
        }
    }

    /// Writes are free inside `writable_data_dir`; modifying other GitHub repos
    /// or paths outside `github_root` requires explicit user approval.
    pub fn authorize_write(&self, target: impl AsRef<Path>) -> Result<AccessDecision, SandboxError> {
        let resolved = self.resolve_safely(target.as_ref())?;
        if resolved.starts_with(&self.writable_data_dir) {
            Ok(AccessDecision::Allow {
                canonical_path: resolved,
            })
        } else if resolved.starts_with(&self.github_root) {
            Ok(AccessDecision::RequireApproval {
                display_path: strip_verbatim_prefix(&resolved),
                canonical_path: resolved,
                operation: AccessOperation::Write,
                reason: "Modifying files in another GitHub repository requires permission"
                    .to_string(),
            })
        } else {
            Ok(AccessDecision::RequireApproval {
                display_path: strip_verbatim_prefix(&resolved),
                canonical_path: resolved,
                operation: AccessOperation::Write,
                reason: "Write target is outside Documents\\GitHub sandbox".to_string(),
            })
        }
    }

    /// Shell commands always require user permission unless handled by built-in tools.
    pub fn authorize_shell(&self, command: &str) -> AccessDecision {
        AccessDecision::RequireApproval {
            canonical_path: self.github_root.clone(),
            display_path: command.to_string(),
            operation: AccessOperation::Shell,
            reason: "Executing shell commands requires explicit user approval".to_string(),
        }
    }

    /// Resolves symlinks/junctions for the deepest existing ancestor and folds
    /// any non-existent trailing path safely (collapsing `..` strictly against
    /// the lexical buffer BEFORE checking the canonical ancestor boundary).
    fn resolve_safely(&self, target: &Path) -> Result<PathBuf, SandboxError> {
        let abs = if target.is_absolute() {
            target.to_path_buf()
        } else {
            self.github_root.join(target)
        };

        let lexically_clean = normalize_lexical(&abs);

        let mut probe = lexically_clean.as_path();
        let mut uncreated_tail: Vec<std::ffi::OsString> = Vec::new();
        while !probe.exists() {
            if let Some(name) = probe.file_name() {
                uncreated_tail.push(name.to_os_string());
            }
            match probe.parent() {
                Some(parent) => probe = parent,
                None => break,
            }
        }

        let mut canonical = std::fs::canonicalize(probe).map_err(|source| {
            SandboxError::ResolveFailed {
                path: abs.display().to_string(),
                source,
            }
        })?;

        for segment in uncreated_tail.into_iter().rev() {
            canonical.push(segment);
        }
        Ok(canonical)
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // Only pop normal components; never pop root/prefix.
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

pub fn strip_verbatim_prefix(path: &Path) -> String {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn enforces_github_read_and_data_write_boundaries() {
        let outer = TempDir::new().unwrap();
        let github_root = outer.path().join("GitHub");
        let nexii_data = github_root.join("nexii").join("data");
        let other_repo = github_root.join("NexInvo");
        let outside = outer.path().join("Desktop");

        std::fs::create_dir_all(&nexii_data).unwrap();
        std::fs::create_dir_all(&other_repo).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let repo_file = other_repo.join("README.md");
        std::fs::write(&repo_file, "hello").unwrap();
        let outside_file = outside.join("secret.txt");
        std::fs::write(&outside_file, "top secret").unwrap();

        let sandbox = PathSandbox::new(&github_root, &nexii_data).unwrap();

        // Read inside GitHub repo -> Allow
        assert!(matches!(
            sandbox.authorize_read(&repo_file).unwrap(),
            AccessDecision::Allow { .. }
        ));

        // Write inside nexii/data (even non-existent file) -> Allow
        assert!(matches!(
            sandbox.authorize_write(nexii_data.join("state/nexii.db")).unwrap(),
            AccessDecision::Allow { .. }
        ));

        // Write inside another repo in GitHub -> RequireApproval
        assert!(matches!(
            sandbox.authorize_write(other_repo.join("README.md")).unwrap(),
            AccessDecision::RequireApproval {
                operation: AccessOperation::Write,
                ..
            }
        ));

        // Read outside GitHub -> RequireApproval
        assert!(matches!(
            sandbox.authorize_read(&outside_file).unwrap(),
            AccessDecision::RequireApproval {
                operation: AccessOperation::Read,
                ..
            }
        ));

        // Traversal attempt out of GitHub -> RequireApproval
        let traversal = nexii_data.join("..").join("..").join("..").join("Desktop").join("secret.txt");
        assert!(matches!(
            sandbox.authorize_read(traversal).unwrap(),
            AccessDecision::RequireApproval {
                operation: AccessOperation::Read,
                ..
            }
        ));
    }
}
