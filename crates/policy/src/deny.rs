use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyReason {
    pub rule: &'static str,
    pub message: String,
}

/// Checks normalized long path (case-insensitive) against the hard deny-list.
/// Deny-list hits are never approvable.
pub fn check_deny_list(
    resolved_path: &Path,
    brain_state_dir: &Path,
    workdir: Option<&Path>,
) -> Option<DenyReason> {
    let norm = normalize_for_match(resolved_path);
    let brain_norm = normalize_for_match(brain_state_dir);
    let in_workdir = workdir.is_some_and(|wd| {
        let wd_norm = normalize_for_match(wd);
        norm == wd_norm || norm.starts_with(&(wd_norm + "/"))
    });

    if !in_workdir && (norm == brain_norm || norm.starts_with(&(brain_norm.clone() + "/"))) {
        return Some(DenyReason {
            rule: "nexii_state_dir",
            message: "Access to Nexii internal state/secrets directory is permanently denied"
                .into(),
        });
    }

    // Browser profiles & user credential directories
    for browser_frag in [
        "/appdata/local/google/chrome/user data",
        "/appdata/local/microsoft/edge/user data",
        "/appdata/roaming/mozilla/firefox/profiles",
        "/appdata/local/braveSoftware/brave-browser/user data",
    ] {
        let lower_frag = browser_frag.to_ascii_lowercase();
        if norm.contains(&lower_frag) {
            return Some(DenyReason {
                rule: "browser_profile",
                message: "Access to browser profiles is permanently denied".into(),
            });
        }
    }

    // Path component checks: `.git/config`, `.git/credentials`, `**/secrets/**`
    let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    for (idx, seg) in segments.iter().enumerate() {
        if *seg == "secrets" {
            return Some(DenyReason {
                rule: "secrets_dir",
                message: "Access to **/secrets/** paths is permanently denied".into(),
            });
        }
        if *seg == ".git" {
            if let Some(next) = segments.get(idx + 1) {
                if *next == "config" || *next == "credentials" {
                    return Some(DenyReason {
                        rule: "git_sensitive",
                        message: format!("Access to .git/{next} is permanently denied"),
                    });
                }
            }
        }
    }

    if let Some(file_name) = segments.last().copied() {
        if file_name == ".env" || file_name.starts_with(".env.") {
            return Some(DenyReason {
                rule: "dotenv",
                message: "Access to .env* files is permanently denied".into(),
            });
        }
        if file_name.ends_with(".pem") || file_name.ends_with(".key") {
            return Some(DenyReason {
                rule: "private_key_ext",
                message: "Access to *.pem and *.key files is permanently denied".into(),
            });
        }
        if file_name.starts_with("id_rsa")
            || file_name.starts_with("id_ed25519")
            || file_name.starts_with("id_ecdsa")
        {
            return Some(DenyReason {
                rule: "ssh_key",
                message: "Access to SSH private key files is permanently denied".into(),
            });
        }
        if matches!(file_name, ".npmrc" | ".pypirc" | ".netrc") {
            return Some(DenyReason {
                rule: "rc_credentials",
                message: format!("Access to {file_name} is permanently denied"),
            });
        }
    }

    None
}

/// Checks whether an `appsettings*.json` file contains common secret patterns.
pub fn contains_appsettings_secrets(file_name: &str, preview_utf8: &str) -> bool {
    let lower_name = file_name.to_ascii_lowercase();
    if !(lower_name.starts_with("appsettings") && lower_name.ends_with(".json")) {
        return false;
    }
    let lower = preview_utf8.to_ascii_lowercase();
    [
        "connectionstring",
        "password",
        "clientsecret",
        "apikey",
        "api_key",
        "privatekey",
        "jwtsecret",
        "secretkey",
        "bearer ",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
}

fn normalize_for_match(p: &Path) -> String {
    let raw = p.to_string_lossy();
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
    stripped.replace('\\', "/").to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn blocks_sensitive_files_and_state_dir() {
        let state = PathBuf::from(r"C:\Users\TestUser\AppData\Local\nexii");
        let wd = state.join("workdir");
        assert!(
            check_deny_list(&state.join("secrets").join("tls.key"), &state, Some(&wd)).is_some()
        );
        assert!(
            check_deny_list(&state.join("db").join("nexii.sqlite3"), &state, Some(&wd)).is_some()
        );
        assert!(check_deny_list(&wd.join("notes.md"), &state, Some(&wd)).is_none());
        assert!(check_deny_list(&wd.join(".env"), &state, Some(&wd)).is_some());
        assert!(
            check_deny_list(
                Path::new(r"C:\Users\TestUser\Documents\GitHub\NexInvo\.env.local"),
                &state,
                Some(&wd)
            )
            .is_some()
        );
        assert!(
            check_deny_list(
                Path::new(r"C:\Users\TestUser\Documents\GitHub\NexInvo\.git\config"),
                &state,
                Some(&wd)
            )
            .is_some()
        );
        assert!(
            check_deny_list(
                Path::new(r"C:\Users\TestUser\Documents\GitHub\NexInvo\certs\prod.pem"),
                &state,
                Some(&wd)
            )
            .is_some()
        );
        assert!(
            check_deny_list(
                Path::new(r"C:\Users\TestUser\Documents\GitHub\NexInvo\secrets\keys.json"),
                &state,
                Some(&wd)
            )
            .is_some()
        );
        assert!(
            check_deny_list(
                Path::new(r"C:\Users\TestUser\Documents\GitHub\NexInvo\README.md"),
                &state,
                Some(&wd)
            )
            .is_none()
        );
        assert!(contains_appsettings_secrets(
            "appsettings.Production.json",
            r#"{"ConnectionStrings":{"Default":"Password=abc"}}"#
        ));
        assert!(!contains_appsettings_secrets(
            "appsettings.json",
            r#"{"Logging":{"LogLevel":{"Default":"Information"}}}"#
        ));
    }
}
