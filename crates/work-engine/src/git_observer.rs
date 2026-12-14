use anyhow::Result;
use core_types::{Clock, ProjectSnapshot};
use memory_store::MemoryStore;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

#[derive(Clone)]
pub struct GitObserver {
    github_root: PathBuf,
    watched_repos: Vec<String>,
    store: MemoryStore,
    clock: Arc<dyn Clock>,
}

impl GitObserver {
    pub fn new(
        github_root: PathBuf,
        watched_repos: Vec<String>,
        store: MemoryStore,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            github_root,
            watched_repos,
            store,
            clock,
        }
    }

    /// Scans watched and discovered git repositories under `github_root` and persists `project_snapshots`.
    pub async fn scan_once(&self) -> Result<Vec<ProjectSnapshot>> {
        let github_root = self.github_root.clone();
        let watched = self.watched_repos.clone();
        let store = self.store.clone();
        let now = self.clock.now();

        tokio::task::spawn_blocking(move || {
            let repo_dirs = discover_git_repos(&github_root, &watched);
            let active_tasks = store.list_active_tasks(100).unwrap_or_default();
            let mut snapshots = Vec::with_capacity(repo_dirs.len());

            for (name, path) in repo_dirs {
                let branch = run_git(&path, &["rev-parse", "--abbrev-ref", "HEAD"])
                    .unwrap_or_else(|| "unknown".to_string());
                let dirty_files = run_git(&path, &["status", "--porcelain"])
                    .map(|out| out.lines().filter(|l| !l.trim().is_empty()).count())
                    .unwrap_or(0);
                let recent_commits = run_git(&path, &["log", "-n", "5", "--oneline"])
                    .map(|out| {
                        out.lines()
                            .map(|l| l.trim().to_string())
                            .filter(|l| !l.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();

                let name_lower = name.to_ascii_lowercase();
                let todo_count = active_tasks
                    .iter()
                    .filter(|t| {
                        t.project
                            .as_deref()
                            .is_some_and(|p| p.eq_ignore_ascii_case(&name))
                            || t.title.to_ascii_lowercase().contains(&name_lower)
                    })
                    .count();

                let snap = ProjectSnapshot {
                    name: name.clone(),
                    path: path.to_string_lossy().to_string(),
                    branch,
                    dirty_files,
                    recent_commits,
                    todo_count,
                    captured_at: now,
                };
                store.upsert_project_snapshot(&snap)?;
                snapshots.push(snap);
            }
            Ok(snapshots)
        })
        .await?
    }
}

fn discover_git_repos(github_root: &Path, watched: &[String]) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for name in watched {
        let candidate = github_root.join(name);
        if candidate.join(".git").exists() && seen.insert(name.to_ascii_lowercase()) {
            out.push((name.clone(), candidate));
        }
    }

    if let Ok(entries) = std::fs::read_dir(github_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() && path.join(".git").exists() {
                if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                    if seen.insert(name.to_ascii_lowercase()) {
                        out.push((name.to_string(), path));
                    }
                }
            }
        }
    }

    out.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
    out
}

fn run_git(repo: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use core_types::Clock;
    use tempfile::TempDir;

    struct FixedClock(chrono::DateTime<Utc>);
    impl Clock for FixedClock {
        fn now(&self) -> chrono::DateTime<Utc> {
            self.0
        }
    }

    #[tokio::test]
    async fn git_observer_scans_local_repo_and_persists_snapshot() {
        let tmp = TempDir::new().unwrap();
        let gh = tmp.path().join("GitHub");
        let repo = gh.join("DemoRepo");
        std::fs::create_dir_all(&repo).unwrap();

        assert!(
            Command::new("git")
                .arg("init")
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["config", "user.email", "test@example.com"])
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["config", "user.name", "Nexii Test"])
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(repo.join("README.md"), "# Demo\n").unwrap();
        assert!(
            Command::new("git")
                .args(["add", "README.md"])
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["commit", "-m", "init commit"])
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );
        // Add one untracked file so dirty_files == 1
        std::fs::write(repo.join("scratch.txt"), "dirty").unwrap();

        let store = MemoryStore::open(tmp.path().join("nexii.sqlite3")).unwrap();
        let clock = Arc::new(FixedClock(Utc::now()));
        let observer = GitObserver::new(gh, vec!["DemoRepo".into()], store.clone(), clock);
        let snaps = observer.scan_once().await.unwrap();

        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].name, "DemoRepo");
        assert_eq!(snaps[0].dirty_files, 1);
        assert!(
            snaps[0]
                .recent_commits
                .iter()
                .any(|c| c.contains("init commit"))
        );

        let persisted = store.list_project_snapshots().unwrap();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].dirty_files, 1);
    }
}
