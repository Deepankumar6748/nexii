use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NexiiConfig {
    pub general: GeneralConfig,
    pub sandbox: SandboxConfig,
    pub server: ServerConfig,
    pub client: ClientConfig,
    pub ollama: OllamaConfig,
    pub work: WorkConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    pub assistant_name: String,
    pub wake_phrase: String,
    pub skills_dir: PathBuf,
    #[serde(default = "default_brain_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "default_desk_state_dir")]
    pub desk_state_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub github_root: PathBuf,
    pub approval_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub max_failed_handshakes_per_min: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub brain_ws_url: String,
    #[serde(default = "default_local_ui_bind")]
    pub local_ui_bind: String,
    pub heartbeat_interval_secs: u64,
    pub offline_timeout_secs: u64,
}

fn default_local_ui_bind() -> String {
    "127.0.0.1:11441".to_string()
}

fn default_embed_model() -> String {
    "nomic-embed-text".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OllamaConfig {
    pub base_url: String,
    pub primary_model: String,
    pub code_model: String,
    pub fast_fallback_model: String,
    #[serde(default = "default_embed_model")]
    pub embed_model: String,
    pub num_ctx: u32,
    pub keep_alive: String,
    pub fast_turn_thinking: bool,
    pub planning_turn_thinking: bool,
    pub max_tool_iterations: usize,
    pub tool_timeout_secs: u64,
    pub turn_deadline_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkConfig {
    pub morning_align_hour: u32,
    pub default_focus_mins: u32,
    pub timezone: String,
    pub watched_repos: Vec<String>,
}

/// Runtime paths owned by `nexii-brain`, always outside `Documents\GitHub`.
#[derive(Debug, Clone)]
pub struct BrainPaths {
    pub root: PathBuf,
    pub secrets_dir: PathBuf,
    pub db_path: PathBuf,
    pub audit_dir: PathBuf,
    pub models_dir: PathBuf,
    pub wake_dir: PathBuf,
    pub workdir: PathBuf,
    pub logs_dir: PathBuf,
    pub backups_dir: PathBuf,
}

impl BrainPaths {
    pub fn from_root(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        Self {
            secrets_dir: root.join("secrets"),
            db_path: root.join("db").join("nexii.sqlite3"),
            audit_dir: root.join("audit"),
            models_dir: root.join("models"),
            wake_dir: root.join("wake"),
            workdir: root.join("workdir"),
            logs_dir: root.join("logs"),
            backups_dir: root.join("backups"),
            root,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [
            &self.root,
            &self.secrets_dir,
            self.db_path.parent().expect("db has parent"),
            &self.audit_dir,
            &self.models_dir,
            &self.wake_dir,
            &self.workdir,
            &self.logs_dir,
            &self.backups_dir,
        ] {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("creating brain directory {}", dir.display()))?;
        }
        Ok(())
    }
}

/// Runtime paths owned by `nexii-desk` (laptop client).
#[derive(Debug, Clone)]
pub struct DeskPaths {
    pub root: PathBuf,
    pub device_creds_path: PathBuf,
    pub replica_db_path: PathBuf,
}

impl DeskPaths {
    pub fn from_root(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        Self {
            device_creds_path: root.join("device.json"),
            replica_db_path: root.join("replica.sqlite3"),
            root,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        std::fs::create_dir_all(&self.root)
            .with_context(|| format!("creating desk directory {}", self.root.display()))?;
        Ok(())
    }
}

pub fn default_brain_state_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local).join("nexii")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("nexii")
    } else {
        std::env::temp_dir().join("nexii")
    }
}

pub fn default_desk_state_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local).join("nexii-desk")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("nexii-desk")
    } else {
        std::env::temp_dir().join("nexii-desk")
    }
}

impl NexiiConfig {
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref())
            .with_context(|| format!("reading config file {}", path.as_ref().display()))?;
        toml::from_str(&raw).context("parsing config.toml")
    }

    pub fn load_or_default_state() -> Result<Self> {
        let state_cfg = default_brain_state_dir().join("config.toml");
        if state_cfg.exists() {
            Self::load_from_file(state_cfg)
        } else {
            Ok(Self::default())
        }
    }

    pub fn brain_paths(&self) -> BrainPaths {
        BrainPaths::from_root(&self.general.state_dir)
    }

    pub fn desk_paths(&self) -> DeskPaths {
        DeskPaths::from_root(&self.general.desk_state_dir)
    }
}

impl Default for NexiiConfig {
    fn default() -> Self {
        let github_root = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .map(|profile| profile.join("Documents").join("GitHub"))
            .unwrap_or_else(|| PathBuf::from("GitHub"));
        Self {
            general: GeneralConfig {
                assistant_name: "Nexii".to_string(),
                wake_phrase: "Hey Nexii".to_string(),
                skills_dir: github_root.join("nexii").join("skills"),
                state_dir: default_brain_state_dir(),
                desk_state_dir: default_desk_state_dir(),
            },
            sandbox: SandboxConfig {
                github_root,
                approval_timeout_secs: 60,
            },
            server: ServerConfig {
                bind_addr: "127.0.0.1:11440".to_string(),
                max_failed_handshakes_per_min: 10,
            },
            client: ClientConfig {
                brain_ws_url: "wss://127.0.0.1:11440/ws".to_string(),
                local_ui_bind: default_local_ui_bind(),
                heartbeat_interval_secs: 2,
                offline_timeout_secs: 6,
            },
            ollama: OllamaConfig {
                base_url: "http://127.0.0.1:11434".to_string(),
                primary_model: "gemma4:e4b".to_string(),
                code_model: "qwen2.5-coder:14b".to_string(),
                fast_fallback_model: "qwen2.5:7b".to_string(),
                embed_model: default_embed_model(),
                num_ctx: 16384,
                keep_alive: "-1".to_string(),
                fast_turn_thinking: false,
                planning_turn_thinking: true,
                max_tool_iterations: 6,
                tool_timeout_secs: 8,
                turn_deadline_secs: 20,
            },
            work: WorkConfig {
                morning_align_hour: 9,
                default_focus_mins: 45,
                timezone: "Asia/Kolkata".to_string(),
                watched_repos: vec![
                    "NexInvo".to_string(),
                    "NexInvo-Cloud".to_string(),
                    "NexInvo-Landing-Page".to_string(),
                    "NexInvo-Mobile".to_string(),
                    "nexinvo-print".to_string(),
                    "odysseus".to_string(),
                ],
            },
        }
    }
}
