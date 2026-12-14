use anyhow::{Result, anyhow};
use async_trait::async_trait;
use audio_io::decode_wav_i16;
use std::path::PathBuf;
use std::process::Command;

#[async_trait]
pub trait TtsEngine: Send + Sync {
    async fn synthesize(&self, text: &str) -> Result<(u32, Vec<i16>)>;
}

/// Local TTS engine supporting `NEXII_TTS_CMD` / `kokoro-cli.exe` in `models_dir`,
/// with a zero-dependency Windows `System.Speech.Synthesis` fallback outputting 16 kHz PCM16.
#[derive(Clone)]
pub struct LocalTtsEngine {
    pub models_dir: PathBuf,
}

impl LocalTtsEngine {
    pub fn new(models_dir: PathBuf) -> Self {
        Self { models_dir }
    }
}

#[async_trait]
impl TtsEngine for LocalTtsEngine {
    async fn synthesize(&self, text: &str) -> Result<(u32, Vec<i16>)> {
        let trimmed = text.trim().to_string();
        if trimmed.is_empty() {
            return Ok((16_000, Vec::new()));
        }
        let models_dir = self.models_dir.clone();
        tokio::task::spawn_blocking(move || synthesize_blocking(&models_dir, &trimmed)).await?
    }
}

fn synthesize_blocking(models_dir: &PathBuf, text: &str) -> Result<(u32, Vec<i16>)> {
    let out_tmp = tempfile::Builder::new().suffix(".wav").tempfile()?;
    let out_path = out_tmp.path().to_string_lossy().to_string();

    if let Ok(cmd_tpl) = std::env::var("NEXII_TTS_CMD") {
        let escaped_text = text.replace('"', "\\\"");
        let cmdline = cmd_tpl
            .replace("{out_wav}", &out_path)
            .replace("{text}", &escaped_text);
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", &cmdline])
            .output()?;
        if out.status.success() && out_tmp.path().exists() {
            let wav = std::fs::read(out_tmp.path())?;
            return decode_wav_i16(&wav);
        }
    }

    let kokoro_exe = models_dir.join("kokoro-cli.exe");
    if kokoro_exe.exists() {
        let out = Command::new(&kokoro_exe)
            .args(["--text", text, "--out", &out_path])
            .output()?;
        if out.status.success() && out_tmp.path().exists() {
            let wav = std::fs::read(out_tmp.path())?;
            return decode_wav_i16(&wav);
        }
    }

    #[cfg(windows)]
    {
        let escaped_path = out_path.replace('\'', "''");
        let escaped_text = text.replace('\'', "''");
        let ps = format!(
            "Add-Type -AssemblyName System.Speech; \
             $s = New-Object System.Speech.Synthesis.SpeechSynthesizer; \
             $s.Rate = 1; \
             $s.SetOutputToWaveFile('{escaped_path}'); \
             $s.Speak('{escaped_text}'); \
             $s.Dispose()"
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .output()?;
        if out.status.success() {
            let wav = std::fs::read(out_tmp.path())?;
            return decode_wav_i16(&wav);
        }
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("Windows TTS failed: {err}"));
    }

    #[cfg(not(windows))]
    {
        let _ = (models_dir, out_path);
        Err(anyhow!(
            "No local TTS backend configured (set NEXII_TTS_CMD)"
        ))
    }
}
