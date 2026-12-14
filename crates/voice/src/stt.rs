use anyhow::{Result, anyhow};
use async_trait::async_trait;
use audio_io::{encode_wav_i16, resample_to_16k_mono};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use tracing::warn;

#[async_trait]
pub trait SttEngine: Send + Sync {
    async fn transcribe(&self, pcm16: &[i16], sample_rate: u32) -> Result<String>;
}

struct WhisperDaemon {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl WhisperDaemon {
    fn spawn(script_path: &Path) -> Result<Self> {
        let mut child = Command::new("python")
            .arg("-u")
            .arg(script_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("failed to open whisper stdin"))?;
        let stdout_raw = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("failed to open whisper stdout"))?;
        let mut stdout = BufReader::new(stdout_raw);
        let mut ready_line = String::new();
        stdout.read_line(&mut ready_line)?;
        if !ready_line.contains("\"ready\"") {
            return Err(anyhow!(
                "whisper daemon failed startup handshake: {ready_line}"
            ));
        }
        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }

    fn transcribe_wav(&mut self, wav_path: &str) -> Result<String> {
        let req = serde_json::to_string(&json!({ "wav": wav_path }))?;
        writeln!(self.stdin, "{req}")?;
        self.stdin.flush()?;
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line)?;
        if n == 0 {
            return Err(anyhow!("whisper daemon exited unexpectedly"));
        }
        let val: Value = serde_json::from_str(line.trim())?;
        if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
            return Err(anyhow!("whisper error: {err}"));
        }
        Ok(val
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .trim()
            .to_string())
    }
}

impl Drop for WhisperDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Local STT engine supporting persistent `stt_whisper.py` (`faster-whisper`),
/// `NEXII_STT_CMD`, `whisper-cli.exe` in `models_dir`, and Windows `System.Speech` fallback.
#[derive(Clone)]
pub struct LocalSttEngine {
    pub models_dir: PathBuf,
    daemon: Arc<Mutex<Option<WhisperDaemon>>>,
}

impl LocalSttEngine {
    pub fn new(models_dir: PathBuf) -> Self {
        Self {
            models_dir,
            daemon: Arc::new(Mutex::new(None)),
        }
    }
}

#[async_trait]
impl SttEngine for LocalSttEngine {
    async fn transcribe(&self, pcm16: &[i16], sample_rate: u32) -> Result<String> {
        if pcm16.is_empty() {
            return Ok(String::new());
        }
        let mut samples = if sample_rate == 16_000 {
            pcm16.to_vec()
        } else {
            let floats: Vec<f32> = pcm16.iter().map(|&s| s as f32 / 32768.0).collect();
            resample_to_16k_mono(&floats, sample_rate, 1)
        };
        let peak = samples
            .iter()
            .map(|s| s.saturating_abs())
            .max()
            .unwrap_or(0);
        if peak < 120 {
            return Ok(String::new());
        }
        // Normalize quiet phone/headset mics up to ~70% full scale for System.Speech / Whisper
        if peak < 14_000 {
            let gain = (22_000.0 / peak as f32).min(12.0);
            for s in &mut samples {
                *s = ((*s as f32) * gain).round().clamp(-32768.0, 32767.0) as i16;
            }
        }
        let wav_bytes = encode_wav_i16(&samples, 16_000);
        let models_dir = self.models_dir.clone();
        let daemon = self.daemon.clone();

        tokio::task::spawn_blocking(move || transcribe_blocking(&models_dir, &daemon, &wav_bytes))
            .await?
    }
}

fn transcribe_blocking(
    models_dir: &PathBuf,
    daemon: &Arc<Mutex<Option<WhisperDaemon>>>,
    wav_bytes: &[u8],
) -> Result<String> {
    let tmp = tempfile::Builder::new().suffix(".wav").tempfile()?;
    std::fs::write(tmp.path(), wav_bytes)?;
    let wav_path = tmp.path().to_string_lossy().to_string();

    let py_script = models_dir.join("stt_whisper.py");
    if py_script.exists() {
        let mut guard = daemon.lock().expect("whisper daemon mutex");
        if guard.is_none() {
            match WhisperDaemon::spawn(&py_script) {
                Ok(d) => *guard = Some(d),
                Err(e) => warn!("failed to start stt_whisper.py daemon: {e}"),
            }
        }
        if let Some(d) = guard.as_mut() {
            match d.transcribe_wav(&wav_path) {
                Ok(text) => return Ok(text),
                Err(e) => {
                    warn!("stt_whisper.py call failed (resetting worker): {e}");
                    *guard = None;
                }
            }
        }
    }

    if let Ok(cmd_tpl) = std::env::var("NEXII_STT_CMD") {
        let cmdline = cmd_tpl.replace("{wav}", &wav_path);
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", &cmdline])
            .output()?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
    }

    // Optional local whisper-cli.exe + ggml*.bin inside %LOCALAPPDATA%\nexii\models
    let whisper_exe = models_dir.join("whisper-cli.exe");
    if whisper_exe.exists() {
        if let Some(model_path) = find_first_with_ext(models_dir, "bin") {
            let out = Command::new(&whisper_exe)
                .args([
                    "-m",
                    &model_path.to_string_lossy(),
                    "-f",
                    &wav_path,
                    "--no-timestamps",
                    "-nt",
                ])
                .output()?;
            if out.status.success() {
                return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
            }
        }
    }

    // Built-in Windows System.Speech.Recognition fallback
    #[cfg(windows)]
    {
        let escaped = wav_path.replace('\'', "''");
        let ps = format!(
            "Add-Type -AssemblyName System.Speech; \
             $info = [System.Speech.Recognition.SpeechRecognitionEngine]::InstalledRecognizers() | Select-Object -First 1; \
             if (-not $info) {{ throw 'No Windows Speech Recognizer installed' }}; \
             $rec = New-Object System.Speech.Recognition.SpeechRecognitionEngine($info.Culture); \
             $rec.LoadGrammar((New-Object System.Speech.Recognition.DictationGrammar)); \
             $rec.SetInputToWaveFile('{escaped}'); \
             $parts = @(); \
             while ($true) {{ $res = $rec.Recognize(); if (-not $res) {{ break }}; if ($res.Text) {{ $parts += $res.Text }} }}; \
             Write-Output ($parts -join ' '); \
             $rec.Dispose()"
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .output()?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("Windows STT failed: {err}"));
    }

    #[cfg(not(windows))]
    {
        let _ = (models_dir, wav_path);
        Err(anyhow!(
            "No local STT backend configured (set NEXII_STT_CMD)"
        ))
    }
}

fn find_first_with_ext(dir: &PathBuf, ext: &str) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some(ext))
}
