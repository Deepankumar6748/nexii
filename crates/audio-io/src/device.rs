use anyhow::{Result, anyhow};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tracing::warn;

use crate::wav::resample_to_16k_mono;

/// Low-latency PCM16 output player with instant barge-in cancellation (`stop_immediately`).
pub struct AudioPlayer {
    queue: Arc<Mutex<VecDeque<i16>>>,
    stopped: Arc<AtomicBool>,
    played_samples: Arc<AtomicU64>,
    in_sample_rate: u32,
    out_sample_rate: u32,
    _stream: cpal::Stream,
}

impl AudioPlayer {
    pub fn open_default(in_sample_rate: u32) -> Result<Self> {
        let host = cpal::default_host();
        let device = host
            .default_output_device()
            .ok_or_else(|| anyhow!("no default audio output device"))?;
        let supported = device.default_output_config()?;
        let out_rate = supported.sample_rate();
        let out_channels = supported.channels() as usize;
        let cfg: cpal::StreamConfig = supported.into();

        let queue: Arc<Mutex<VecDeque<i16>>> = Arc::new(Mutex::new(VecDeque::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let played_samples = Arc::new(AtomicU64::new(0));

        let q = queue.clone();
        let st = stopped.clone();
        let ps = played_samples.clone();

        let stream = device.build_output_stream(
            cfg,
            move |data: &mut [f32], _: &cpal::OutputCallbackInfo| {
                if st.load(Ordering::Acquire) {
                    data.fill(0.0);
                    return;
                }
                let mut guard = q.lock().expect("audio out mutex");
                let frames = data.len() / out_channels.max(1);
                for f in 0..frames {
                    let s = guard.pop_front().map(|v| v as f32 / 32768.0).unwrap_or(0.0);
                    if guard.is_empty() && s == 0.0 {
                        // idle padding does not advance played_samples
                    } else {
                        ps.fetch_add(1, Ordering::Relaxed);
                    }
                    for c in 0..out_channels {
                        data[f * out_channels + c] = s;
                    }
                }
            },
            move |err| warn!("audio output stream error: {err}"),
            None,
        )?;
        stream.play()?;

        Ok(Self {
            queue,
            stopped,
            played_samples,
            in_sample_rate,
            out_sample_rate: out_rate,
            _stream: stream,
        })
    }

    pub fn push_pcm16(&self, samples: &[i16]) {
        self.stopped.store(false, Ordering::Release);
        let resampled = resample_rate(samples, self.in_sample_rate, self.out_sample_rate);
        let mut guard = self.queue.lock().expect("audio out mutex");
        guard.extend(resampled);
    }

    pub fn stop_immediately(&self) -> u64 {
        self.stopped.store(true, Ordering::Release);
        self.queue.lock().expect("audio out mutex").clear();
        self.played_ms()
    }

    pub fn played_ms(&self) -> u64 {
        let samples = self.played_samples.load(Ordering::Relaxed);
        samples.saturating_mul(1000) / self.out_sample_rate.max(1) as u64
    }
}

fn resample_rate(samples: &[i16], in_rate: u32, out_rate: u32) -> Vec<i16> {
    if samples.is_empty() || in_rate == 0 || out_rate == 0 || in_rate == out_rate {
        return samples.to_vec();
    }
    let out_len = ((samples.len() as u64 * out_rate as u64) / in_rate as u64).max(1) as usize;
    let ratio = in_rate as f64 / out_rate as f64;
    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let pos = i as f64 * ratio;
        let idx = (pos as usize).min(samples.len() - 1);
        let next = (idx + 1).min(samples.len() - 1);
        let frac = (pos - idx as f64) as f32;
        let s = samples[idx] as f32 * (1.0 - frac) + samples[next] as f32 * frac;
        out.push(s.round().clamp(-32768.0, 32767.0) as i16);
    }
    out
}

/// Captures microphone audio and resamples to 16 kHz mono `i16` chunks.
pub struct AudioRecorder {
    _stream: cpal::Stream,
}

impl AudioRecorder {
    pub fn start_default(tx: mpsc::UnboundedSender<Vec<i16>>) -> Result<Self> {
        let host = cpal::default_host();
        let device = host
            .default_input_device()
            .ok_or_else(|| anyhow!("no default audio input device"))?;
        let supported = device.default_input_config()?;
        let in_rate = supported.sample_rate();
        let in_channels = supported.channels();
        let cfg: cpal::StreamConfig = supported.into();

        let stream = device.build_input_stream(
            cfg,
            move |data: &[f32], _: &cpal::InputCallbackInfo| {
                let pcm = resample_to_16k_mono(data, in_rate, in_channels);
                if !pcm.is_empty() {
                    let _ = tx.send(pcm);
                }
            },
            move |err| warn!("audio input stream error: {err}"),
            None,
        )?;
        stream.play()?;
        Ok(Self { _stream: stream })
    }
}
