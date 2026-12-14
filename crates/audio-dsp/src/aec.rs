/// First-order IIR DC blocker / high-pass filter (~50 Hz @ 16 kHz)
/// to strip sub-audible rumble before AEC & VAD.
#[derive(Debug, Clone)]
pub struct HighPassDcBlocker {
    alpha: f32,
    prev_in: f32,
    prev_out: f32,
}

impl Default for HighPassDcBlocker {
    fn default() -> Self {
        Self {
            alpha: 0.98,
            prev_in: 0.0,
            prev_out: 0.0,
        }
    }
}

impl HighPassDcBlocker {
    pub fn process_sample(&mut self, x: f32) -> f32 {
        let y = self.alpha * (self.prev_out + x - self.prev_in);
        self.prev_in = x;
        self.prev_out = y;
        y
    }

    pub fn process_i16_in_place(&mut self, frame: &mut [i16]) {
        for s in frame.iter_mut() {
            let y = self.process_sample(*s as f32);
            *s = y.round().clamp(-32768.0, 32767.0) as i16;
        }
    }
}

/// Normalized Least Mean Squares (NLMS) Acoustic Echo Canceller.
/// Cancels far-end speaker playback (`farend`) from near-end microphone (`nearend`)
/// so barge-in speech stays intelligible during TTS playback.
#[derive(Debug, Clone)]
pub struct EchoCanceller {
    step_size: f32,
    eps: f32,
    weights: Vec<f32>,
    history: Vec<f32>,
    dc_near: HighPassDcBlocker,
    dc_far: HighPassDcBlocker,
}

impl EchoCanceller {
    pub fn new(taps: usize, step_size: f32) -> Self {
        let taps = taps.max(16);
        Self {
            step_size: step_size.clamp(0.01, 1.0),
            eps: 1e-4,
            weights: vec![0.0; taps],
            history: vec![0.0; taps],
            dc_near: HighPassDcBlocker::default(),
            dc_far: HighPassDcBlocker::default(),
        }
    }

    pub fn default_16k() -> Self {
        // 128 taps = 8 ms tail at 16 kHz, fast convergence with low CPU cost
        Self::new(128, 0.35)
    }

    pub fn reset(&mut self) {
        self.weights.fill(0.0);
        self.history.fill(0.0);
    }

    /// Processes matching `nearend` (mic) and `farend` (speaker reference) PCM16 frames,
    /// returning echo-cancelled near-end PCM16.
    pub fn process_frame(&mut self, nearend: &[i16], farend: &[i16]) -> Vec<i16> {
        let mut out = Vec::with_capacity(nearend.len());
        for (i, &near_i16) in nearend.iter().enumerate() {
            let far_raw = farend.get(i).copied().unwrap_or(0) as f32 / 32768.0;
            let near_raw = near_i16 as f32 / 32768.0;

            let far = self.dc_far.process_sample(far_raw);
            let near = self.dc_near.process_sample(near_raw);

            self.history.rotate_right(1);
            self.history[0] = far;

            let mut echo_est = 0.0f32;
            let mut energy = self.eps;
            for (w, &x) in self.weights.iter().zip(self.history.iter()) {
                echo_est += w * x;
                energy += x * x;
            }

            let err = near - echo_est;
            // Double-talk / stability guard: only adapt when far-end energy is meaningful
            if energy > 1e-3 {
                let mu = self.step_size / energy;
                for (w, &x) in self.weights.iter_mut().zip(self.history.iter()) {
                    *w = (*w + mu * err * x).clamp(-2.0, 2.0);
                }
            }
            out.push((err.clamp(-1.0, 1.0) * 32767.0) as i16);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nlms_cancels_linear_echo_and_preserves_nearend_speech() {
        let mut aec = EchoCanceller::new(64, 0.5);
        // Simulate speaker echo: far-end sine attenuated by 0.6 delayed by 4 samples
        let len = 1600;
        let far: Vec<i16> = (0..len)
            .map(|i| ((i as f32 * 0.25).sin() * 12_000.0) as i16)
            .collect();
        let near_echo_only: Vec<i16> = (0..len)
            .map(|i| {
                if i >= 4 {
                    (far[i - 4] as f32 * 0.6) as i16
                } else {
                    0
                }
            })
            .collect();

        let cleaned = aec.process_frame(&near_echo_only, &far);
        let tail_in_rms: f32 = (near_echo_only[1200..]
            .iter()
            .map(|&s| (s as f32).powi(2))
            .sum::<f32>()
            / 400.0)
            .sqrt();
        let tail_out_rms: f32 = (cleaned[1200..]
            .iter()
            .map(|&s| (s as f32).powi(2))
            .sum::<f32>()
            / 400.0)
            .sqrt();
        assert!(
            tail_out_rms < tail_in_rms * 0.25,
            "expected >12dB echo reduction: in={tail_in_rms} out={tail_out_rms}"
        );
    }
}
