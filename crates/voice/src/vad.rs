#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VadEvent {
    Silence,
    SpeechStart,
    SpeechFrame,
    SpeechEnd(Vec<i16>),
}

/// Adaptive energy-based Voice Activity Detector for 16 kHz PCM16 frames.
/// Tracks ambient noise floor via EMA and adapts end-of-utterance hangover.
pub struct EnergyVad {
    rms_threshold: f32,
    snr_multiplier: f32,
    noise_floor_rms: f32,
    min_speech_frames: usize,
    hangover_frames: usize,
    max_utterance_frames: usize,
    active: bool,
    speech_frames: usize,
    silence_frames: usize,
    buffer: Vec<i16>,
}

impl Default for EnergyVad {
    fn default() -> Self {
        Self {
            rms_threshold: 450.0,
            snr_multiplier: 2.4,
            noise_floor_rms: 150.0,
            min_speech_frames: 4,
            hangover_frames: 15,
            max_utterance_frames: 750,
            active: false,
            speech_frames: 0,
            silence_frames: 0,
            buffer: Vec::new(),
        }
    }
}

impl EnergyVad {
    pub fn with_threshold(mut self, rms_threshold: f32) -> Self {
        self.rms_threshold = rms_threshold;
        self
    }

    pub fn noise_floor_rms(&self) -> f32 {
        self.noise_floor_rms
    }

    pub fn current_threshold(&self) -> f32 {
        self.rms_threshold
            .max(self.noise_floor_rms * self.snr_multiplier)
    }

    pub fn push_frame(&mut self, frame: &[i16]) -> VadEvent {
        if frame.is_empty() {
            return VadEvent::Silence;
        }
        let rms = frame_rms(frame);
        let threshold = self.current_threshold();
        let is_speech = rms >= threshold;

        if !self.active {
            if is_speech {
                self.active = true;
                self.speech_frames = 1;
                self.silence_frames = 0;
                self.buffer.clear();
                self.buffer.extend_from_slice(frame);
                return VadEvent::SpeechStart;
            }
            // Adapt ambient noise floor slowly during silence
            self.noise_floor_rms = (self.noise_floor_rms * 0.95 + rms * 0.05).clamp(50.0, 3000.0);
            return VadEvent::Silence;
        }

        self.buffer.extend_from_slice(frame);
        if is_speech {
            self.speech_frames += 1;
            self.silence_frames = 0;
        } else {
            self.silence_frames += 1;
        }

        let adaptive_hangover = if self.speech_frames < 15 {
            self.hangover_frames
        } else {
            self.hangover_frames.min(12)
        };
        let too_long = self.speech_frames + self.silence_frames >= self.max_utterance_frames;
        if self.silence_frames >= adaptive_hangover || too_long {
            let valid = self.speech_frames >= self.min_speech_frames;
            let captured = std::mem::take(&mut self.buffer);
            self.reset();
            if valid {
                return VadEvent::SpeechEnd(captured);
            }
            return VadEvent::Silence;
        }

        VadEvent::SpeechFrame
    }

    pub fn flush(&mut self) -> Option<Vec<i16>> {
        if self.active && self.speech_frames >= self.min_speech_frames && !self.buffer.is_empty() {
            let captured = std::mem::take(&mut self.buffer);
            self.reset();
            Some(captured)
        } else {
            self.reset();
            None
        }
    }

    pub fn reset(&mut self) {
        self.active = false;
        self.speech_frames = 0;
        self.silence_frames = 0;
        self.buffer.clear();
    }
}

pub fn frame_rms(frame: &[i16]) -> f32 {
    if frame.is_empty() {
        return 0.0;
    }
    let sum_sq: f64 = frame.iter().map(|&s| (s as f64) * (s as f64)).sum();
    (sum_sq / frame.len() as f64).sqrt() as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vad_segments_speech_and_emits_utterance_on_silence() {
        let mut vad = EnergyVad::default();
        let silence = vec![0i16; 320];
        let voice = vec![2_000i16; 320];

        assert_eq!(vad.push_frame(&silence), VadEvent::Silence);
        assert_eq!(vad.push_frame(&voice), VadEvent::SpeechStart);
        for _ in 0..5 {
            assert_eq!(vad.push_frame(&voice), VadEvent::SpeechFrame);
        }
        let mut ended = None;
        for _ in 0..20 {
            if let VadEvent::SpeechEnd(pcm) = vad.push_frame(&silence) {
                ended = Some(pcm);
                break;
            }
        }
        let pcm = ended.expect("expected SpeechEnd");
        assert!(pcm.len() >= 6 * 320);
    }

    #[test]
    fn vad_adapts_threshold_to_elevated_ambient_noise() {
        let mut vad = EnergyVad::default();
        let noisy_ambient = vec![350i16; 320];
        for _ in 0..40 {
            assert_eq!(vad.push_frame(&noisy_ambient), VadEvent::Silence);
        }
        assert!(vad.noise_floor_rms() > 280.0);
        assert!(vad.current_threshold() > 650.0);
    }
}
