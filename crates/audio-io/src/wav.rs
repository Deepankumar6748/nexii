use anyhow::{Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

pub const TARGET_SAMPLE_RATE: u32 = 16_000;
pub const FRAME_SAMPLES_20MS: usize = 320;

pub fn pcm16_to_b64(samples: &[i16]) -> String {
    let mut bytes = Vec::with_capacity(samples.len() * 2);
    for &s in samples {
        bytes.extend_from_slice(&s.to_le_bytes());
    }
    STANDARD.encode(&bytes)
}

pub fn b64_to_pcm16(b64: &str) -> Result<Vec<i16>> {
    let bytes = STANDARD.decode(b64.trim())?;
    if bytes.len() % 2 != 0 {
        return Err(anyhow!("invalid PCM16 byte length {}", bytes.len()));
    }
    Ok(bytes
        .chunks_exact(2)
        .map(|c| i16::from_le_bytes([c[0], c[1]]))
        .collect())
}

/// Downmixes multi-channel float samples and resamples to 16 kHz mono `i16` PCM.
pub fn resample_to_16k_mono(samples: &[f32], in_rate: u32, channels: u16) -> Vec<i16> {
    let ch = (channels as usize).max(1);
    if samples.is_empty() || in_rate == 0 {
        return Vec::new();
    }
    let frames = samples.len() / ch;
    if frames == 0 {
        return Vec::new();
    }
    let mut mono = Vec::with_capacity(frames);
    for f in 0..frames {
        let mut sum = 0.0f32;
        for c in 0..ch {
            sum += samples[f * ch + c];
        }
        mono.push(sum / ch as f32);
    }

    if in_rate == TARGET_SAMPLE_RATE {
        return mono
            .into_iter()
            .map(|x| (x.clamp(-1.0, 1.0) * 32767.0) as i16)
            .collect();
    }

    let out_len = ((frames as u64 * TARGET_SAMPLE_RATE as u64) / in_rate as u64).max(1) as usize;
    let ratio = in_rate as f64 / TARGET_SAMPLE_RATE as f64;
    let mut out = Vec::with_capacity(out_len);
    for i in 0..out_len {
        let pos = i as f64 * ratio;
        let idx = (pos as usize).min(frames - 1);
        let next = (idx + 1).min(frames - 1);
        let frac = (pos - idx as f64) as f32;
        let sample = mono[idx] * (1.0 - frac) + mono[next] * frac;
        out.push((sample.clamp(-1.0, 1.0) * 32767.0) as i16);
    }
    out
}

pub fn encode_wav_i16(samples: &[i16], sample_rate: u32) -> Vec<u8> {
    let data_len = (samples.len() * 2) as u32;
    let riff_size = 36u32 + data_len;
    let byte_rate = sample_rate * 2;
    let mut buf = Vec::with_capacity(44 + data_len as usize);
    buf.extend_from_slice(b"RIFF");
    buf.extend_from_slice(&riff_size.to_le_bytes());
    buf.extend_from_slice(b"WAVE");
    buf.extend_from_slice(b"fmt ");
    buf.extend_from_slice(&16u32.to_le_bytes()); // PCM fmt chunk
    buf.extend_from_slice(&1u16.to_le_bytes()); // PCM format
    buf.extend_from_slice(&1u16.to_le_bytes()); // mono
    buf.extend_from_slice(&sample_rate.to_le_bytes());
    buf.extend_from_slice(&byte_rate.to_le_bytes());
    buf.extend_from_slice(&2u16.to_le_bytes()); // block align
    buf.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    buf.extend_from_slice(b"data");
    buf.extend_from_slice(&data_len.to_le_bytes());
    for &s in samples {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    buf
}

pub fn decode_wav_i16(bytes: &[u8]) -> Result<(u32, Vec<i16>)> {
    if bytes.len() < 44 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(anyhow!("invalid RIFF/WAVE header"));
    }
    let mut pos = 12usize;
    let mut sample_rate = TARGET_SAMPLE_RATE;
    let mut channels = 1u16;
    let mut bits_per_sample = 16u16;

    while pos + 8 <= bytes.len() {
        let id = &bytes[pos..pos + 4];
        let size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        pos += 8;
        if pos + size > bytes.len() {
            break;
        }
        if id == b"fmt " && size >= 16 {
            channels = u16::from_le_bytes([bytes[pos + 2], bytes[pos + 3]]);
            sample_rate = u32::from_le_bytes([
                bytes[pos + 4],
                bytes[pos + 5],
                bytes[pos + 6],
                bytes[pos + 7],
            ]);
            bits_per_sample = u16::from_le_bytes([bytes[pos + 14], bytes[pos + 15]]);
        } else if id == b"data" {
            if bits_per_sample != 16 {
                return Err(anyhow!("unsupported WAV bit depth: {bits_per_sample}"));
            }
            let ch = (channels as usize).max(1);
            let raw_samples: Vec<i16> = bytes[pos..pos + size]
                .chunks_exact(2)
                .map(|c| i16::from_le_bytes([c[0], c[1]]))
                .collect();
            if ch == 1 && sample_rate == TARGET_SAMPLE_RATE {
                return Ok((sample_rate, raw_samples));
            }
            let floats: Vec<f32> = raw_samples
                .into_iter()
                .map(|s| s as f32 / 32768.0)
                .collect();
            return Ok((
                TARGET_SAMPLE_RATE,
                resample_to_16k_mono(&floats, sample_rate, channels),
            ));
        }
        pos += size + (size & 1);
    }
    Err(anyhow!("missing WAV data chunk"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wav_and_b64_round_trip_and_resample() {
        let orig: Vec<i16> = (0..320)
            .map(|i| ((i as f32 * 0.1).sin() * 10_000.0) as i16)
            .collect();
        let wav = encode_wav_i16(&orig, TARGET_SAMPLE_RATE);
        let (rate, decoded) = decode_wav_i16(&wav).unwrap();
        assert_eq!(rate, TARGET_SAMPLE_RATE);
        assert_eq!(decoded, orig);

        let b64 = pcm16_to_b64(&orig);
        assert_eq!(b64_to_pcm16(&b64).unwrap(), orig);

        // 48kHz stereo 480 frames (10ms) -> ~160 samples at 16kHz mono
        let stereo_48k = vec![0.5f32; 480 * 2];
        let down = resample_to_16k_mono(&stereo_48k, 48_000, 2);
        assert_eq!(down.len(), 160);
        assert!((down[0] - 16383).abs() <= 2);
    }
}
