//! Turning a sound file (MP3, Ogg Vorbis, Opus, FLAC, WAV, AAC and the like) into what a call carries: 48 kHz mono 16-bit samples.

use std::io::Cursor;

use symphonia::core::audio::SampleBuffer;
use symphonia::core::codecs::{CODEC_TYPE_NULL, CODEC_TYPE_OPUS, DecoderOptions};
use symphonia::core::errors::Error as SymError;
use symphonia::core::formats::FormatOptions;
use symphonia::core::io::MediaSourceStream;
use symphonia::core::meta::MetadataOptions;
use symphonia::core::probe::Hint;

use crate::media::SAMPLE_RATE;
use client_base::{ClientError, Result};

fn bad(why: impl std::fmt::Display) -> ClientError {
    ClientError::Local(format!("this is not a sound the app can play: {why}"))
}

/// A file extension that helps recognise a media type.
fn extension_of(media_type: &str) -> Option<&'static str> {
    Some(match media_type {
        "audio/mpeg" | "audio/mp3" => "mp3",
        "audio/ogg" | "audio/vorbis" | "audio/opus" | "application/ogg" => "ogg",
        "audio/flac" | "audio/x-flac" => "flac",
        "audio/wav" | "audio/x-wav" | "audio/wave" => "wav",
        "audio/aac" | "audio/mp4" | "audio/x-m4a" => "m4a",
        "audio/webm" => "webm",
        _ => return None,
    })
}

/// The media type a file name suggests, for the kinds of sound files that are common.
pub fn media_type_for_sound(file_name: &str) -> Option<&'static str> {
    Some(match file_name.rsplit('.').next()?.to_ascii_lowercase().as_str() {
        "mp3" => "audio/mpeg",
        "ogg" | "oga" => "audio/ogg",
        "opus" => "audio/opus",
        "flac" => "audio/flac",
        "wav" | "wave" => "audio/wav",
        "aac" => "audio/aac",
        "m4a" | "mp4" => "audio/mp4",
        "weba" | "webm" => "audio/webm",
        _ => return None,
    })
}

/// Decodes a whole sound to 48 kHz mono samples. There is no length limit; a long file is a lot of memory.
pub fn decode(bytes: &[u8], media_type: &str) -> Result<Vec<i16>> {
    let mut hint = Hint::new();
    if let Some(ext) = extension_of(media_type) {
        hint.with_extension(ext);
    }
    let stream = MediaSourceStream::new(Box::new(Cursor::new(bytes.to_vec())), Default::default());
    let probed = symphonia::default::get_probe().format(&hint, stream, &FormatOptions::default(), &MetadataOptions::default()).map_err(bad)?;
    let mut format = probed.format;
    let track = format.tracks().iter().find(|t| t.codec_params.codec != CODEC_TYPE_NULL).ok_or_else(|| bad("it has no audio in it"))?.clone();
    let track_id = track.id;
    let mut mono: Vec<f32> = Vec::new();
    let mut rate = track.codec_params.sample_rate.unwrap_or(SAMPLE_RATE);

    if track.codec_params.codec == CODEC_TYPE_OPUS {
        // Opus is decoded by libopus (the codec the calls use); the container is read here.
        let channels = track.codec_params.channels.map_or(2, |c| c.count().clamp(1, 2));
        let mut decoder = opus::Decoder::new(48_000, if channels == 1 { opus::Channels::Mono } else { opus::Channels::Stereo }).map_err(bad)?;
        rate = 48_000;
        let mut out = vec![0i16; 5760 * channels];
        loop {
            let packet = match format.next_packet() {
                Ok(p) => p,
                Err(SymError::IoError(_) | SymError::ResetRequired) => break,
                Err(e) => return Err(bad(e)),
            };
            if packet.track_id() != track_id {
                continue;
            }
            let Ok(n) = decoder.decode(packet.buf(), &mut out, false) else { continue };
            for frame in out.chunks(channels).take(n) {
                mono.push(frame.iter().map(|s| f32::from(*s)).sum::<f32>() / channels as f32 / 32768.0);
            }
        }
    } else {
        let mut decoder = symphonia::default::get_codecs().make(&track.codec_params, &DecoderOptions::default()).map_err(bad)?;
        loop {
            let packet = match format.next_packet() {
                Ok(p) => p,
                Err(SymError::IoError(_) | SymError::ResetRequired) => break,
                Err(e) => return Err(bad(e)),
            };
            if packet.track_id() != track_id {
                continue;
            }
            match decoder.decode(&packet) {
                Ok(audio) => {
                    let spec = *audio.spec();
                    rate = spec.rate;
                    let channels = spec.channels.count().max(1);
                    let mut buf = SampleBuffer::<f32>::new(audio.capacity() as u64, spec);
                    buf.copy_interleaved_ref(audio);
                    for frame in buf.samples().chunks(channels) {
                        mono.push(frame.iter().sum::<f32>() / channels as f32);
                    }
                }
                // A damaged packet is skipped; the rest still plays.
                Err(SymError::DecodeError(_)) => continue,
                Err(SymError::IoError(_) | SymError::ResetRequired) => break,
                Err(e) => return Err(bad(e)),
            }
        }
    }
    if mono.is_empty() {
        return Err(bad("nothing could be read from it"));
    }
    Ok(resample(&mono, rate).into_iter().map(|s| (s * 32768.0).clamp(-32768.0, 32767.0) as i16).collect())
}

/// Linear resampling to the calls' rate (good enough for short effects; voice-quality, not studio).
fn resample(samples: &[f32], from: u32) -> Vec<f32> {
    if from == SAMPLE_RATE || from == 0 {
        return samples.to_vec();
    }
    let step = f64::from(from) / f64::from(SAMPLE_RATE);
    let count = (samples.len() as f64 / step) as usize;
    (0..count)
        .map(|i| {
            let at = i as f64 * step;
            let (a, frac) = (at as usize, (at - at.floor()) as f32);
            let x = samples.get(a).copied().unwrap_or(0.0);
            let y = samples.get(a + 1).copied().unwrap_or(x);
            x + (y - x) * frac
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 16-bit PCM WAV file in memory.
    fn wav(rate: u32, channels: u16, frames: &[(i16, i16)]) -> Vec<u8> {
        let data: Vec<u8> = frames.iter().flat_map(|(l, r)| if channels == 1 { l.to_le_bytes().to_vec() } else { [l.to_le_bytes(), r.to_le_bytes()].concat() }).collect();
        let mut out = b"RIFF".to_vec();
        out.extend(((36 + data.len()) as u32).to_le_bytes());
        out.extend(b"WAVEfmt ");
        out.extend(16u32.to_le_bytes());
        out.extend(1u16.to_le_bytes());
        out.extend(channels.to_le_bytes());
        out.extend(rate.to_le_bytes());
        out.extend((rate * u32::from(channels) * 2).to_le_bytes());
        out.extend((channels * 2).to_le_bytes());
        out.extend(16u16.to_le_bytes());
        out.extend(b"data");
        out.extend((data.len() as u32).to_le_bytes());
        out.extend(data);
        out
    }

    #[test]
    fn a_wav_is_made_mono_and_48_khz() {
        // One second of a 44.1 kHz stereo tone, left loud and right silent.
        let frames: Vec<(i16, i16)> = (0..44_100).map(|i| (((i as f32 / 20.0).sin() * 20_000.0) as i16, 0)).collect();
        let pcm = decode(&wav(44_100, 2, &frames), "audio/wav").unwrap();
        assert!((pcm.len() as i64 - 48_000).abs() < 10, "a second stays a second: {}", pcm.len());
        let peak = pcm.iter().map(|s| s.unsigned_abs()).max().unwrap();
        assert!((9_000..11_000).contains(&peak), "the two channels are averaged: {peak}");
        // Already 48 kHz mono comes through unchanged.
        let same = decode(&wav(48_000, 1, &[(100, 0), (200, 0), (-300, 0)]), "audio/wav").unwrap();
        assert_eq!(same, vec![100, 200, -300]);
    }

    #[test]
    fn what_is_not_a_sound_is_refused_in_words() {
        assert!(decode(b"not audio at all, just words", "audio/mpeg").is_err());
        assert!(decode(&[], "audio/ogg").is_err());
        assert_eq!(media_type_for_sound("honk.MP3"), Some("audio/mpeg"));
        assert_eq!(media_type_for_sound("a.opus"), Some("audio/opus"));
        assert_eq!(media_type_for_sound("a.txt"), None);
    }
}
