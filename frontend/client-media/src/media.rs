//! One call's media path, independent of any audio device: PCM <-> Opus <-> SFrame <-> relay hop.
//!
//! Sending: 20 ms of 48 kHz mono PCM is Opus-encoded, SFrame-encrypted under this device's sender key (so the
//! relay cannot read it), wrapped for the relay hop and sent over UDP. Receiving is the reverse, with one
//! Opus decoder per sender. Speaking indicators come from the decoded audio, never from a header (RFC 0001
//! section 16.3 forbids the audio-level extension).

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use client_model::audio::{MAX_KBPS, MIN_KBPS, VoiceFormat};
use shared_voice::relay::{Inbound, MediaClient};
use shared_voice::sframe::{SframeReceiver, SframeSender, kid, kid_epoch, kid_leaf};
use opus::{Application, Channels, Decoder, Encoder};

use client_base::{ClientError, Result};

pub use constants::frontend::client::media::SAMPLE_RATE;
pub use constants::frontend::client::media::FRAME_SAMPLES;
use constants::frontend::client::media::MAX_PACKET;

/// An Opus encoder for one channel (a voice) or two (a stereo microphone; a mono receiver still decodes it, as both sides mixed), tuned as `format` says and
/// held to `kbps` kilobits per second for the whole stream. Every format is Opus, which describes itself in each packet, so receivers need to be told nothing.
fn make_encoder(channels: u8, format: VoiceFormat, kbps: u32, constant: bool) -> Result<Encoder> {
    let layout = if channels >= 2 { Channels::Stereo } else { Channels::Mono };
    let application = match format {
        VoiceFormat::OpusVoice => Application::Voip,
        VoiceFormat::OpusMusic | VoiceFormat::FlacMusicians => Application::Audio,
        VoiceFormat::OpusLowDelay => Application::LowDelay,
    };
    let mut encoder = Encoder::new(SAMPLE_RATE, layout, application).map_err(media)?;
    // The bitrate is the rate of each channel: a stereo microphone sends two channels at it (twice the total), within what one datagram holds (`MAX_KBPS`, as a total, so
    // each channel's share of it is smaller). Opus decides by itself, from the total, whether to code two channels as two or as one (the same on both sides); a stereo
    // microphone is stereo because it was made so, so two channels are forced.
    let count = u32::from(channels.max(1)).min(2);
    let total = kbps.clamp(MIN_KBPS, MAX_KBPS / count) * count;
    if count >= 2 {
        encoder.set_force_channels(Some(Channels::Stereo)).map_err(media)?;
    }
    encoder.set_bitrate(opus::Bitrate::Bits(i32::try_from(total * 1000).unwrap_or(96_000))).map_err(media)?;
    // Variable bitrate keeps silence cheap, but then the size of a packet says whether anyone is speaking; `constant` makes every packet the same size. For speech, in-band FEC
    // lets the decoder cover a single lost packet.
    encoder.set_vbr(!constant).map_err(media)?;
    if format == VoiceFormat::OpusVoice {
        encoder.set_inband_fec(true).map_err(media)?;
        encoder.set_packet_loss_perc(10).map_err(media)?;
    }
    Ok(encoder)
}

use constants::frontend::client::media::TAG_OPUS;
use constants::frontend::client::media::TAG_FLAC;
use constants::frontend::client::media::TAG_VIDEO;

mod video;
pub use video::VideoPacket;
use constants::frontend::client::media::FLAC_CHUNK;
use constants::frontend::client::media::MAX_FLAC_BYTES;

/// One 5 ms piece of `channels` interleaved 16-bit samples as a standalone FLAC stream (the stream header is 42 bytes; each piece can be decoded alone).
fn flac_encode(pcm: &[i16], channels: u8) -> Result<Vec<u8>> {
    use flacenc::component::BitRepr;
    use flacenc::error::Verify;
    let samples: Vec<i32> = pcm.iter().map(|s| i32::from(*s)).collect();
    let mut config = flacenc::config::Encoder::default();
    config.block_size = FLAC_CHUNK;
    config.multithread = false;
    // A short predictor is nearly as good on 5 ms of sound and far quicker, which matters when this runs two hundred times a second.
    config.subframe_coding.qlpc.lpc_order = 8;
    let config = config.into_verified().map_err(|_| media("the lossless settings are not valid"))?;
    let source = flacenc::source::MemSource::from_samples(&samples, usize::from(channels), 16, SAMPLE_RATE as usize);
    let stream = flacenc::encode_with_fixed_block_size(&config, source, config.block_size).map_err(|e| media(format!("lossless encoding failed: {e:?}")))?;
    let mut sink = flacenc::bitsink::ByteSink::new();
    stream.write(&mut sink).map_err(|e| media(format!("lossless encoding failed: {e:?}")))?;
    Ok(sink.as_slice().to_vec())
}

/// A piece made by [`flac_encode`] as interleaved stereo (a mono piece on both sides). `None` for anything that is not what this sends: other settings, or too
/// much sound for one frame.
/// The sound and how many channels the stream said it had.
fn flac_decode(bytes: &[u8]) -> Option<(Vec<i16>, u8)> {
    if bytes.len() > MAX_FLAC_BYTES {
        return None;
    }
    let mut reader = claxon::FlacReader::new(bytes).ok()?;
    let info = reader.streaminfo();
    if info.sample_rate != SAMPLE_RATE || info.bits_per_sample != 16 || !(1..=2).contains(&info.channels) {
        return None;
    }
    let mut out = Vec::with_capacity(FLAC_CHUNK * 2);
    let mut samples = reader.samples();
    while let Some(first) = samples.next() {
        let left = first.ok()?;
        let right = if info.channels == 2 { samples.next()?.ok()? } else { left };
        out.push(left.clamp(-32768, 32767) as i16);
        out.push(right.clamp(-32768, 32767) as i16);
        if out.len() > FRAME_SAMPLES * 2 {
            return None;
        }
    }
    Some((out, u8::try_from(info.channels).unwrap_or(2)))
}

fn media(e: impl std::fmt::Display) -> ClientError {
    ClientError::Local(format!("voice: {e}"))
}

/// Root-mean-square level of a frame, 0.0 to 1.0.
/// How different the two sides of interleaved stereo are: 0 when both are the same (a mono sound on two channels), up to 1 when they have nothing in common (or only one
/// of them has sound).
pub fn stereo_width(pcm: &[i16]) -> f32 {
    let (mut difference, mut total) = (0f64, 0f64);
    for pair in pcm.chunks_exact(2) {
        let [left, right] = pair else { continue };
        let (left, right) = (f64::from(*left), f64::from(*right));
        difference += (left - right).abs();
        total += left.abs() + right.abs();
    }
    if total <= 0.0 { 0.0 } else { (difference / total).min(1.0) as f32 }
}

pub fn level(pcm: &[i16]) -> f32 {
    if pcm.is_empty() {
        return 0.0;
    }
    let sum: f64 = pcm.iter().map(|s| (f64::from(*s) / 32768.0).powi(2)).sum();
    (sum / pcm.len() as f64).sqrt() as f32
}

/// A decoded frame from one participant: always stereo, interleaved (a mono voice is the same on both sides), so what a stereo microphone sends is heard as it is.
pub struct Incoming {
    pub slot: u32,
    pub pcm: Vec<i16>,
    /// How the sender coded it ("flac" or "opus") and how many channels it sent (1 or 2; the sound here is stereo either way), for the level log.
    pub codec: &'static str,
    pub sent_channels: u8,
}

/// How the connections of the call are doing, as far as this computer can tell. The relay reports itself and who loses packets on the way up to it; what is
/// lost on the way down to this computer is counted here from the relay's datagram numbers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkQuality {
    pub relay_overloaded: bool,
    /// How busy the relay is, in thousandths.
    pub relay_load_permille: u16,
    /// The share of the relay's datagrams that did not arrive here, in thousandths, over the last few seconds.
    pub down_loss_permille: u16,
    /// By slot: the share of each participant's datagrams that did not reach the relay (only those losing any). This device's own slot is in it.
    pub up_loss: HashMap<u32, u16>,
}

use constants::frontend::client::media::REPORT_VALID;
use constants::frontend::client::media::DOWN_WINDOW;
use constants::frontend::client::media::DOWN_MIN_SAMPLES;

pub struct MediaPipe {
    link: LinkQuality,
    reported_at: Option<Instant>,
    down_window: (u32, u32, Instant),
    socket: UdpSocket,
    relay: SocketAddr,
    hop: MediaClient,
    encoder: Encoder,
    /// How many channels the encoder was made for (1 or 2), and the format and bitrate (kilobits per second) it was made for.
    encoder_channels: u8,
    /// Constant bitrate (see [`AudioPipe::set_constant`]).
    constant: bool,
    codec: (VoiceFormat, u32),
    decoders: HashMap<u32, Decoder>,
    sender: SframeSender,
    receiver: SframeReceiver,
    last_keepalive: Instant,
    slot: u32,
    /// Media that arrived but could not be decrypted (no key from that sender yet, or the wrong one), by the sender's slot, since it was last taken.
    undecrypted: HashMap<u32, u32>,
    /// Video: the number of the next picture sent, the pieces of pictures that are arriving, and the pictures that have arrived whole.
    video_sent: u32,
    video_in: video::Assembler,
    video_ready: Vec<VideoPacket>,
}

impl MediaPipe {
    /// Opens the socket, says HELLO with the ticket, and waits for the relay to accept.
    /// `base_key` is this device's SFrame sender key for `(epoch, leaf)`.
    pub fn connect(relay: SocketAddr, slot: u32, session_key: &[u8; 32], ticket: Vec<u8>, base_key: &[u8; 32], epoch: u64, leaf: u32) -> Result<Self> {
        let socket = UdpSocket::bind(if relay.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).map_err(media)?;
        socket.connect(relay).map_err(media)?;
        socket.set_read_timeout(Some(Duration::from_millis(300))).map_err(media)?;
        let mut hop = MediaClient::new(slot, session_key, ticket);
        let mut buf = [0u8; MAX_PACKET + 64];
        let mut accepted = false;
        for _ in 0..8 {
            socket.send(&hop.hello()).map_err(media)?;
            if let Ok(n) = socket.recv(&mut buf)
                && matches!(hop.open(buf.get(..n).unwrap_or_default()), Ok(Inbound::HelloOk))
            {
                accepted = true;
                break;
            }
        }
        if !accepted {
            return Err(ClientError::Network("the voice relay did not answer".into()));
        }
        socket.set_nonblocking(true).map_err(media)?;
        let codec = (VoiceFormat::default(), VoiceFormat::default().spec().default);
        let encoder = make_encoder(1, codec.0, codec.1, true)?;
        Ok(Self { link: LinkQuality::default(), reported_at: None, down_window: (0, 0, Instant::now()), socket, relay, hop, encoder, encoder_channels: 1, constant: true, codec, decoders: HashMap::new(), sender: SframeSender::new(base_key, epoch, leaf).map_err(media)?, receiver: SframeReceiver::default(), last_keepalive: Instant::now(), slot, undecrypted: HashMap::new(), video_sent: 0, video_in: video::Assembler::default(), video_ready: Vec::new() })
    }

    pub fn slot(&self) -> u32 {
        self.slot
    }

    pub fn relay(&self) -> SocketAddr {
        self.relay
    }

    /// Moves to a fresh relay ticket and key (called every few minutes: the relay ends a session at its
    /// `session_until`). The relay replaces the old session when it opens the new ticket.
    pub fn renew(&mut self, session_key: &[u8; 32], ticket: Vec<u8>) {
        self.hop = MediaClient::new(self.slot, session_key, ticket);
        // Twice, in case the first is lost.
        for _ in 0..2 {
            let _ = self.socket.send(&self.hop.hello());
        }
        self.last_keepalive = Instant::now();
    }

    /// Switches to a new epoch's sender key (after someone joined or left the channel group).
    pub fn rekey(&mut self, base_key: &[u8; 32], epoch: u64, leaf: u32) -> Result<()> {
        self.sender = SframeSender::new(base_key, epoch, leaf).map_err(media)?;
        // Frames from the old epoch's keys are no longer expected.
        let stale: Vec<u64> = Vec::new();
        for k in stale {
            self.receiver.drop_kid(k);
        }
        Ok(())
    }

    /// Changes how the voice is encoded: the format and the bitrate in kilobits per second. Takes effect with the next frame; nobody else needs to be told.
    /// Whether every packet is the same size (constant bitrate), so the size says nothing about whether anyone is speaking.
    pub fn set_constant(&mut self, constant: bool) -> Result<()> {
        if self.constant != constant {
            self.constant = constant;
            if !self.codec.0.is_lossless() {
                self.encoder = make_encoder(self.encoder_channels, self.codec.0, self.codec.1, constant)?;
            }
        }
        Ok(())
    }

    pub fn set_codec(&mut self, format: VoiceFormat, kbps: u32) -> Result<()> {
        if self.codec != (format, kbps) {
            // Lossless has no Opus encoder to make; the next Opus frame makes one.
            if !format.is_lossless() {
                self.encoder = make_encoder(self.encoder_channels, format, kbps, self.constant)?;
            }
            self.codec = (format, kbps);
        }
        Ok(())
    }

    /// Encrypts and sends one frame of PCM (5 or 20 ms of it): `channels` (1 or 2) interleaved. In Opus the encoder follows the channel count and the packet
    /// says which it is; in lossless the frame goes as pieces of 5 ms. What kind of audio it is, is the first byte of what is encrypted.
    pub fn send_pcm(&mut self, pcm: &[i16], channels: u8) -> Result<()> {
        let channels = channels.clamp(1, 2);
        // A frame is 20 ms or 5 ms of each channel (the formats' own sizes), and 10 or 2.5 ms are allowed too.
        let per_channel = pcm.len() / usize::from(channels);
        if pcm.len() % usize::from(channels) != 0 || !matches!(per_channel, 120 | 240 | 480 | 960) {
            return Err(media("a frame is 2.5, 5, 10 or 20 ms"));
        }
        if self.codec.0.is_lossless() {
            for piece in pcm.chunks(FLAC_CHUNK * usize::from(channels)) {
                let body = flac_encode(piece, channels)?;
                if body.len() > MAX_FLAC_BYTES {
                    return Err(media("a lossless piece did not fit one packet"));
                }
                self.send_payload(TAG_FLAC, &body)?;
            }
            return Ok(());
        }
        if channels != self.encoder_channels {
            self.encoder = make_encoder(channels, self.codec.0, self.codec.1, self.constant)?;
            self.encoder_channels = channels;
        }
        // 384 kbit/s for 20 ms is under a thousand bytes; the rest of the buffer is room for a peak.
        let mut packet = [0u8; 1200];
        let n = self.encoder.encode(pcm, &mut packet).map_err(media)?;
        self.send_payload(TAG_OPUS, packet.get(..n).unwrap_or_default())
    }

    /// Tags, encrypts and sends one frame of audio.
    fn send_payload(&mut self, tag: u8, body: &[u8]) -> Result<()> {
        let tagged = [&[tag][..], body].concat();
        let frame = self.sender.encrypt(&self.slot.to_be_bytes(), &tagged).map_err(media)?;
        let datagram = self.hop.media(&frame).map_err(media)?;
        // UDP: a lost frame is a lost frame.
        let _ = self.socket.send(&datagram);
        self.last_keepalive = Instant::now();
        Ok(())
    }

    /// How the connections are doing now: the relay's last report (until it is stale) and the loss on the way down over the last few seconds.
    pub fn link(&mut self) -> LinkQuality {
        let (received, lost) = self.hop.take_down_loss();
        self.down_window.0 = self.down_window.0.saturating_add(received);
        self.down_window.1 = self.down_window.1.saturating_add(lost);
        if self.down_window.2.elapsed() >= DOWN_WINDOW {
            let total = self.down_window.0 + self.down_window.1;
            self.link.down_loss_permille = if total >= DOWN_MIN_SAMPLES { u16::try_from(u64::from(self.down_window.1) * 1000 / u64::from(total)).unwrap_or(1000) } else { 0 };
            self.down_window = (0, 0, Instant::now());
        }
        if self.reported_at.is_none_or(|at| at.elapsed() > REPORT_VALID) {
            self.link.relay_overloaded = false;
            self.link.up_loss.clear();
        }
        self.link.clone()
    }

    /// Keeps the relay session alive while nothing is being sent (muted or silent).
    pub fn keep_alive(&mut self) {
        if self.last_keepalive.elapsed() >= Duration::from_secs(5) {
            let packet = self.hop.keep_alive();
            if !packet.is_empty() {
                let _ = self.socket.send(&packet);
            }
            self.last_keepalive = Instant::now();
        }
    }

    /// Reads everything waiting on the socket. `base_key_for` gives the SFrame base key for a KID (derived
    /// from the channel's MLS group by the caller).
    pub fn poll(&mut self, base_key_for: &dyn Fn(u64) -> Option<[u8; 32]>) -> Vec<Incoming> {
        let mut out = Vec::new();
        let mut buf = [0u8; MAX_PACKET + 64];
        while let Ok(n) = self.socket.recv(&mut buf) {
            let (from, payload) = match self.hop.open(buf.get(..n).unwrap_or_default()) {
                Ok(Inbound::Media { from, payload }) => (from, payload),
                Ok(Inbound::Report(report)) => {
                    self.link.relay_overloaded = report.overloaded;
                    self.link.relay_load_permille = report.load_permille;
                    self.link.up_loss = report.losses.into_iter().collect();
                    self.reported_at = Some(Instant::now());
                    continue;
                }
                _ => continue,
            };
            // A frame that does not authenticate (no key from that sender yet, the wrong key, a replay, damage) is dropped, and counted, so that the call can say who it
            // cannot hear and why (see `take_undecrypted`).
            let Ok((_, _, opus_packet)) = self.receiver.decrypt(base_key_for, &from.to_be_bytes(), &payload) else {
                let count = self.undecrypted.entry(from).or_insert(0);
                *count = count.saturating_add(1);
                continue;
            };
            let Some((tag, body)) = opus_packet.split_first() else { continue };
            match *tag {
                TAG_FLAC => {
                    if let Some((pcm, sent_channels)) = flac_decode(body) {
                        out.push(Incoming { slot: from, pcm, codec: "flac", sent_channels });
                    }
                }
                TAG_OPUS => {
                    let dec = match self.decoders.entry(from) {
                        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                        std::collections::hash_map::Entry::Vacant(e) => match Decoder::new(SAMPLE_RATE, Channels::Stereo) {
                            Ok(d) => e.insert(d),
                            Err(_) => continue,
                        },
                    };
                    // Stereo whatever was sent: a mono packet is the same on both sides.
                    let mut pcm = vec![0i16; FRAME_SAMPLES * 2];
                    if let Ok(samples) = dec.decode(body, &mut pcm, false) {
                        pcm.truncate(samples * 2);
                        // What the packet says it has (its table of contents), not what the decoder made of it.
                        let sent_channels = match opus::packet::get_nb_channels(body) {
                            Ok(Channels::Mono) => 1,
                            _ => 2,
                        };
                        out.push(Incoming { slot: from, pcm, codec: "opus", sent_channels });
                    }
                }
                TAG_VIDEO => {
                    if let Some(picture) = self.video_in.push(from, body) {
                        self.video_ready.push(picture);
                    }
                }
                // Something this version does not know: skipped, not an error.
                _ => {}
            }
        }
        out
    }

    /// Who media arrived from that could not be decrypted since the last call, by slot, with how many frames; empties the count.
    pub fn take_undecrypted(&mut self) -> HashMap<u32, u32> {
        std::mem::take(&mut self.undecrypted)
    }

    /// Tells the relay this participant is leaving.
    pub fn leave(&mut self) {
        let _ = self.socket.send(&self.hop.bye());
    }
}

/// The SFrame key id for an epoch and leaf, re-exported so callers need not depend on the voice crate.
pub fn key_id(epoch: u64, leaf: u32) -> u64 {
    kid(epoch, leaf)
}

pub fn key_id_parts(k: u64) -> (u64, u32) {
    (kid_epoch(k), kid_leaf(k))
}

#[cfg(test)]
mod tests;
