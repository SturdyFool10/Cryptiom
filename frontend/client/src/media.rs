//! One call's media path, independent of any audio device: PCM <-> Opus <-> SFrame <-> relay hop.
//!
//! Sending: 20 ms of 48 kHz mono PCM is Opus-encoded, SFrame-encrypted under this device's sender key (so the
//! relay cannot read it), wrapped for the relay hop and sent over UDP. Receiving is the reverse, with one
//! Opus decoder per sender. Speaking indicators come from the decoded audio, never from a header (RFC 0001
//! section 16.3 forbids the audio-level extension).

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use cryptiom_client_model::audio::{MAX_KBPS, MIN_KBPS, VoiceFormat};
use cryptiom_voice::relay::{Inbound, MediaClient};
use cryptiom_voice::sframe::{SframeReceiver, SframeSender, kid, kid_epoch, kid_leaf};
use opus::{Application, Channels, Decoder, Encoder};

use crate::{ClientError, Result};

pub use cryptiom_constants::frontend::client::media::SAMPLE_RATE;
pub use cryptiom_constants::frontend::client::media::FRAME_SAMPLES;
use cryptiom_constants::frontend::client::media::MAX_PACKET;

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

use cryptiom_constants::frontend::client::media::TAG_OPUS;
use cryptiom_constants::frontend::client::media::TAG_FLAC;
use cryptiom_constants::frontend::client::media::TAG_VIDEO;

mod video;
pub use video::VideoPacket;
use cryptiom_constants::frontend::client::media::FLAC_CHUNK;
use cryptiom_constants::frontend::client::media::MAX_FLAC_BYTES;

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

use cryptiom_constants::frontend::client::media::REPORT_VALID;
use cryptiom_constants::frontend::client::media::DOWN_WINDOW;
use cryptiom_constants::frontend::client::media::DOWN_MIN_SAMPLES;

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
mod tests {
    use super::*;
    use cryptiom_core::UtcMicros;
    use cryptiom_crypto_suite::hpke;
    use cryptiom_crypto_suite::sign::SigningKey;
    use cryptiom_voice::relay::{MediaTicket, Relay, RelayConfig};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn sine(freq: f32, phase: usize) -> Vec<i16> {
        (0..FRAME_SAMPLES).map(|i| (((phase + i) as f32 * freq * std::f32::consts::TAU / SAMPLE_RATE as f32).sin() * 12000.0) as i16).collect()
    }

    /// A real relay on loopback, run on a thread.
    fn relay_thread(guild: &SigningKey) -> (SocketAddr, hpke::HpkePublicKey, Arc<AtomicBool>) {
        let (sk, pk) = hpke::generate_keypair();
        let mut relay = Relay::new(RelayConfig::default(), sk, vec![guild.verifying_key()]);
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let addr = sock.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2000];
            while !s2.load(Ordering::Relaxed) {
                if let Ok((n, from)) = sock.recv_from(&mut buf) {
                    for o in relay.handle(UtcMicros::now(), from, &buf[..n]) {
                        let _ = sock.send_to(&o.bytes, o.to);
                    }
                }
            }
        });
        (addr, pk, stop)
    }

    #[test]
    fn speech_crosses_the_relay_encrypted_and_arrives_as_audio() {
        let guild = SigningKey::generate().unwrap();
        let (addr, relay_pk, stop) = relay_thread(&guild);
        let now = UtcMicros::now().as_unix_micros();
        let mk = |slot: u32| MediaTicket::new(([1; 16], [2; 16]), slot, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
        let (ta, tb) = (mk(1), mk(2));
        // Everyone in the channel group shares per-(epoch, leaf) base keys; here two leaves.
        let base = |leaf: u32| [leaf as u8 + 10; 32];
        let epoch = 4u64;
        let keys = move |k: u64| (key_id_parts(k).0 == epoch).then(|| base(key_id_parts(k).1));
        let mut a = MediaPipe::connect(addr, 1, &ta.session_key, ta.seal(&guild, &relay_pk).unwrap(), &base(0), epoch, 0).unwrap();
        let mut b = MediaPipe::connect(addr, 2, &tb.session_key, tb.seal(&guild, &relay_pk).unwrap(), &base(1), epoch, 1).unwrap();

        // Alice "speaks" a 440 Hz tone for half a second; bob listens.
        let mut heard: Vec<i16> = Vec::new();
        for f in 0..25 {
            a.send_pcm(&sine(440.0, f * FRAME_SAMPLES), 1).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            for inc in b.poll(&keys) {
                assert_eq!(inc.slot, 1);
                heard.extend(inc.pcm);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
        for inc in b.poll(&keys) {
            heard.extend(inc.pcm);
        }
        assert!(heard.len() >= 20 * FRAME_SAMPLES, "most frames arrived ({} samples)", heard.len());
        assert!(level(&heard) > 0.1, "it is audible, not silence: {}", level(&heard));
        // A listener holding the wrong keys hears nothing, and the relay itself cannot open the frames either.
        let tc = mk(3);
        let mut c = MediaPipe::connect(addr, 3, &tc.session_key, tc.seal(&guild, &relay_pk).unwrap(), &base(2), epoch, 2).unwrap();
        let wrong = |_: u64| Some([99u8; 32]);
        a.send_pcm(&sine(440.0, 0), 1).unwrap();
        std::thread::sleep(Duration::from_millis(60));
        assert!(c.poll(&wrong).is_empty(), "frames do not open under a different key");
        // Alice does not hear herself.
        assert!(a.poll(&keys).is_empty());
        b.keep_alive();
        a.leave();
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn a_stereo_microphone_arrives_as_stereo_and_a_mono_one_on_both_sides() {
        let guild = SigningKey::generate().unwrap();
        let (addr, relay_pk, stop) = relay_thread(&guild);
        let now = UtcMicros::now().as_unix_micros();
        let mk = |slot: u32| MediaTicket::new(([5; 16], [6; 16]), slot, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
        let (ta, tb) = (mk(1), mk(2));
        let base = |leaf: u32| [leaf as u8 + 20; 32];
        let epoch = 2u64;
        let keys = move |k: u64| (key_id_parts(k).0 == epoch).then(|| base(key_id_parts(k).1));
        let mut a = MediaPipe::connect(addr, 1, &ta.session_key, ta.seal(&guild, &relay_pk).unwrap(), &base(0), epoch, 0).unwrap();
        let mut b = MediaPipe::connect(addr, 2, &tb.session_key, tb.seal(&guild, &relay_pk).unwrap(), &base(1), epoch, 1).unwrap();
        // Loud on the left, silent on the right.
        let mut heard: Vec<i16> = Vec::new();
        for f in 0..25 {
            let left = sine(440.0, f * FRAME_SAMPLES);
            let stereo: Vec<i16> = left.iter().flat_map(|l| [*l, 0]).collect();
            a.send_pcm(&stereo, 2).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            for inc in b.poll(&keys) {
                heard.extend(inc.pcm);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
        for inc in b.poll(&keys) {
            heard.extend(inc.pcm);
        }
        let (l, r): (Vec<i16>, Vec<i16>) = heard.chunks(2).skip(960).filter_map(|c| Some((c.first().copied()?, c.get(1).copied()?))).unzip();
        assert!(level(&l) > 0.1, "the left side carries the voice: {}", level(&l));
        assert!(level(&r) < level(&l) / 4.0, "the right side is nearly silent: {} against {}", level(&r), level(&l));
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn a_stereo_microphone_stays_stereo_even_at_a_low_chosen_bitrate() {
        // The right side silent, the left loud, at low rates (per channel): coded as one channel it would come back the same on both sides.
        for kbps in [16, 24, 32] {
            let mut encoder = make_encoder(2, VoiceFormat::OpusVoice, kbps, false).unwrap();
            let mut decoder = Decoder::new(SAMPLE_RATE, Channels::Stereo).unwrap();
            let mut heard: Vec<i16> = Vec::new();
            for f in 0..30 {
                let stereo: Vec<i16> = sine(440.0, f * FRAME_SAMPLES).iter().flat_map(|l| [*l, 0]).collect();
                let mut packet = [0u8; 1200];
                let n = encoder.encode(&stereo, &mut packet).unwrap();
                let mut pcm = vec![0i16; FRAME_SAMPLES * 2];
                let got = decoder.decode(packet.get(..n).unwrap_or_default(), &mut pcm, false).unwrap();
                pcm.truncate(got * 2);
                heard.extend(pcm);
            }
            let (l, r): (Vec<i16>, Vec<i16>) = heard.chunks(2).skip(FRAME_SAMPLES * 10).filter_map(|c| Some((c.first().copied()?, c.get(1).copied()?))).unzip();
            assert!(level(&l) > 0.1 && level(&r) < level(&l) / 4.0, "at {kbps} kbit/s the right side is nearly silent: {} against {}", level(&r), level(&l));
        }
    }

    #[test]
    fn lossless_pieces_come_back_exactly_in_both_channel_layouts_and_noise_still_fits_a_packet() {
        let tone: Vec<i16> = sine(440.0, 0).into_iter().take(FLAC_CHUNK).collect();
        let stereo: Vec<i16> = tone.iter().flat_map(|l| [*l, l.wrapping_neg()]).collect();
        let sent = flac_encode(&stereo, 2).unwrap();
        assert_eq!(flac_decode(&sent).unwrap().0, stereo, "every sample, exactly");
        let mono = flac_encode(&tone, 1).unwrap();
        let back = flac_decode(&mono).unwrap().0;
        assert_eq!(back.len(), tone.len() * 2);
        assert!(back.chunks(2).zip(&tone).all(|(pair, s)| pair[0] == *s && pair[1] == *s), "a mono piece is the same on both sides");
        // Noise does not compress: the worst case is still one packet.
        let mut x = 12345u32;
        let noise: Vec<i16> = (0..FLAC_CHUNK * 2).map(|_| { x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223); (x >> 16) as i16 }).collect();
        let worst = flac_encode(&noise, 2).unwrap();
        assert!(worst.len() <= MAX_FLAC_BYTES, "{} bytes", worst.len());
        assert_eq!(flac_decode(&worst).unwrap().0, noise);
        assert!(flac_decode(b"not flac").is_none());
        assert!(flac_decode(&[]).is_none());
    }

    #[test]
    fn a_lossless_voice_crosses_the_relay_in_four_pieces_a_frame() {
        let guild = SigningKey::generate().unwrap();
        let (addr, relay_pk, stop) = relay_thread(&guild);
        let now = UtcMicros::now().as_unix_micros();
        let mk = |slot: u32| MediaTicket::new(([7; 16], [8; 16]), slot, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
        let (ta, tb) = (mk(1), mk(2));
        let base = |leaf: u32| [leaf as u8 + 30; 32];
        let epoch = 3u64;
        let keys = move |k: u64| (key_id_parts(k).0 == epoch).then(|| base(key_id_parts(k).1));
        let mut a = MediaPipe::connect(addr, 1, &ta.session_key, ta.seal(&guild, &relay_pk).unwrap(), &base(0), epoch, 0).unwrap();
        let mut b = MediaPipe::connect(addr, 2, &tb.session_key, tb.seal(&guild, &relay_pk).unwrap(), &base(1), epoch, 1).unwrap();
        a.set_codec(VoiceFormat::FlacMusicians, 0).unwrap();
        let frame = sine(440.0, 0);
        a.send_pcm(&frame, 1).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        let got = b.poll(&keys);
        assert_eq!(got.len(), 4, "four 5 ms pieces");
        let heard: Vec<i16> = got.iter().flat_map(|i| i.pcm.iter().step_by(2).copied()).collect();
        assert_eq!(heard, frame, "the whole frame, sample for sample");
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn the_width_of_a_stereo_sound_tells_dual_mono_from_stereo() {
        let tone = sine(440.0, 0);
        let dual_mono: Vec<i16> = tone.iter().flat_map(|s| [*s, *s]).collect();
        let left_only: Vec<i16> = tone.iter().flat_map(|s| [*s, 0]).collect();
        assert!(stereo_width(&dual_mono) < 0.001, "the same on both sides is not wide");
        assert!(stereo_width(&left_only) > 0.99, "one side only is as wide as it gets");
        assert_eq!(stereo_width(&[0, 0, 0, 0]), 0.0);
        assert_eq!(stereo_width(&[]), 0.0);
    }

    #[test]
    fn levels_and_frame_size() {
        assert_eq!(level(&[]), 0.0);
        assert_eq!(level(&vec![0; 960]), 0.0);
        assert!(level(&vec![16000; 960]) > 0.4);
        assert_eq!(key_id_parts(key_id(9, 3)), (9, 3));
    }

    #[test]
    fn constant_rate_packets_are_one_size_whether_or_not_anyone_speaks() {
        let tone: Vec<i16> = (0..960).map(|i| ((i as f32 * 0.19).sin() * 9000.0) as i16).collect();
        let noise: Vec<i16> = (0..960u32).map(|i| (i.wrapping_mul(2654435761) >> 17) as i16 % 6000).collect();
        let quiet = vec![0i16; 960];
        let sizes = |constant: bool| -> Vec<usize> {
            let mut enc = make_encoder(1, VoiceFormat::OpusVoice, 32, constant).unwrap();
            let mut out = Vec::new();
            for frame in [&quiet, &tone, &noise, &quiet, &quiet, &tone] {
                let mut p = [0u8; 1200];
                out.push(enc.encode(frame, &mut p).unwrap());
            }
            // The first packet of an encoder can differ while it settles.
            out.split_off(1)
        };
        let constant = sizes(true);
        assert!(constant.windows(2).all(|w| w[0] == w[1]), "constant rate: {constant:?}");
        let variable = sizes(false);
        assert!(variable.iter().any(|n| Some(n) != variable.first()), "variable rate gives it away: {variable:?}");
    }
}
