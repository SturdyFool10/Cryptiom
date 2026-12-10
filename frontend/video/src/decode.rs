//! The worker: reads the file, decodes picture and sound with FFmpeg, and hands them on.

use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use ffmpeg_next as ffmpeg;
use ffmpeg::format::{self, Pixel};
use ffmpeg::media::Type;
use ffmpeg::software::scaling;
use ffmpeg::util::frame;
use ffmpeg::{codec, filter};

use crate::audio::{Output, Ring};
use crate::hw;
use crate::stream::{Opener, StreamSource};
use crate::{Command, Cue, Frame, Info, Shared, State, Tags, Track, lock};

use cryptiom_constants::frontend::video::decode::MAX_QUEUED_FRAMES;
use cryptiom_constants::frontend::video::decode::MAX_QUEUED_AUDIO;
use cryptiom_constants::frontend::video::decode::MAX_WIDTH;
use cryptiom_constants::frontend::video::decode::MAX_HEIGHT;
use cryptiom_constants::frontend::video::decode::COVER_HEIGHT;

fn err(what: &str) -> impl Fn(ffmpeg::Error) -> String + '_ {
    move |e| format!("{what}: {e}")
}

fn seconds(timestamp: i64, base: ffmpeg::Rational) -> f64 {
    timestamp as f64 * f64::from(base.numerator()) / f64::from(base.denominator().max(1))
}

/// The filter that makes decoded sound what the device takes (stereo, 32-bit float, its rate), slowed or sped up by `tempo` without changing its pitch.
fn tempo_spec(tempo: f64) -> String {
    if (tempo - 1.0).abs() < 1e-3 {
        return "anull".to_owned();
    }
    // One `atempo` does 0.5 to 2; outside that, several in a row.
    let mut parts = Vec::new();
    let mut left = tempo.clamp(0.1, 8.0);
    while left < 0.5 {
        parts.push("atempo=0.5".to_owned());
        left /= 0.5;
    }
    while left > 2.0 {
        parts.push("atempo=2.0".to_owned());
        left /= 2.0;
    }
    parts.push(format!("atempo={left:.4}"));
    parts.join(",")
}

/// How many channels the sound is made with for a device of `device_channels`: its own count where there is a usual layout for it (mono, stereo, quad, 5.1, 7.1),
/// else stereo.
pub(crate) fn media_channels(device_channels: u16) -> u16 {
    match device_channels {
        1 | 2 | 4 | 6 | 8 => device_channels,
        _ => 2,
    }
}

fn media_layout(channels: u16) -> ffmpeg::ChannelLayout {
    match channels {
        1 => ffmpeg::ChannelLayout::MONO,
        4 => ffmpeg::ChannelLayout::QUAD,
        6 => ffmpeg::ChannelLayout::_5POINT1_BACK,
        8 => ffmpeg::ChannelLayout::_7POINT1,
        _ => ffmpeg::ChannelLayout::STEREO,
    }
}

fn audio_graph(decoder: &ffmpeg::decoder::Audio, stream_base: ffmpeg::Rational, tempo: f64, rate: u32, channels: u16) -> Result<filter::Graph, String> {
    let mut graph = filter::Graph::new();
    let layout = if decoder.channel_layout().is_empty() { ffmpeg::ChannelLayout::default(i32::from(decoder.channels())) } else { decoder.channel_layout() };
    let args = format!("time_base={}/{}:sample_rate={}:sample_fmt={}:channel_layout=0x{:x}", stream_base.numerator(), stream_base.denominator().max(1), decoder.rate(), decoder.format().name(), layout.bits());
    let source = filter::find("abuffer").ok_or("this FFmpeg has no abuffer filter")?;
    let sink = filter::find("abuffersink").ok_or("this FFmpeg has no abuffersink filter")?;
    graph.add(&source, "in", &args).map_err(err("cannot set up the sound filter"))?;
    graph.add(&sink, "out", "").map_err(err("cannot set up the sound filter"))?;
    {
        let mut out = graph.get("out").ok_or("the sound filter has no output")?;
        out.set_sample_format(format::Sample::F32(format::sample::Type::Packed));
        out.set_channel_layout(media_layout(channels));
        out.set_sample_rate(rate);
    }
    graph.output("in", 0).and_then(|p| p.input("out", 0)).and_then(|p| p.parse(&tempo_spec(tempo))).map_err(err("cannot build the sound filter"))?;
    graph.validate().map_err(err("cannot start the sound filter"))?;
    Ok(graph)
}

/// Where a video comes from.
pub(crate) enum Origin {
    /// A whole file, as it came (made into shared bytes by the worker).
    Bytes(Vec<u8>),
    /// A whole file in shared bytes.
    Memory(Arc<[u8]>),
    /// A source on the network, read as it plays.
    Stream(StreamSource),
}

/// What is being played: the open file, and the decoding of its picture and sound.
struct Session {
    input: format::context::Input,
    /// The sound, when it is a stream of its own (a video from the network usually keeps picture and sound apart).
    second: Option<format::context::Input>,
    video: Option<VideoPart>,
    audio: Option<AudioPart>,
    duration: f64,
}

struct VideoPart {
    index: usize,
    base: ffmpeg::Rational,
    decoder: ffmpeg::decoder::Video,
    scaler: Option<(scaling::Context, Pixel, u32, u32, u32, u32)>,
    /// Pictures may come from the graphics card, and are brought to memory first.
    hardware: bool,
}

struct AudioPart {
    /// Read from `Session::second`, not from the main input.
    second: bool,
    index: usize,
    base: ffmpeg::Rational,
    decoder: ffmpeg::decoder::Audio,
    graph: filter::Graph,
}

impl VideoPart {
    /// The decoded picture as RGBA, scaled down when it is big.
    fn to_frame(&mut self, decoded: &frame::Video, pts: f64, max_height: u32) -> Result<Frame, String> {
        let (w, h) = (decoded.width(), decoded.height());
        if w == 0 || h == 0 {
            return Err("an empty picture".into());
        }
        let k = (f64::from(MAX_WIDTH) / f64::from(w)).min(f64::from(max_height.clamp(120, MAX_HEIGHT)) / f64::from(h)).min(1.0);
        // Even sizes: some scalers and codecs want them.
        let (dw, dh) = (((f64::from(w) * k) as u32 & !1).max(2), ((f64::from(h) * k) as u32 & !1).max(2));
        let format = decoded.format();
        let rebuild = !matches!(&self.scaler, Some((_, f, sw, sh, tw, th)) if *f == format && *sw == w && *sh == h && *tw == dw && *th == dh);
        if rebuild {
            let ctx = scaling::Context::get(format, w, h, Pixel::RGBA, dw, dh, scaling::Flags::BILINEAR).map_err(err("cannot scale the picture"))?;
            self.scaler = Some((ctx, format, w, h, dw, dh));
        }
        let Some((scaler, ..)) = self.scaler.as_mut() else { return Err("no scaler".into()) };
        let mut rgba = frame::Video::empty();
        scaler.run(decoded, &mut rgba).map_err(err("cannot convert the picture"))?;
        // Rows are padded to the scaler's stride; the picture is handed on tightly packed.
        let (stride, row) = (rgba.stride(0), dw as usize * 4);
        let data = rgba.data(0);
        let mut packed = Vec::with_capacity(row * dh as usize);
        for y in 0..dh as usize {
            let start = y * stride;
            let Some(line) = data.get(start..start + row) else { return Err("a picture shorter than it says".into()) };
            packed.extend_from_slice(line);
        }
        Ok(Frame { width: dw, height: dh, rgba: packed, pts })
    }
}

/// A name for a track: its title, else its language, else "Track n".
fn track_label(stream: &ffmpeg::Stream<'_>, n: usize) -> String {
    let meta = stream.metadata();
    let title = meta.get("title").filter(|t| !t.trim().is_empty());
    let language = meta.get("language").filter(|l| !l.trim().is_empty() && *l != "und");
    match (title, language) {
        (Some(t), Some(l)) => format!("{t} ({l})"),
        (Some(t), None) => t.to_owned(),
        (None, Some(l)) => l.to_owned(),
        (None, None) => format!("Track {n}"),
    }
}

/// Opens the sound of stream `index`: its decoder, and the filter that makes it what the device takes.
fn open_audio(input: &format::context::Input, index: usize, tempo: f64, rate: u32, channels: u16) -> Result<AudioPart, String> {
    let stream = input.stream(index).ok_or("that audio track is not in the file")?;
    let base = stream.time_base();
    let ctx = codec::context::Context::from_parameters(stream.parameters()).map_err(err("cannot read the sound's format"))?;
    let decoder = ctx.decoder().audio().map_err(err("FFmpeg cannot decode this sound"))?;
    let graph = audio_graph(&decoder, base, tempo, rate, channels)?;
    Ok(AudioPart { second: false, index, base, decoder, graph })
}

/// The picture of the best video stream of `input`, with its decoder open (the graphics card's when it can, else the processor's); `None` when it has no picture.
fn open_video_part(input: &format::context::Input) -> Result<Option<VideoPart>, String> {
    let video = input.streams().best(Type::Video).map(|s| (s.index(), s.time_base(), s.parameters()));
    Ok(match video {
        Some((index, base, params)) => {
            let id = params.id();
            let software_context = |params: codec::Parameters| -> Result<codec::context::Context, String> {
                let mut ctx = codec::context::Context::from_parameters(params).map_err(err("cannot read the picture's format"))?;
                // Several threads decode a picture at once where the codec can.
                ctx.set_threading(codec::threading::Config { kind: codec::threading::Type::Frame, count: 0, ..Default::default() });
                Ok(ctx)
            };
            // The graphics card first for the codecs it covers; the processor is the way out when it cannot (for AV1, the dav1d inside this FFmpeg).
            let mut hardware = false;
            let mut decoder = None;
            if hw::tries_hardware(id) {
                let mut ctx = codec::context::Context::from_parameters(params.clone()).map_err(err("cannot read the picture's format"))?;
                if hw::enable_vulkan(&mut ctx).is_ok() {
                    // FFmpeg's own AV1 decoder is the one that hands work to the card; the default one for AV1 is dav1d, on the processor.
                    let opened = match hw::hardware_decoder(id) {
                        Some(codec) => ctx.decoder().open_as(codec),
                        None => ctx.decoder().open(),
                    };
                    if let Ok(d) = opened.and_then(|o| o.video()) {
                        hardware = true;
                        decoder = Some(d);
                    }
                }
            }
            let decoder = match decoder {
                Some(d) => d,
                None => software_context(params)?.decoder().video().map_err(|e| format!("FFmpeg cannot decode this video's picture: {e}"))?,
            };
            Some(VideoPart { index, base, decoder, scaler: None, hardware })
        }
        None => None,
    })
}

/// The best picture and sound streams of the file, with decoders open, and the tracks it offers.
fn open_session(data: Arc<[u8]>, tempo: f64, rate: u32, channels: u16) -> Result<(Session, Vec<Track>, Vec<Track>), String> {
    ffmpeg::init().map_err(err("cannot start FFmpeg"))?;
    let io = format::context::StreamIo::from_read_seek(Cursor::new(data)).map_err(err("cannot read the video"))?;
    let input = format::input_from_stream(io, None, None).map_err(err("this is not a video file FFmpeg can read"))?;
    let duration = if input.duration() > 0 { input.duration() as f64 / 1_000_000.0 } else { 0.0 };
    let mut audio_tracks = Vec::new();
    let mut subtitle_tracks = Vec::new();
    for stream in input.streams() {
        let params = stream.parameters();
        match params.medium() {
            Type::Audio => audio_tracks.push(Track { index: stream.index(), label: track_label(&stream, audio_tracks.len() + 1), codec: params.id().name().to_owned(), supported: true }),
            Type::Subtitle => {
                // Text subtitles can be shown; picture subtitles (a DVD's, Blu-ray's) cannot.
                let text = !matches!(params.id(), codec::Id::DVD_SUBTITLE | codec::Id::HDMV_PGS_SUBTITLE | codec::Id::DVB_SUBTITLE | codec::Id::XSUB | codec::Id::DVB_TELETEXT);
                subtitle_tracks.push(Track { index: stream.index(), label: track_label(&stream, subtitle_tracks.len() + 1), codec: params.id().name().to_owned(), supported: text });
            }
            _ => {}
        }
    }
    let video = open_video_part(&input)?;
    let best_audio = input.streams().best(Type::Audio).map(|s| s.index());
    let audio = match best_audio {
        Some(index) => match open_audio(&input, index, tempo, rate, channels) {
            Ok(part) => Some(part),
            // A sound FFmpeg cannot decode is a video without sound, not a video that does not play.
            Err(e) => {
                tracing::warn!(error = %e, "this video's sound cannot be decoded; playing it without");
                None
            }
        },
        None => None,
    };
    if video.is_none() && audio.is_none() {
        return Err("there is nothing in this file to play".into());
    }
    Ok((Session { input, second: None, video, audio, duration }, audio_tracks, subtitle_tracks))
}

/// A stream of a network source, opened: its reader goes to FFmpeg through custom I/O (the program's FFmpeg has no network of its own).
fn open_network_input(open: &Opener, stalled: &Arc<AtomicBool>) -> Result<format::context::Input, String> {
    ffmpeg::init().map_err(err("cannot start FFmpeg"))?;
    let reader = open(stalled.clone())?;
    // A big buffer: reads reach the network in large pieces.
    let io = format::context::StreamIo::from_read_seek_with_capacity(reader, 256 * 1024).map_err(err("cannot read the video"))?;
    format::input_from_stream(io, None, None).map_err(err("this is not a video FFmpeg can read"))
}

/// The sound track `k` of a network source: its decoder and filter, and the input it is read from.
fn open_network_audio(source: &StreamSource, k: usize, stalled: &Arc<AtomicBool>, tempo: f64, rate: u32, channels: u16) -> Result<(AudioPart, format::context::Input), String> {
    let option = source.audio.get(k).or_else(|| source.audio.first()).ok_or("this video has no separate sound")?;
    let input = open_network_input(&option.open, stalled)?;
    let index = input.streams().best(Type::Audio).map(|s| s.index()).ok_or("that sound track has no sound")?;
    let mut part = open_audio(&input, index, tempo, rate, channels)?;
    part.second = true;
    Ok((part, input))
}

/// A network source opened at rendition `rendition` with sound track `audio`: the picture from one stream and, unless the picture's stream carries sound, the sound from another.
fn open_stream_session(source: &StreamSource, rendition: usize, audio: usize, stalled: &Arc<AtomicBool>, tempo: f64, rate: u32, channels: u16) -> Result<(Session, Vec<Track>, Vec<Track>), String> {
    // A sound with no picture (a song from a music site): its one stream is all there is.
    if source.renditions.is_empty() {
        let option = source.audio.get(audio).or_else(|| source.audio.first()).ok_or("there is nothing to play")?;
        let input = open_network_input(&option.open, stalled)?;
        let index = input.streams().best(Type::Audio).map(|s| s.index()).ok_or("that stream has no sound")?;
        let part = open_audio(&input, index, tempo, rate, channels)?;
        let duration = if source.duration > 0.0 { source.duration } else if input.duration() > 0 { input.duration() as f64 / 1_000_000.0 } else { 0.0 };
        let subtitle_tracks = source.subtitles.iter().enumerate().map(|(k, t)| Track { index: k, label: t.label.clone(), codec: String::new(), supported: true }).collect();
        return Ok((Session { input, second: None, video: None, audio: Some(part), duration }, Vec::new(), subtitle_tracks));
    }
    let rend = source.renditions.get(rendition).or_else(|| source.renditions.first()).ok_or("there is no video to play")?;
    let input = open_network_input(&rend.open, stalled)?;
    let video = open_video_part(&input)?;
    let mut second = None;
    let mut audio_part = None;
    if rend.has_audio {
        if let Some(index) = input.streams().best(Type::Audio).map(|s| s.index()) {
            match open_audio(&input, index, tempo, rate, channels) {
                Ok(part) => audio_part = Some(part),
                Err(e) => tracing::warn!(error = %e, "this video's sound cannot be decoded; playing it without"),
            }
        }
    } else if !source.audio.is_empty() {
        match open_network_audio(source, audio, stalled, tempo, rate, channels) {
            Ok((part, other)) => {
                audio_part = Some(part);
                second = Some(other);
            }
            Err(e) => tracing::warn!(error = %e, "this video's sound could not be opened; playing it without"),
        }
    }
    if video.is_none() && audio_part.is_none() {
        return Err("there is nothing in this video to play".into());
    }
    let duration = if source.duration > 0.0 { source.duration } else if input.duration() > 0 { input.duration() as f64 / 1_000_000.0 } else { 0.0 };
    // Sound tracks are offered only when the picture's stream does not carry its own.
    let audio_tracks = if rend.has_audio { Vec::new() } else { source.audio.iter().enumerate().map(|(k, a)| Track { index: k, label: a.label.clone(), codec: String::new(), supported: true }).collect() };
    let subtitle_tracks = source.subtitles.iter().enumerate().map(|(k, t)| Track { index: k, label: t.label.clone(), codec: String::new(), supported: true }).collect();
    Ok((Session { input, second, video, audio: audio_part, duration }, audio_tracks, subtitle_tracks))
}

/// Every line of the captions of stream `index`, read from the whole file (demuxing only, so it is quick even for a long video). Text tracks only.
pub(crate) fn load_cues(data: Arc<[u8]>, index: usize) -> Result<Vec<Cue>, String> {
    ffmpeg::init().map_err(err("cannot start FFmpeg"))?;
    let io = format::context::StreamIo::from_read_seek(Cursor::new(data)).map_err(err("cannot read the video"))?;
    let mut input = format::input_from_stream(io, None, None).map_err(err("this is not a video file FFmpeg can read"))?;
    let (base, params) = {
        let stream = input.stream(index).ok_or("that subtitle track is not in the file")?;
        (stream.time_base(), stream.parameters())
    };
    let mut decoder = codec::context::Context::from_parameters(params).map_err(err("cannot read the captions' format"))?.decoder().subtitle().map_err(err("FFmpeg cannot decode these captions"))?;
    let mut cues: Vec<Cue> = Vec::new();
    let mut packet = ffmpeg::Packet::empty();
    while packet.read(&mut input).is_ok() {
        if packet.stream() != index {
            continue;
        }
        let mut subtitle = ffmpeg::Subtitle::new();
        if !decoder.decode(&packet, &mut subtitle).unwrap_or(false) {
            continue;
        }
        // The subtitle's own time is in microseconds; a packet's is in the stream's time base.
        let at = subtitle.pts().map(|t| t as f64 / 1_000_000.0).or_else(|| packet.pts().map(|t| seconds(t, base))).unwrap_or(0.0);
        let (start, end) = (at + f64::from(subtitle.start()) / 1000.0, if subtitle.end() > subtitle.start() { Some(at + f64::from(subtitle.end()) / 1000.0) } else { None });
        let end = end.unwrap_or(start + (packet.duration().max(0) as f64 * f64::from(base.numerator()) / f64::from(base.denominator().max(1))).max(2.0));
        let text: Vec<String> = subtitle
            .rects()
            .filter_map(|rect| match rect {
                ffmpeg::codec::subtitle::Rect::Ass(a) => Some(caption_text(a.get())),
                ffmpeg::codec::subtitle::Rect::Text(t) => Some(caption_text(t.get())),
                _ => None,
            })
            .filter(|t| !t.is_empty())
            .collect();
        if !text.is_empty() {
            cues.push(Cue { start, end, text: text.join("\n") });
        }
    }
    cues.sort_by(|a, b| a.start.total_cmp(&b.start));
    Ok(cues)
}

/// The words of a subtitle line. FFmpeg gives text in the ASS form (`ReadOrder,Layer,Style,Name,MarginL,MarginR,MarginV,Effect,Text`, with `{\i1}` style marks and
/// `\N` for a line break); the marks are dropped and the breaks kept.
pub(crate) fn caption_text(line: &str) -> String {
    // A line of the ASS form has eight commas before its text; a plain line has none of that shape.
    let words = if line.matches(',').count() >= 8 && line.split(',').next().is_some_and(|first| first.trim().chars().all(|c| c.is_ascii_digit())) { line.splitn(9, ',').nth(8).unwrap_or(line) } else { line };
    let mut out = String::with_capacity(words.len());
    let mut in_mark = false;
    let mut chars = words.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '{' => in_mark = true,
            '}' => in_mark = false,
            _ if in_mark => {}
            '\\' => match chars.peek() {
                Some('N' | 'n') => {
                    chars.next();
                    out.push('\n');
                }
                Some('h') => {
                    chars.next();
                    out.push(' ');
                }
                _ => out.push(ch),
            },
            _ => out.push(ch),
        }
    }
    out.trim().to_owned()
}

fn push_frame(shared: &Shared, frame: Frame) {
    lock(&shared.frames).push_back(frame);
}

/// Pulls every decoded picture out of the decoder, drops the ones before `floor` (the target of a seek, which starts at an earlier key picture), and queues the rest.
fn drain_video(shared: &Shared, part: &mut VideoPart, floor: f64) -> Result<(), String> {
    let mut decoded = frame::Video::empty();
    while part.decoder.receive_frame(&mut decoded).is_ok() {
        let pts = decoded.timestamp().or(decoded.pts()).map_or(0.0, |t| seconds(t, part.base));
        if pts + 0.0005 < floor {
            continue;
        }
        let max_height = shared.max_height.load(Ordering::Relaxed);
        // A picture decoded by the graphics card is brought to memory first.
        let frame = if part.hardware && hw::is_hardware(&decoded) {
            let software = hw::download(&decoded)?;
            part.to_frame(&software, pts, max_height)?
        } else {
            part.to_frame(&decoded, pts, max_height)?
        };
        push_frame(shared, frame);
    }
    Ok(())
}

/// Pulls decoded sound through the filter and onto the queue. The first sound after a start or a seek says where the clock really is.
fn drain_audio(shared: &Shared, part: &mut AudioPart, floor: f64, anchor: &mut bool) -> Result<(), String> {
    let mut decoded = frame::Audio::empty();
    while part.decoder.receive_frame(&mut decoded).is_ok() {
        let pts = decoded.timestamp().map_or(0.0, |t| seconds(t, part.base));
        let timestamp = decoded.timestamp();
        decoded.set_pts(timestamp);
        if pts + 0.0005 < floor {
            continue;
        }
        if *anchor {
            *anchor = false;
            lock(&shared.clock).rebase(shared.ring.consumed(), shared.ring.rate(), Instant::now(), Some(pts));
        }
        part.graph.get("in").ok_or("the sound filter has no input")?.source().add(&decoded).map_err(err("cannot filter the sound"))?;
        take_filtered(&shared.ring, part)?;
    }
    Ok(())
}

fn take_filtered(ring: &Ring, part: &mut AudioPart) -> Result<(), String> {
    let mut out = frame::Audio::empty();
    while part.graph.get("out").ok_or("the sound filter has no output")?.sink().frame(&mut out).is_ok() {
        // Interleaved 32-bit float, a number for each channel in each sample.
        if out.format() == format::Sample::F32(format::sample::Type::Packed) && out.planes() == 1 && out.channels() as usize == ring.channels() && out.samples() > 0 {
            let data = out.plane::<f32>(0);
            ring.push(data);
        }
    }
    Ok(())
}

/// Waits while the queues are full, answering commands. Returns false when the worker should stop.
fn wait_for_room(shared: &Shared, commands: &Receiver<Command>, pending: &mut Vec<Command>, has_audio: bool) -> bool {
    loop {
        let full = lock(&shared.frames).len() >= MAX_QUEUED_FRAMES || (has_audio && shared.ring.queued_seconds() >= MAX_QUEUED_AUDIO);
        if !full {
            return true;
        }
        match commands.recv_timeout(Duration::from_millis(5)) {
            Ok(Command::Stop) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return false,
            Ok(other) => {
                pending.push(other);
                return true;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Opens the sound device (`None` for the system's default), and records what it is called. A computer with no sound is `None`, and the video plays without it.
fn open_output(shared: &Shared, device: Option<&str>, channels: Option<u16>) -> Option<Output> {
    match Output::open(shared.ring.clone(), device, channels) {
        Ok(o) => {
            *lock(&shared.output_name) = o.name.clone();
            shared.ring.set_channels(usize::from(media_channels(o.channels)));
            Some(o)
        }
        Err(e) => {
            tracing::warn!(error = %e, "no sound device; the video plays without sound");
            lock(&shared.output_name).clear();
            None
        }
    }
}

fn shared_data(shared: &Shared) -> Arc<[u8]> {
    lock(&shared.data).clone().unwrap_or_else(|| Arc::from(Vec::new()))
}

/// What a sound file says about itself: from the file, else from its sound stream (Ogg keeps it there).
fn tags_of(input: &format::context::Input) -> Tags {
    let find = |key: &str| -> String {
        let from_file = input.metadata().get(key).map(str::to_owned);
        let from_stream = || input.streams().best(Type::Audio).and_then(|s| s.metadata().get(key).map(str::to_owned));
        from_file.or_else(from_stream).map(|v| v.trim().to_owned()).unwrap_or_default()
    };
    let album_artist = find("album_artist");
    let artist = find("artist");
    Tags { title: find("title"), artist: if artist.is_empty() { album_artist } else { artist }, album: find("album"), year: find("date").chars().take(4).collect(), track: find("track") }
}

/// The picture on a sound file (the cover of a song): the file's attached picture, decoded and scaled.
/// The picture on a sound file; with `any_picture`, the file's first picture stream when none is marked as the cover (a picture file given by itself).
fn load_cover(data: &Arc<[u8]>, any_picture: bool) -> Option<Frame> {
    let io = format::context::StreamIo::from_read_seek(Cursor::new(data.clone())).ok()?;
    let mut input = format::input_from_stream(io, None, None).ok()?;
    let marked = input.streams().find(|s| s.disposition().contains(format::stream::Disposition::ATTACHED_PIC)).map(|s| (s.index(), s.time_base(), s.parameters()));
    let (index, base, params) = match marked {
        Some(found) => found,
        None if any_picture => input.streams().best(Type::Video).map(|s| (s.index(), s.time_base(), s.parameters()))?,
        None => return None,
    };
    let decoder = codec::context::Context::from_parameters(params).ok()?.decoder().video().ok()?;
    let mut part = VideoPart { index, base, decoder, scaler: None, hardware: false };
    let mut packet = ffmpeg::Packet::empty();
    // The attached picture is the first thing the file gives for its stream; a few packets are looked at in case sound comes first.
    for _ in 0..16 {
        packet.read(&mut input).ok()?;
        if packet.stream() != index {
            continue;
        }
        part.decoder.send_packet(&packet).ok()?;
        let _ = part.decoder.send_eof();
        let mut decoded = frame::Video::empty();
        part.decoder.receive_frame(&mut decoded).ok()?;
        return part.to_frame(&decoded, 0.0, COVER_HEIGHT).ok();
    }
    None
}

/// The worker. Ends when the player is dropped.
pub(crate) fn run(shared: &Arc<Shared>, commands: &Receiver<Command>, origin: Origin) {
    let mut output = open_output(shared, lock(&shared.output).clone().as_deref(), *lock(&shared.channels_wanted));
    let mut rate = output.as_ref().map_or(48_000, |o| o.rate);
    shared.ring.set_rate(rate);
    let mut tempo = f64::from(f32::from_bits(shared.speed.load(Ordering::Relaxed)));
    // The sound track chosen (a network source's), and the stalled flag its readers set while they wait for data.
    let mut audio_k = 0usize;
    let stalled = shared.net_stalled.clone();
    let opened = match &origin {
        Origin::Bytes(bytes) => open_session(Arc::from(bytes.as_slice()), tempo, rate, shared.ring.channels() as u16),
        Origin::Memory(data) => open_session(data.clone(), tempo, rate, shared.ring.channels() as u16),
        Origin::Stream(source) => open_stream_session(source, shared.rendition.load(Ordering::Relaxed), audio_k, &stalled, tempo, rate, shared.ring.channels() as u16),
    };
    let (mut session, audio_tracks, subtitle_tracks) = match opened {
        Ok(s) => s,
        Err(e) => {
            shared.fail(e);
            return;
        }
    };
    // Without a sound device there is no sound clock: the wall clock runs the picture.
    let mut has_sound = session.audio.is_some() && output.is_some();
    if !has_sound {
        session.audio = None;
        session.second = None;
    }
    lock(&shared.clock).set_audio_driven(has_sound);
    shared.audio_stream.store(session.audio.as_ref().map_or(usize::MAX, |a| a.index), Ordering::Relaxed);
    let cover = match &origin {
        Origin::Stream(source) => source.cover.as_ref().and_then(|bytes| load_cover(bytes, true)),
        _ => load_cover(&shared_data(shared), false),
    };
    // A song from a music site has its tags from the page, not from the stream.
    let tags = match &origin {
        Origin::Stream(source) if !source.tags.title.is_empty() => source.tags.clone(),
        _ => tags_of(&session.input),
    };
    let info = Info {
        audio_tracks,
        subtitle_tracks,
        decoder: if session.video.as_ref().is_some_and(|v| v.hardware) { "graphics card (Vulkan), where it can".to_owned() } else { "software".to_owned() },
        width: session.video.as_ref().map_or(0, |v| v.decoder.width()),
        height: session.video.as_ref().map_or(0, |v| v.decoder.height()),
        duration: session.duration,
        has_audio: has_sound,
        tags,
        cover: cover.is_some(),
        renditions: match &origin {
            Origin::Stream(source) => source.renditions.iter().map(|r| r.label.clone()).collect(),
            _ => Vec::new(),
        },
        video_codec: session.video.as_ref().and_then(|v| v.decoder.codec()).map(|c| c.name().to_owned()).unwrap_or_default(),
        audio_codec: session.audio.as_ref().and_then(|a| a.decoder.codec()).map(|c| c.name().to_owned()).unwrap_or_default(),
        fps: session.input.streams().best(Type::Video).map_or(0.0, |s| {
            let r = s.avg_frame_rate();
            if r.denominator() > 0 { f64::from(r.numerator()) / f64::from(r.denominator()) } else { 0.0 }
        }),
    };
    *lock(&shared.cover) = cover;
    *lock(&shared.info) = Some(info);
    shared.set_state(State::Playing);
    // It starts playing: the clock and the device run from the start.
    {
        let running = true;
        lock(&shared.clock).set_running(shared.ring.consumed(), shared.ring.rate(), Instant::now(), running);
        shared.ring.set_paused(false);
    }

    let mut floor = 0.0f64;
    let mut anchor = true;
    let mut pending: Vec<Command> = Vec::new();
    let mut packet = ffmpeg::Packet::empty();
    let mut at_end = false;
    // Which of the inputs have been read to their end, and whose turn it is (picture and sound of a network source are read in turn).
    let (mut eof_main, mut eof_second, mut turn_second) = (false, false, false);
    let mut read_errors = 0u32;
    loop {
        // What the player asked for.
        let mut command = pending.pop();
        if command.is_none() {
            command = match commands.try_recv() {
                Ok(c) => Some(c),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => return,
            };
        }
        match command {
            Some(Command::Stop) => return,
            Some(Command::Seek(target)) => {
                if let Err(e) = seek(&mut session, target) {
                    tracing::warn!(error = %e, "the video could not seek");
                }
                floor = target;
                anchor = true;
                at_end = false;
                (eof_main, eof_second) = (false, false);
                shared.eof.store(false, Ordering::Relaxed);
                lock(&shared.frames).clear();
                shared.ring.clear();
                continue;
            }
            Some(Command::Speed(speed)) => {
                tempo = speed;
                if let Some(audio) = session.audio.as_mut() {
                    match audio_graph(&audio.decoder, audio.base, tempo, rate, shared.ring.channels() as u16) {
                        Ok(graph) => audio.graph = graph,
                        Err(e) => tracing::warn!(error = %e, "the sound filter could not be rebuilt for the new speed"),
                    }
                }
                // From where it is, at the new speed.
                let here = shared.position();
                if let Err(e) = seek(&mut session, here) {
                    tracing::warn!(error = %e, "the video could not carry on from here at the new speed");
                }
                floor = here;
                anchor = true;
                at_end = false;
                (eof_main, eof_second) = (false, false);
                shared.eof.store(false, Ordering::Relaxed);
                lock(&shared.frames).clear();
                shared.ring.clear();
                continue;
            }
            Some(Command::Output(device, channels)) => {
                // Another device (or another speaker layout): its own rate and channels, so the sound filter is made again for it, and playing carries on from here.
                let here = shared.position();
                *lock(&shared.output) = device.clone();
                *lock(&shared.channels_wanted) = channels;
                drop(output.take());
                output = open_output(shared, device.as_deref(), channels);
                rate = output.as_ref().map_or(rate, |o| o.rate);
                shared.ring.set_rate(rate);
                shared.ring.clear();
                if output.is_none() {
                    // Nowhere to play: on without sound, by the wall clock.
                    has_sound = false;
                    session.audio = None;
                    session.second = None;
                    lock(&shared.clock).set_audio_driven(false);
                    shared.audio_stream.store(usize::MAX, Ordering::Relaxed);
                } else if let Some(audio) = session.audio.as_mut() {
                    match audio_graph(&audio.decoder, audio.base, tempo, rate, shared.ring.channels() as u16) {
                        Ok(graph) => audio.graph = graph,
                        Err(e) => tracing::warn!(error = %e, "the sound filter could not be rebuilt for the new device"),
                    }
                }
                if let Err(e) = seek(&mut session, here) {
                    tracing::warn!(error = %e, "the video could not carry on from here on the new device");
                }
                floor = here;
                anchor = true;
                at_end = false;
                (eof_main, eof_second) = (false, false);
                shared.eof.store(false, Ordering::Relaxed);
                lock(&shared.frames).clear();
                shared.ring.clear();
                continue;
            }
            Some(Command::Rendition(index)) => {
                if let Origin::Stream(source) = &origin {
                    let here = shared.position();
                    match open_stream_session(source, index, audio_k, &stalled, tempo, rate, shared.ring.channels() as u16) {
                        Ok((mut next, ..)) => {
                            if !has_sound {
                                next.audio = None;
                                next.second = None;
                            }
                            session = next;
                            if let Some(info) = lock(&shared.info).as_mut() {
                                info.width = session.video.as_ref().map_or(info.width, |v| v.decoder.width());
                                info.height = session.video.as_ref().map_or(info.height, |v| v.decoder.height());
                            }
                            if let Err(e) = seek(&mut session, here) {
                                tracing::warn!(error = %e, "the video could not carry on from here at the other size");
                            }
                        }
                        // The old one plays on.
                        Err(e) => tracing::warn!(error = %e, "the other size could not be opened"),
                    }
                    floor = here;
                    anchor = true;
                    at_end = false;
                    (eof_main, eof_second) = (false, false);
                    shared.eof.store(false, Ordering::Relaxed);
                    lock(&shared.frames).clear();
                    shared.ring.clear();
                }
                continue;
            }
            Some(Command::SelectAudio(index)) => {
                if has_sound && let Origin::Stream(source) = &origin {
                    // Another language of a network source is another stream: opened, then read from here on.
                    match open_network_audio(source, index, &stalled, tempo, rate, shared.ring.channels() as u16) {
                        Ok((part, input)) => {
                            audio_k = index;
                            session.audio = Some(part);
                            session.second = Some(input);
                            shared.audio_stream.store(index, Ordering::Relaxed);
                        }
                        Err(e) => tracing::warn!(error = %e, "the other sound track could not be opened"),
                    }
                } else if has_sound {
                    match open_audio(&session.input, index, tempo, rate, shared.ring.channels() as u16) {
                        Ok(part) => {
                            session.audio = Some(part);
                            shared.audio_stream.store(index, Ordering::Relaxed);
                        }
                        Err(e) => tracing::warn!(error = %e, "the other audio track could not be opened"),
                    }
                }
                let here = shared.position();
                if let Err(e) = seek(&mut session, here) {
                    tracing::warn!(error = %e, "the video could not carry on from here with the other sound");
                }
                floor = here;
                anchor = true;
                at_end = false;
                (eof_main, eof_second) = (false, false);
                shared.eof.store(false, Ordering::Relaxed);
                lock(&shared.frames).clear();
                shared.ring.clear();
                continue;
            }
            None => {}
        }
        if at_end {
            // Everything is decoded; wait for the next command (a seek, perhaps to the start for a loop) without spinning.
            match commands.recv_timeout(Duration::from_millis(20)) {
                Ok(c) => pending.push(c),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    // Looping: when the clock has reached the end, go back to the start.
                    if shared.looping.load(Ordering::Relaxed) && lock(&shared.frames).is_empty() && (session.duration <= 0.0 || shared.position() >= session.duration - 0.05) {
                        pending.push(Command::Seek(0.0));
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
            }
            continue;
        }
        if !wait_for_room(shared, commands, &mut pending, session.audio.is_some()) {
            return;
        }
        if !pending.is_empty() {
            continue;
        }
        // The picture and sound of a network source are two streams, read in turn; a file is one.
        let from_second = match (session.second.is_some(), eof_main, eof_second) {
            (true, true, false) => true,
            (true, false, false) => turn_second,
            _ => false,
        };
        turn_second = !from_second;
        let read = match session.second.as_mut().filter(|_| from_second) {
            Some(second) => packet.read(second),
            None => packet.read(&mut session.input),
        };
        match read {
            Ok(()) => {
                shared.buffering.store(false, Ordering::Relaxed);
                read_errors = 0;
                let index = packet.stream();
                let result = if from_second {
                    match session.audio.as_mut().filter(|a| a.second && a.index == index) {
                        Some(a) => a.decoder.send_packet(&packet).map_err(err("cannot decode the sound")).and_then(|()| drain_audio(shared, a, floor, &mut anchor)),
                        None => Ok(()),
                    }
                } else if let Some(v) = session.video.as_mut().filter(|v| v.index == index) {
                    v.decoder.send_packet(&packet).map_err(err("cannot decode the picture")).and_then(|()| drain_video(shared, v, floor))
                } else if let Some(a) = session.audio.as_mut().filter(|a| !a.second && a.index == index) {
                    a.decoder.send_packet(&packet).map_err(err("cannot decode the sound")).and_then(|()| drain_audio(shared, a, floor, &mut anchor))
                } else {
                    Ok(())
                };
                if let Err(e) = result {
                    // One bad packet is not the end of the video.
                    tracing::debug!(error = %e, "a packet of the video could not be used");
                }
            }
            Err(ffmpeg::Error::Eof) => {
                if from_second {
                    eof_second = true;
                } else {
                    eof_main = true;
                    // The picture is all read: let its decoder give up what it holds while the sound carries on.
                    if let Some(v) = session.video.as_mut() {
                        let _ = v.decoder.send_eof();
                        let _ = drain_video(shared, v, floor);
                    }
                }
                if eof_main && (session.second.is_none() || eof_second) {
                    // Let the decoders give up what they still hold.
                    if let Some(a) = session.audio.as_mut() {
                        let _ = a.decoder.send_eof();
                        let _ = drain_audio(shared, a, floor, &mut anchor);
                        if let Some(mut input) = a.graph.get("in") {
                            let _ = input.source().flush();
                        }
                        let _ = take_filtered(&shared.ring, a);
                    }
                    at_end = true;
                    shared.eof.store(true, Ordering::Relaxed);
                }
            }
            Err(e) => {
                tracing::debug!(error = %e, "reading the video");
                shared.buffering.store(true, Ordering::Relaxed);
                read_errors += 1;
                // A connection that keeps failing is lost: say so, instead of waiting for ever.
                if read_errors > 600 {
                    shared.fail("the connection to the video was lost".to_owned());
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

/// Moves the file to the key picture at or before `target` seconds and drops what the decoders were holding.
fn seek(session: &mut Session, target: f64) -> Result<(), String> {
    let ts = (target.max(0.0) * 1_000_000.0) as i64;
    session.input.seek(ts, ..ts).map_err(err("cannot seek"))?;
    if let Some(second) = session.second.as_mut() {
        second.seek(ts, ..ts).map_err(err("cannot seek the sound"))?;
    }
    if let Some(v) = session.video.as_mut() {
        v.decoder.flush();
    }
    if let Some(a) = session.audio.as_mut() {
        a.decoder.flush();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_speed_is_made_of_filters_that_each_do_half_to_double() {
        assert_eq!(tempo_spec(1.0), "anull");
        assert_eq!(tempo_spec(1.5), "atempo=1.5000");
        assert_eq!(tempo_spec(0.5), "atempo=0.5000");
        assert_eq!(tempo_spec(0.25), "atempo=0.5,atempo=0.5000");
        assert_eq!(tempo_spec(4.0), "atempo=2.0,atempo=2.0000");
    }

    #[test]
    fn a_time_stamp_becomes_seconds_through_the_stream_time_base() {
        assert!((seconds(90_000, ffmpeg::Rational::new(1, 90_000)) - 1.0).abs() < 1e-9);
        assert!((seconds(1500, ffmpeg::Rational::new(1, 1000)) - 1.5).abs() < 1e-9);
    }

    #[test]
    fn caption_text_drops_the_marks_and_keeps_the_breaks() {
        assert_eq!(caption_text("12,0,Default,,0,0,0,,{\\i1}Hello{\\i0}\\Nworld"), "Hello\nworld");
        assert_eq!(caption_text("A plain line"), "A plain line");
        assert_eq!(caption_text("1,0,Default,,0,0,0,,Words, with, commas"), "Words, with, commas");
        assert_eq!(caption_text("{\\an8}Top\\hline"), "Top line");
    }

    #[test]
    fn something_that_is_not_a_video_is_refused_with_a_reason() {
        let refused = open_session(Arc::from(b"this is not a video".to_vec()), 1.0, 48_000, 2);
        assert!(refused.is_err());
    }
}
