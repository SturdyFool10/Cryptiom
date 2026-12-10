//! Voice isolation of the main microphone, away from the call thread and from the window.
//!
//! What the microphone makes is handed to [`Isolator::feed`] by the call thread; ten milliseconds at a time it goes through the filters the settings ask for
//! (RNNoise, then DeepFilterNet, each with its knobs), and the call thread takes the finished sound back with [`Isolator::take`]. The filtering is a job on
//! the engine's worker pool (the app hands over how to start one, [`set_runner`]): DeepFilterNet's model cannot move between threads, so one job owns it for as long
//! as the filters are on, waiting for sound on a channel. Making the model ready takes a moment, and while it is being made the sound is passed on unchanged.

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::Duration;
use std::sync::{Arc, Mutex, OnceLock};

use cryptiom_client_model::isolation::{DeepFilter, HOP_SAMPLES, Isolation, MaskReduce, RnNoise};
use cryptiom_core::MutexExt;
use df::tract::{DfParams, DfTract, ReduceMask, RuntimeParams};
use ndarray::Array2;
use nnnoiseless::DenoiseState;

/// The licence notices of the two filters, which have to go with the program (the app shows them next to the voice isolation settings).
pub const NOTICE: &str = include_str!("../NOTICE");

/// How the app starts a blocking job on the engine's pool.
pub type Runner = Box<dyn Fn(Box<dyn FnOnce() + Send>) + Send + Sync>;

static RUNNER: OnceLock<Runner> = OnceLock::new();

/// Tells this crate how to run a job on the engine's worker pool (call once, as the app starts). Without it (tests, tools) a job gets a thread of its own.
pub fn set_runner(runner: Runner) {
    let _ = RUNNER.set(runner);
}

fn run(job: Box<dyn FnOnce() + Send>) {
    match RUNNER.get() {
        Some(runner) => runner(job),
        None => {
            let _ = std::thread::Builder::new().name("isolation".into()).spawn(job);
        }
    }
}

/// Sound waiting longer than this to be filtered means the computer cannot keep up: new sound is dropped until it has caught up, and the call is told it is behind.
const MAX_BACKLOG_MS: usize = 300;
/// Filtered sound nobody has taken for this long is dropped.
const MAX_OUT_MS: usize = 1000;

enum Msg {
    Audio(Vec<i16>),
    Config(Isolation),
    Stop,
}

struct Shared {
    channels: usize,
    /// Finished sound, interleaved, waiting to be taken.
    out: Mutex<VecDeque<i16>>,
    /// The filters can take sound now (their model is made). Until then sound goes straight to `out`.
    ready: AtomicBool,
    /// Samples sent to the job and not yet filtered.
    pending: AtomicUsize,
    behind: AtomicBool,
    note: Mutex<Option<String>>,
}

/// The filters for one microphone with `channels` channels (1 or 2).
pub struct Isolator {
    shared: Arc<Shared>,
    tx: Sender<Msg>,
}

impl Isolator {
    pub fn start(channels: usize, cfg: Isolation) -> Self {
        let channels = channels.clamp(1, 2);
        let shared = Arc::new(Shared { channels, out: Mutex::new(VecDeque::new()), ready: AtomicBool::new(false), pending: AtomicUsize::new(0), behind: AtomicBool::new(false), note: Mutex::new(None) });
        let (tx, rx) = channel();
        let job = shared.clone();
        let cfg = cfg.clamped();
        run(Box::new(move || worker(&job, &rx, cfg)));
        Self { shared, tx }
    }

    /// How many channels this was made for.
    pub fn channels(&self) -> usize {
        self.shared.channels
    }

    /// New settings, taken from the next block on. DeepFilterNet's knobs apply at once; a different channel mask needs the model made again.
    pub fn configure(&self, cfg: Isolation) {
        let _ = self.tx.send(Msg::Config(cfg.clamped()));
    }

    /// Gives the filters what the microphone made (interleaved).
    pub fn feed(&self, pcm: &[i16]) {
        if pcm.is_empty() {
            return;
        }
        if !self.shared.ready.load(Ordering::Acquire) {
            // The model is still being made: the sound goes through as it is, so you are heard meanwhile.
            self.push_out(pcm.iter().copied());
            return;
        }
        // A computer that cannot keep up does not fall further behind: what it has no time for is dropped.
        if self.shared.pending.load(Ordering::Relaxed) > MAX_BACKLOG_MS * 48 * self.shared.channels {
            self.shared.behind.store(true, Ordering::Relaxed);
            return;
        }
        self.shared.pending.fetch_add(pcm.len(), Ordering::Relaxed);
        let _ = self.tx.send(Msg::Audio(pcm.to_vec()));
    }

    fn push_out(&self, pcm: impl Iterator<Item = i16>) {
        let mut out = self.shared.out.lock_or_recover();
        out.extend(pcm);
        let cap = MAX_OUT_MS * 48 * self.shared.channels;
        while out.len() > cap {
            out.pop_front();
        }
    }

    /// `n` samples of finished sound, if that much is ready.
    pub fn take(&self, n: usize) -> Option<Vec<i16>> {
        let mut q = self.shared.out.lock_or_recover();
        (q.len() >= n).then(|| q.drain(..n).collect())
    }

    /// Whether the filters have fallen behind lately (asking starts the count again).
    pub fn behind(&self) -> bool {
        self.shared.behind.swap(false, Ordering::Relaxed)
    }

    /// Something the person should be told about the filters, if there is.
    pub fn note(&self) -> Option<String> {
        self.shared.note.lock_or_recover().clone()
    }
}

impl Drop for Isolator {
    fn drop(&mut self) {
        let _ = self.tx.send(Msg::Stop);
    }
}

/// What the job owns: the settings in force, one RNNoise state for each channel and the gain each channel's speech gate had, and DeepFilterNet when it is made.
struct Dsp {
    cfg: Isolation,
    rn: Vec<Box<DenoiseState<'static>>>,
    gate_gain: Vec<f32>,
    df: Option<Box<DfTract>>,
    df_failed_once: bool,
}

/// The job: makes what the settings need ready, then filters sound as it comes until told to stop.
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// Ends every isolation job: the program is stopping, and a job that waits for sound would hold up the engine's pool (and so the program) for as long as its owner
/// was alive. Jobs look at this ten times a second.
pub fn shut_down() {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

fn worker(shared: &Arc<Shared>, rx: &Receiver<Msg>, cfg: Isolation) {
    let n = shared.channels;
    let mut dsp = Dsp { cfg, rn: (0..n).map(|_| DenoiseState::new()).collect(), gate_gain: vec![1.0; n], df: None, df_failed_once: false };
    ensure_model(shared, &mut dsp);
    shared.ready.store(true, Ordering::Release);
    let hop = HOP_SAMPLES * n;
    let mut waiting: VecDeque<i16> = VecDeque::new();
    loop {
        if SHUTDOWN.load(Ordering::Relaxed) {
            break;
        }
        let msg = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(msg) => msg,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        match msg {
            Msg::Stop => break,
            Msg::Config(cfg) => {
                let remake = dsp.cfg.deep.reduce_mask != cfg.deep.reduce_mask;
                dsp.cfg = cfg;
                if remake {
                    dsp.df = None;
                }
                if let Some(df) = dsp.df.as_mut() {
                    apply(df, &cfg.deep);
                }
                if cfg.deep.on && dsp.df.is_none() {
                    // Sound is passed on as it is while the model is made again.
                    shared.ready.store(false, Ordering::Release);
                    ensure_model(shared, &mut dsp);
                    waiting.clear();
                    shared.pending.store(0, Ordering::Relaxed);
                    shared.ready.store(true, Ordering::Release);
                }
            }
            Msg::Audio(pcm) => {
                shared.pending.fetch_sub(pcm.len().min(shared.pending.load(Ordering::Relaxed)), Ordering::Relaxed);
                waiting.extend(pcm);
                while waiting.len() >= hop {
                    let block: Vec<i16> = waiting.drain(..hop).collect();
                    let done = process(shared, &mut dsp, &block);
                    let mut out = shared.out.lock_or_recover();
                    out.extend(done);
                    let cap = MAX_OUT_MS * 48 * n;
                    while out.len() > cap {
                        out.pop_front();
                    }
                }
            }
        }
    }
}

/// One block (10 ms of every channel, interleaved) through the filters that are on.
fn process(shared: &Shared, d: &mut Dsp, block: &[i16]) -> Vec<i16> {
    let n = shared.channels;
    let cfg = d.cfg;
    let mut chans: Vec<Vec<f32>> = (0..n).map(|c| block.iter().skip(c).step_by(n).map(|s| f32::from(*s)).collect()).collect();
    if cfg.rnnoise.on {
        let Dsp { rn, gate_gain, .. } = d;
        for ((x, state), gain) in chans.iter_mut().zip(rn.iter_mut()).zip(gate_gain.iter_mut()) {
            rnnoise_block(state, gain, &cfg.rnnoise, x);
        }
    }
    if cfg.deep.on
        && let Some(df) = d.df.as_mut()
    {
        let flat: Vec<f32> = chans.iter().flat_map(|c| c.iter().map(|v| v / 32768.0)).collect();
        if let Ok(noisy) = Array2::from_shape_vec((n, HOP_SAMPLES), flat) {
            let mut enhanced = Array2::<f32>::zeros((n, HOP_SAMPLES));
            match df.process(noisy.view(), enhanced.view_mut()) {
                Ok(_) => {
                    for (c, x) in chans.iter_mut().enumerate() {
                        for (i, v) in x.iter_mut().enumerate() {
                            *v = enhanced.get((c, i)).copied().unwrap_or(0.0) * 32768.0;
                        }
                    }
                }
                Err(e) => {
                    if !d.df_failed_once {
                        d.df_failed_once = true;
                        tracing::warn!(error = %e, "DeepFilterNet failed on a block; the sound goes through unchanged");
                    }
                }
            }
        }
    }
    let mut out = Vec::with_capacity(block.len());
    for i in 0..HOP_SAMPLES {
        for x in &chans {
            out.push(x.get(i).copied().unwrap_or(0.0).round().clamp(-32768.0, 32767.0) as i16);
        }
    }
    out
}

/// RNNoise on one channel's block (in the 16-bit scale it works in): its strength against the original, its speech gate, and its make-up gain.
fn rnnoise_block(state: &mut DenoiseState<'static>, gate_gain: &mut f32, k: &RnNoise, x: &mut [f32]) {
    let mut cleaned = vec![0.0f32; x.len()];
    let speech = state.process_frame(&mut cleaned, x);
    let strength = f32::from(k.strength) / 100.0;
    let target = if k.speech_gate > 0 && speech < f32::from(k.speech_gate) / 100.0 { 10f32.powf(-f32::from(k.gate_floor_db) / 20.0) } else { 1.0 };
    let makeup = 10f32.powf(f32::from(k.makeup_db) / 20.0);
    let (from, len) = (*gate_gain, x.len().max(1) as f32);
    for (i, (v, c)) in x.iter_mut().zip(&cleaned).enumerate() {
        // The gate moves to its new gain across the block, so a change is not a click.
        let gain = from + (target - from) * ((i + 1) as f32 / len);
        *v = (*v + (c - *v) * strength) * gain * makeup;
    }
    *gate_gain = target;
}

/// DeepFilterNet's knobs, on a model that is ready.
fn apply(df: &mut DfTract, k: &DeepFilter) {
    df.set_atten_lim(f32::from(k.atten_lim_db));
    df.set_pf_beta(if k.post_filter { f32::from(k.post_filter_beta) / 1000.0 } else { 0.0 });
    df.min_db_thresh = f32::from(k.min_db_thresh);
    df.max_db_erb_thresh = f32::from(k.max_db_erb_thresh);
    df.max_db_df_thresh = f32::from(k.max_db_df_thresh);
}

/// Makes DeepFilterNet's model ready if the settings use it and it is not (this takes a moment), and says so if it cannot.
fn ensure_model(shared: &Shared, d: &mut Dsp) {
    if !d.cfg.deep.on || d.df.is_some() {
        return;
    }
    let reduce = match d.cfg.deep.reduce_mask {
        MaskReduce::None => ReduceMask::NONE,
        MaskReduce::Max => ReduceMask::MAX,
        MaskReduce::Mean => ReduceMask::MEAN,
    };
    let channels = shared.channels;
    let built = catch_unwind(AssertUnwindSafe(|| {
        let params = RuntimeParams::default_with_ch(channels).with_mask_reduce(reduce);
        DfTract::new(DfParams::default(), &params).map(Box::new).map_err(|e| e.to_string())
    }))
    .unwrap_or_else(|_| Err("the model could not be read".to_owned()));
    match built {
        Ok(mut df) => {
            apply(&mut df, &d.cfg.deep);
            d.df = Some(df);
            *shared.note.lock_or_recover() = None;
        }
        Err(why) => {
            tracing::warn!(error = %why, "DeepFilterNet could not be made ready");
            *shared.note.lock_or_recover() = Some(format!("DeepFilterNet could not be started, so it is not filtering your voice ({why})"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(n: usize, hz: f32, amp: f32) -> Vec<i16> {
        (0..n).map(|i| ((i as f32 * hz * std::f32::consts::TAU / 48_000.0).sin() * amp) as i16).collect()
    }

    fn wait_for(iso: &Isolator, n: usize) -> Vec<i16> {
        let start = std::time::Instant::now();
        let mut got = Vec::new();
        while got.len() < n && start.elapsed() < std::time::Duration::from_secs(20) {
            if let Some(more) = iso.take(HOP_SAMPLES) {
                got.extend(more);
            } else {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        got
    }

    #[test]
    fn rnnoise_alone_returns_every_block_it_is_given() {
        let iso = Isolator::start(1, Isolation { enabled: true, rnnoise: RnNoise { on: true, ..RnNoise::default() }, deep: DeepFilter { on: false, ..DeepFilter::default() } });
        let sound = tone(HOP_SAMPLES * 20, 300.0, 8000.0);
        iso.feed(&sound);
        let got = wait_for(&iso, sound.len());
        assert_eq!(got.len(), sound.len(), "as much sound out as in");
    }

    #[test]
    fn a_strength_of_nothing_changes_nothing_and_a_stereo_microphone_keeps_both_channels() {
        let iso = Isolator::start(2, Isolation { enabled: true, rnnoise: RnNoise { on: true, strength: 0, ..RnNoise::default() }, deep: DeepFilter { on: false, ..DeepFilter::default() } });
        let sound: Vec<i16> = tone(HOP_SAMPLES * 10, 440.0, 6000.0).into_iter().flat_map(|v| [v, v / 2]).collect();
        iso.feed(&sound);
        let got = wait_for(&iso, sound.len());
        assert_eq!(got, sound);
    }

    #[test]
    #[ignore = "makes DeepFilterNet's model ready, which is slow in a debug build: cargo test --release -p cryptiom-client -- --ignored deepfilternet"]
    fn deepfilternet_loads_in_its_own_job_and_then_filters_noise_down() {
        let iso = Isolator::start(1, Isolation { enabled: true, rnnoise: RnNoise::default(), deep: DeepFilter::default() });
        // White-ish noise, loud: a model that is working turns it down a lot.
        let mut seed = 12345u32;
        let noise: Vec<i16> = (0..HOP_SAMPLES * 300)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (((seed >> 16) as i32 - 32768) / 8) as i16
            })
            .collect();
        for chunk in noise.chunks(HOP_SAMPLES) {
            iso.feed(chunk);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let got = wait_for(&iso, noise.len());
        let rms = |v: &[i16]| (v.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / v.len().max(1) as f64).sqrt();
        let (before, after) = (rms(&noise), rms(got.get(got.len() / 2..).unwrap_or_default()));
        assert!(after < before / 2.0, "noise {before:.0} became {after:.0}: {:?}", iso.note());
    }
}
