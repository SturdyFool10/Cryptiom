use super::*;
use sturdy::audio::{Audio, OutputLayout};

fn headless(channels: usize) -> (Arc<Ring>, Arc<Audio>, usize) {
    let layout = match channels {
        1 => OutputLayout::Mono,
        6 => OutputLayout::Surround5_1,
        _ => OutputLayout::Stereo,
    };
    let audio = Arc::new(Audio::headless(layout, 48_000, 0).expect("a headless engine"));
    let ring = Arc::new(Ring::new());
    ring.set_channels(channels);
    ring.attach(audio.clone());
    ring.set_paused(false);
    (ring, audio, channels)
}

#[test]
fn what_the_device_took_is_the_clock_and_silence_is_not_counted() {
    let (ring, audio, channels) = headless(2);
    ring.push(&vec![0.25f32; 2 * 4800]);
    let mut out = vec![0.0f32; channels * 4800];
    audio.pull(&mut out, 2400);
    let played = ring.consumed();
    assert!((2300..=2900).contains(&played), "about half of the 4800 frames were taken (the engine mixes in blocks): {played}");
    audio.pull(&mut out, 4800);
    assert!(ring.consumed() <= 4800, "never more than was pushed: {}", ring.consumed());
    let before = ring.consumed();
    audio.pull(&mut out, 1000);
    assert_eq!(ring.consumed(), before, "an empty queue plays silence and does not move the clock");
}

#[test]
fn nothing_counts_while_paused_and_clearing_keeps_the_clock() {
    let (ring, audio, channels) = headless(2);
    ring.set_paused(true);
    ring.push(&vec![0.5f32; 2 * 4800]);
    let mut out = vec![0.0f32; channels * 2400];
    audio.pull(&mut out, 2400);
    assert_eq!(ring.consumed(), 0, "paused: the clock stands still");
    ring.set_paused(false);
    audio.pull(&mut out, 2400);
    let at = ring.consumed();
    assert!(at > 0);
    ring.clear();
    assert!(ring.consumed() >= at, "a seek does not run the clock backwards");
    assert!(ring.queued_seconds() < 0.001, "and the queue is empty");
}

#[test]
fn the_volume_and_mute_apply() {
    let (ring, audio, channels) = headless(2);
    ring.set_volume(0.5);
    ring.push(&vec![1.0f32; 2 * 4800]);
    let mut out = vec![0.0f32; channels * 480];
    audio.pull(&mut out, 480);
    let half = out.iter().fold(0.0f32, |m, v| m.max(v.abs()));
    assert!((0.3..=0.7).contains(&half), "about half volume: {half}");
    ring.set_muted(true);
    // The engine eases a change of volume in, so it is at rest a few blocks later.
    for _ in 0..8 {
        audio.pull(&mut out, 480);
    }
    let muted = out.iter().fold(0.0f32, |m, v| m.max(v.abs()));
    assert!(muted < 0.01, "muted: {muted}");
}

/// What each output channel hears when `hot` of a `source`-channel queue plays on an engine with `output` speakers.
fn heard(output: OutputLayout, out_n: usize, source: usize, hot: usize) -> Vec<f32> {
    let audio = Arc::new(Audio::headless(output, 48_000, 0).expect("a headless engine"));
    let ring = Arc::new(Ring::new());
    ring.set_channels(source);
    ring.attach(audio.clone());
    ring.set_paused(false);
    let mut data = vec![0.0f32; source * 9600];
    for (i, frame) in data.chunks_mut(source).enumerate() {
        frame[hot] = 0.5 * (i as f32 * 0.05).sin();
    }
    ring.push(&data);
    let mut out = vec![0.0f32; out_n * 4800];
    audio.pull(&mut out, 2400);
    audio.pull(&mut out, 4800);
    (0..out_n).map(|c| (out.iter().skip(c).step_by(out_n).map(|v| v * v).sum::<f32>() / 4800.0).sqrt()).collect()
}

#[test]
fn a_surround_source_goes_to_the_speakers_by_what_each_channel_is() {
    let near = |v: f32, want: f32| (v - want).abs() < 0.02;
    // 5.1 (front left, front right, centre, bass, rear left, rear right) on a 5.1 output: channel for channel.
    for hot in 0..6 {
        let r = heard(OutputLayout::Surround5_1, 6, 6, hot);
        assert!(r.iter().enumerate().all(|(c, v)| if c == hot { near(*v, 0.354) } else { near(*v, 0.0) }), "5.1 channel {hot} on 5.1: {r:?}");
    }
    // On stereo the centre is shared by both sides (dialogue is not lost), the rears fold to their own side, and the fronts stay.
    let centre = heard(OutputLayout::Stereo, 2, 6, 2);
    assert!(near(centre[0], 0.25) && near(centre[1], 0.25), "centre on stereo: {centre:?}");
    let rear_left = heard(OutputLayout::Stereo, 2, 6, 4);
    assert!(rear_left[0] > 0.2 && near(rear_left[1], 0.0), "rear left on stereo: {rear_left:?}");
    let front_right = heard(OutputLayout::Stereo, 2, 6, 1);
    assert!(near(front_right[0], 0.0) && near(front_right[1], 0.354), "front right on stereo: {front_right:?}");
    // 7.1 on a 5.1 output: the sides fold into the rears.
    let side_left = heard(OutputLayout::Surround5_1, 6, 8, 6);
    assert!(side_left[4] > 0.2 && near(side_left[5], 0.0), "side left on 5.1: {side_left:?}");
    // 7.1 from FFmpeg (rear pair before side pair) on a 7.1 output: the sides land on the side speakers and the rears on the rear ones (the engine's own order is
    // sides first, and it hands each device its own).
    let side = heard(OutputLayout::Surround7_1, 8, 8, 6);
    assert!(near(side[4], 0.354) && near(side[6], 0.0), "FFmpeg's side left is the engine's side left: {side:?}");
    let rear = heard(OutputLayout::Surround7_1, 8, 8, 4);
    assert!(near(rear[6], 0.354) && near(rear[4], 0.0), "FFmpeg's rear left is the engine's rear left: {rear:?}");
    // Stereo on a 7.1 output stays on the front pair.
    let left = heard(OutputLayout::Surround7_1, 8, 2, 0);
    assert!(near(left[0], 0.354) && left[1..].iter().all(|v| near(*v, 0.0)), "stereo left on 7.1: {left:?}");
}
