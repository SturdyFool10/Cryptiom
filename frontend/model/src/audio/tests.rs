use super::*;

#[test]
fn typed_percents_are_read_loosely_and_must_be_above_zero() {
    assert_eq!(parse_percent("150"), Some(150.0));
    assert_eq!(parse_percent(" 87.5 % "), Some(87.5));
    assert_eq!(parse_percent("1,5"), Some(1.5));
    assert_eq!(parse_percent("450%"), Some(450.0), "past the slider's 200% is allowed");
    assert_eq!(parse_percent("0"), None);
    assert_eq!(parse_percent("-5"), None);
    assert_eq!(parse_percent("loud"), None);
    assert_eq!(parse_percent("inf"), None);
    assert_eq!(parse_percent("99999999"), Some(MAX_PERCENT));
}

#[test]
fn a_person_is_at_a_hundred_percent_until_changed_and_a_mute_keeps_the_volume() {
    let mut p = Person::default();
    assert_eq!((p.percent(), p.gain()), (100.0, 1.0));
    p.set_percent(37.5);
    assert!((p.gain() - 0.375).abs() < 1e-6);
    p.silenced = true;
    assert_eq!(p.gain(), 0.0);
    assert_eq!(p.percent(), 37.5);
    p.silenced = false;
    p.set_percent(0.0);
    p.set_percent(f32::NAN);
    assert_eq!(p.percent(), 37.5, "zero and nonsense change nothing");
}

#[test]
fn people_at_the_defaults_are_not_kept() {
    let mut a = Audio::default();
    let mut p = Person::default();
    p.set_percent(150.0);
    a.set_person("abc", p);
    assert_eq!(a.person("abc").percent(), 150.0);
    a.set_person("abc", Person::default());
    assert!(a.people.is_empty());
}

#[test]
fn the_settings_survive_a_round_trip_and_old_files_without_them_load() {
    let mut a = Audio { voice: Some("pulseaudio:cable".into()), ..Audio::default() };
    let mut p = Person { output: Some("pulseaudio:other".into()), ..Person::default() };
    p.set_percent(12.5);
    a.set_person("abc", p);
    let json = serde_json::to_string(&a).unwrap_or_default();
    assert_eq!(serde_json::from_str::<Audio>(&json).ok(), Some(a));
    assert_eq!(serde_json::from_str::<Audio>("{}").ok(), Some(Audio::default()));
}

#[test]
fn layouts_know_their_channels_and_old_settings_load_with_the_defaults() {
    assert_eq!(Speakers::Surround71.channels(), Some(8));
    assert_eq!(Speakers::Auto.channels(), None);
    assert_eq!(Speakers::Auto.resolved(6), Speakers::Surround51);
    assert_eq!(Speakers::Auto.resolved(3), Speakers::Stereo, "no usual layout for three: stereo");
    assert_eq!(Speakers::Headphones.resolved(2), Speakers::Headphones);
    let old: Audio = serde_json::from_str(r#"{"voice":"x"}"#).unwrap_or_default();
    assert_eq!((old.voice_speakers, old.microphone_channels, old.spatial_voice), (Speakers::Auto, MicChannels::Auto, false));
    assert_eq!(MicChannels::Only(1).label(), "Channel 2 only");
}

#[test]
fn automatic_channels_follow_the_voice_format() {
    let mut a = Audio::default();
    assert_eq!(a.microphone_channels, MicChannels::Auto);
    a.voice_format = VoiceFormat::FlacMusicians;
    assert_eq!(a.mic_mode(), MicChannels::Stereo, "lossless sends both sides if there are two");
    a.voice_format = VoiceFormat::OpusMusic;
    assert_eq!(a.mic_mode(), MicChannels::Stereo);
    a.voice_format = VoiceFormat::OpusVoice;
    assert_eq!(a.mic_mode(), MicChannels::Mix, "voice is mixed into one");
    a.voice_format = VoiceFormat::FlacMusicians;
    a.microphone_channels = MicChannels::Mix;
    assert_eq!(a.mic_mode(), MicChannels::Mix, "a choice is a choice, whatever the format");
    a.microphone_channels = MicChannels::Stereo;
    a.voice_format = VoiceFormat::OpusVoice;
    assert_eq!(a.mic_mode(), MicChannels::Stereo);
}

#[test]
fn bitrates_are_graded_per_format_and_kept_inside_what_the_format_allows() {
    let voice = VoiceFormat::OpusVoice;
    assert_eq!(voice.tier(6), Tier::TooLow);
    assert_eq!((voice.tier(8), voice.tier(24), voice.tier(25), voice.tier(48), voice.tier(49), voice.tier(384)), (Tier::Low, Tier::Low, Tier::Medium, Tier::Medium, Tier::Good, Tier::Good));
    assert_eq!(VoiceFormat::OpusMusic.tier(64), Tier::Low, "64 is plenty for a voice and little for music");
    assert_eq!(voice.tier(64), Tier::Good);
    for format in VoiceFormat::ALL.into_iter().filter(|f| !f.is_lossless()) {
        let spec = format.spec();
        assert!(spec.low.1 + 1 == spec.medium.0 && spec.medium.1 + 1 == spec.good.0, "the bands meet: {format:?}");
        assert!((spec.min..=spec.max).contains(&spec.default) && format.tier(spec.default) == Tier::Good, "the default is a good one: {format:?}");
        for tier in [Tier::Low, Tier::Medium, Tier::Good] {
            assert_eq!(format.tier(format.preset(tier)), tier, "{format:?} {tier:?}");
        }
    }
    let mut a = Audio::default();
    assert_eq!((a.voice_format, a.voice_bitrate()), (VoiceFormat::OpusVoice, 96), "Opus for voice at a high bitrate unless changed");
    a.voice_kbps = 100_000;
    assert_eq!(a.voice_bitrate(), MAX_KBPS);
    a.voice_kbps = 2;
    assert_eq!(a.voice_bitrate(), 8);
    a.voice_format = VoiceFormat::OpusMusic;
    assert_eq!(a.voice_bitrate(), 32, "music has a higher floor");
    assert!((megabytes_per_hour(64) - 30.8).abs() < 0.5);
    a.voice_format = VoiceFormat::FlacMusicians;
    assert_eq!((a.voice_bitrate(), VoiceFormat::FlacMusicians.tier(7)), (0, Tier::Good), "lossless has no bitrate to choose");
}

#[test]
fn the_formats_know_how_long_they_hold_a_word_back() {
    let ms = |f: VoiceFormat| f.encoder_delay_ms();
    assert_eq!((ms(VoiceFormat::OpusVoice), ms(VoiceFormat::OpusLowDelay), ms(VoiceFormat::FlacMusicians)), (26.5, 7.5, 5.0));
    // A packet is 20 ms or 5 ms, nothing else: the microphone is read in these pieces.
    assert!(VoiceFormat::ALL.iter().all(|f| matches!(f.frame_samples(), 960 | 240)));
    assert!(VoiceFormat::OpusLowDelay.encoder_delay_ms() < VoiceFormat::OpusVoice.encoder_delay_ms());
}

#[test]
fn percents_are_written_as_they_are_typed() {
    assert_eq!(percent_text(100.0), "100");
    assert_eq!(percent_text(87.5), "87.5");
}
