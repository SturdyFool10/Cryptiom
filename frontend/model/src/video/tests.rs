use super::*;

#[test]
fn a_camera_that_takes_any_size_offers_the_common_shapes_that_fit_and_a_custom_size_stays_listed() {
    let v = Video::default();
    let modes = v.modes_in_range((2, 1), (8192, 8192));
    let labels: Vec<String> = modes.iter().map(|m| m.label()).collect();
    assert_eq!(labels.first().map(String::as_str), Some("3840\u{d7}2160 (16:9) at 60 fps"));
    assert!(labels.iter().any(|l| l.starts_with("2560\u{d7}1080 (21:9)")) && labels.iter().any(|l| l.starts_with("3840\u{d7}1080 (32:9)")));
    let height = |m: &Mode| m.size.map_or(m.resolution.height(), |s| s.1);
    assert!(modes.windows(2).all(|w| height(&w[0]) >= height(&w[1])), "tallest first");
    // A narrower camera gets only what fits; a custom size is kept and shown.
    assert!(v.modes_in_range((2, 1), (1920, 1080)).iter().all(|m| m.size.is_some_and(|(w, h)| w <= 1920 && h <= 1080)));
    let size = Video::custom_size(1001, 563, (2, 1), (1920, 1080));
    assert_eq!(size, Some((1000, 562)), "made even");
    assert_eq!(Video::custom_size(9000, 9000, (2, 1), (1920, 1080)), Some((1920, 1080)), "kept in range");
    assert_eq!(Video::custom_size(0, 5, (2, 1), (1920, 1080)), None);
    let mut custom = Video::default();
    custom.set_mode(Mode { resolution: Resolution::nearest(562), fps: 24, size: size });
    assert!(custom.modes_in_range((2, 1), (1920, 1080)).contains(&custom.mode()));
    assert_eq!(custom.send_height(), 562);
    assert_eq!(shape_of(1000, 562), "16:9");
    assert_eq!(shape_of(1000, 300), "custom");
}

#[test]
fn a_camera_lists_only_what_it_can_do_tallest_and_fastest_first() {
    // 720p at 30 and 60, and 480p at 30 and 15.
    let native = [(480, 30), (480, 15), (720, 30), (720, 60)];
    let v = Video { resolution: Resolution::P360, fps: 30, ..Video::default() };
    let labels: Vec<String> = v.modes_supported(&native).iter().map(|m| m.label()).collect();
    assert_eq!(labels, ["720p at 60 fps", "720p at 30 fps", "480p at 60 fps", "480p at 30 fps", "480p at 15 fps", "360p at 60 fps", "360p at 30 fps", "360p at 15 fps"]);
    assert!(!labels.iter().any(|l| l.starts_with("1080p")), "never bigger than the camera makes");
    assert_eq!(v.modes_supported(&[]), v.modes_listed(), "unknown: everything");
    // One the camera cannot do is not listed, and the nearest it can is found: 1080p does not exist here, so 720p at the rate it has.
    let odd = Video { resolution: Resolution::P1080, fps: 24, ..Video::default() };
    let listed = v.modes_supported(&native);
    assert!(!listed.contains(&odd.mode()));
    assert_eq!(odd.nearest_in(&listed).map(|m| m.label()).as_deref(), Some("720p at 30 fps"));
    let sixty = Video { resolution: Resolution::P720, fps: 60, ..Video::default() };
    let only_thirty = [(720, 30), (480, 30)];
    assert_eq!(sixty.nearest_in(&sixty.modes_supported(&only_thirty)).map(|m| m.label()).as_deref(), Some("720p at 30 fps"));
}

#[test]
fn every_size_and_rate_is_listed_tallest_first_and_fastest_first_among_equals() {
    let all = Mode::all();
    assert_eq!(all.len(), Resolution::ALL.len() * FRAME_RATES.len());
    assert_eq!(all.first().map(|m| m.label()).as_deref(), Some("1080p at 60 fps"));
    assert_eq!(all.last().map(|m| m.label()).as_deref(), Some("360p at 15 fps"));
    assert!(all.windows(2).all(|w| (w[0].resolution.height(), w[0].fps) > (w[1].resolution.height(), w[1].fps)));
    // An odd saved rate still shows, in its place, and is the one selected.
    let v = Video { resolution: Resolution::P720, fps: 45, ..Video::default() };
    let listed = v.modes_listed();
    let at = listed.iter().position(|m| *m == v.mode()).unwrap();
    assert_eq!((listed[at - 1].fps, listed[at + 1].fps), (60, 30));
    let mut v = Video::default();
    v.set_mode(Mode { resolution: Resolution::P1080, fps: 24, size: None });
    assert_eq!((v.resolution, v.fps), (Resolution::P1080, 24));
}

#[test]
fn hardware_is_preferred_by_default_and_every_format_is_listed() {
    let v = Video::default();
    assert_eq!(v.encoder, EncoderPreference::Hardware);
    assert_eq!(v.format_order(), VideoFormat::ALL.to_vec());
    assert!(v.mirror_preview);
    assert_eq!((v.frames_per_second(), v.bitrate_kbps()), (30, 1_000));
}

#[test]
fn the_plan_tries_the_preferred_engine_with_every_format_before_the_other() {
    let mut v = Video { formats: vec![VideoFormat::Av1, VideoFormat::H264], ..Video::default() };
    assert_eq!(v.plan(), vec![(VideoFormat::Av1, Engine::Hardware), (VideoFormat::H264, Engine::Hardware), (VideoFormat::Av1, Engine::Software), (VideoFormat::H264, Engine::Software)]);
    v.encoder = EncoderPreference::Software;
    assert_eq!(v.plan().first(), Some(&(VideoFormat::Av1, Engine::Software)));
    assert_eq!(v.plan().get(2), Some(&(VideoFormat::Av1, Engine::Hardware)));
    v.formats.clear();
    assert!(v.plan().is_empty(), "no formats, no video");
}

#[test]
fn a_format_listed_twice_is_used_once_and_the_list_can_be_reordered() {
    let mut v = Video { formats: vec![VideoFormat::H264, VideoFormat::Mjpeg, VideoFormat::H264], ..Video::default() };
    assert_eq!(v.format_order(), vec![VideoFormat::H264, VideoFormat::Mjpeg]);
    v.formats = vec![VideoFormat::H264, VideoFormat::Av1, VideoFormat::Mjpeg];
    v.move_format(VideoFormat::Mjpeg, true);
    assert_eq!(v.formats, vec![VideoFormat::H264, VideoFormat::Mjpeg, VideoFormat::Av1]);
    v.move_format(VideoFormat::H264, true);
    assert_eq!(v.formats.first(), Some(&VideoFormat::H264), "the top stays the top");
    v.set_format_used(VideoFormat::Mjpeg, false);
    assert!(!v.formats.contains(&VideoFormat::Mjpeg));
    v.set_format_used(VideoFormat::Hevc, true);
    assert_eq!(v.formats.last(), Some(&VideoFormat::Hevc));
}

#[test]
fn bitrate_follows_size_and_rate_and_is_kept_within_what_makes_sense() {
    let v = Video { resolution: Resolution::P720, fps: 60, ..Video::default() };
    assert_eq!(v.bitrate_kbps(), 4_000);
    assert_eq!(Video { fps: 1, ..Video::default() }.frames_per_second(), MIN_FPS);
    assert_eq!(Video { kbps: 1, ..Video::default() }.bitrate_kbps(), MIN_KBPS);
    assert_eq!(Video { kbps: 999_999, ..Video::default() }.bitrate_kbps(), MAX_KBPS);
    assert_eq!(Video { resolution: Resolution::P1080, fps: 60, ..Video::default() }.bitrate_kbps(), 8_000);
}

#[test]
fn formats_have_wire_ids_that_read_back_and_a_saved_file_may_leave_anything_out() {
    for f in VideoFormat::ALL {
        assert_eq!(VideoFormat::from_id(f.id()), Some(f));
    }
    assert_eq!(VideoFormat::from_id(0), None);
    let back: Video = serde_json::from_str("{}").unwrap();
    assert_eq!(back, Video::default());
    let some: Video = serde_json::from_str(r#"{"encoder":"Software","resolution":"P720","formats":["Mjpeg"]}"#).unwrap();
    assert_eq!((some.encoder, some.resolution, some.formats.clone()), (EncoderPreference::Software, Resolution::P720, vec![VideoFormat::Mjpeg]));
    assert_eq!(serde_json::from_str::<Video>(&serde_json::to_string(&some).unwrap()).unwrap(), some);
}
