//! Tests with made-up pictures: no camera is ever turned on.

use cryptiom_client_model::video::{EncoderPreference, Engine, Video, VideoFormat};

use crate::convert::{fit, jpeg_to_yuv, nv12_to_yuv, rgb_to_yuv, scale, yuv_to_picture, yuyv_to_yuv};
use crate::decode::Decoder;
use crate::encode::{self, Settings};
use crate::frame::{Picture, YuvFrame};

/// A picture with something to look at: a gradient, a bright block that moves with `n`, and colour that changes across it.
fn scene(w: u32, h: u32, n: u32) -> YuvFrame {
    let (wu, hu) = (w as usize, h as usize);
    let mut y = vec![0u8; wu * hu];
    for (row, line) in y.chunks_exact_mut(wu).enumerate() {
        for (col, px) in line.iter_mut().enumerate() {
            let block = (col as u32 + n * 6) % w < w / 4 && row < hu / 3;
            *px = if block { 220 } else { (40 + (col * 120 / wu) + (row * 60 / hu)) as u8 };
        }
    }
    let u: Vec<u8> = (0..wu / 2 * (hu / 2)).map(|i| (100 + (i % (wu / 2)) * 60 / (wu / 2)) as u8).collect();
    let v: Vec<u8> = (0..wu / 2 * (hu / 2)).map(|i| (160 - (i / (wu / 2)) * 50 / (hu / 2)) as u8).collect();
    YuvFrame::from_planes(w, h, y, u, v).unwrap()
}

fn psnr(a: &YuvFrame, b: &YuvFrame) -> f64 {
    let (pa, pb) = (a.planes().0, b.planes().0);
    assert_eq!(pa.len(), pb.len());
    let mse: f64 = pa.iter().zip(pb).map(|(x, y)| (f64::from(*x) - f64::from(*y)).powi(2)).sum::<f64>() / pa.len() as f64;
    if mse == 0.0 { 99.0 } else { 10.0 * (255.0f64 * 255.0 / mse).log10() }
}

fn round_trip(format: VideoFormat, min_psnr: f64) {
    let settings = Settings { width: 320, height: 240, fps: 15, kbps: 1500 };
    let mut encoder = encode::open_one(format, Engine::Software, &settings).unwrap();
    assert_eq!((encoder.format(), encoder.engine()), (format, Engine::Software));
    let mut decoder = Decoder::new(format).unwrap();
    let (mut first_key, mut shown, mut best) = (None, 0, 0.0f64);
    let mut sent: Vec<YuvFrame> = Vec::new();
    for n in 0..8 {
        let original = scene(320, 240, n);
        sent.push(scene(320, 240, n));
        for packet in encoder.encode(&original, false).unwrap() {
            first_key.get_or_insert(packet.key);
            for picture in decoder.decode(&packet.data) {
                assert_eq!((picture.width(), picture.height()), (320, 240));
                shown += 1;
                // An encoder may hold a picture back a frame or two, so what comes out is compared with whichever of the inputs it is closest to.
                best = best.max(sent.iter().map(|o| psnr(o, &picture)).fold(0.0, f64::max));
            }
        }
    }
    assert_eq!(first_key, Some(true), "the first picture is a key frame");
    assert!(shown >= 4, "{format:?}: only {shown} pictures came out of 8");
    assert!(best >= min_psnr, "{format:?}: the picture is too far from what went in ({best:.1} dB)");
}

#[test]
fn h264_on_the_processor_makes_pictures_that_decode_to_what_went_in() {
    round_trip(VideoFormat::H264, 28.0);
}

#[test]
fn av1_on_the_processor_makes_pictures_that_decode_to_what_went_in() {
    round_trip(VideoFormat::Av1, 28.0);
}

#[test]
fn motion_jpeg_makes_pictures_that_decode_to_what_went_in() {
    round_trip(VideoFormat::Mjpeg, 30.0);
}

#[test]
fn a_key_frame_can_be_asked_for_and_a_picture_of_the_wrong_size_is_refused() {
    let settings = Settings { width: 320, height: 240, fps: 15, kbps: 1000 };
    let mut encoder = encode::open_one(VideoFormat::H264, Engine::Software, &settings).unwrap();
    let mut keys = Vec::new();
    for n in 0..6 {
        for p in encoder.encode(&scene(320, 240, n), n == 4).unwrap() {
            keys.push(p.key);
        }
    }
    assert_eq!(keys.first(), Some(&true));
    assert_eq!(keys.get(4), Some(&true), "asked for, given");
    assert!(keys.get(1..4).is_some_and(|k| k.iter().all(|k| !k)), "and not otherwise, in between");
    assert!(matches!(encoder.encode(&scene(160, 120, 0), false), Err(encode::EncodeError::WrongSize)));
}

#[test]
fn the_plan_goes_on_to_the_next_encoder_when_one_cannot_start_and_says_why() {
    // H.265 cannot be had on the processor, so a plan that asks for it there first moves on to the next format.
    let video = Video { encoder: EncoderPreference::Software, formats: vec![VideoFormat::Hevc, VideoFormat::Av1, VideoFormat::H264], ..Video::default() };
    let opened = encode::open(&video, 320, 240).unwrap();
    assert_eq!((opened.encoder.format(), opened.encoder.engine()), (VideoFormat::Av1, Engine::Software));
    assert_eq!(opened.passed_over.len(), 1, "{:?}", opened.passed_over);
    assert!(opened.passed_over.first().is_some_and(|s| s.contains("H.265") && s.contains("processor")));
    let software = Video { encoder: EncoderPreference::Software, formats: vec![VideoFormat::Mjpeg, VideoFormat::H264], ..Video::default() };
    let opened = encode::open(&software, 320, 240).unwrap();
    assert_eq!((opened.encoder.format(), opened.encoder.engine()), (VideoFormat::Mjpeg, Engine::Software));
    assert!(opened.passed_over.is_empty());
    let none = Video { formats: vec![], ..Video::default() };
    assert!(encode::open(&none, 320, 240).is_err_and(|e| e.to_string().contains("no video format")));
    // Graphics cards do not encode Motion JPEG, and nothing encodes H.265 on the processor: a plan of only those has nothing that works.
    let nothing = Video { formats: vec![VideoFormat::Hevc], encoder: EncoderPreference::Software, ..Video::default() };
    let both: Vec<_> = encode::open(&nothing, 320, 240).map(|o| o.encoder.engine()).into_iter().collect();
    assert!(both.iter().all(|e| *e == Engine::Hardware), "if it opened at all it was on a card");
}

#[test]
fn hardware_is_preferred_when_there_is_a_card_that_can_and_software_when_asked() {
    let hardware_h264 = encode::open_one(VideoFormat::H264, Engine::Hardware, &Settings { width: 320, height: 240, fps: 15, kbps: 500 }).is_ok();
    // Whatever the card's smallest size is, what is checked for the settings page is a size a call really sends.
    let probed = encode::what_works();
    assert!(probed.iter().any(|(f, e, ok)| *f == VideoFormat::H264 && *e == Engine::Software && *ok));
    let opened = encode::open(&Video { formats: vec![VideoFormat::H264], ..Video::default() }, 320, 240).unwrap();
    assert_eq!(opened.encoder.engine(), if hardware_h264 { Engine::Hardware } else { Engine::Software }, "{}", opened.encoder.name());
    let asked = encode::open(&Video { formats: vec![VideoFormat::H264], encoder: EncoderPreference::Software, ..Video::default() }, 320, 240).unwrap();
    assert_eq!(asked.encoder.engine(), Engine::Software, "software when asked, whatever the card could do");
}

/// Every format a graphics card encoder can start for, round-tripped through the decoder: on a computer with no card that can, nothing is checked (and that is not a failure).
#[test]
fn whatever_the_graphics_card_can_encode_decodes_to_what_went_in() {
    let settings = Settings { width: 640, height: 360, fps: 30, kbps: 2000 };
    for format in [VideoFormat::H264, VideoFormat::Hevc, VideoFormat::Av1] {
        let mut encoder = match encode::open_one(format, Engine::Hardware, &settings) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("hardware {format:?}: {e}");
                continue;
            }
        };
        eprintln!("hardware {format:?}: started as {}", encoder.name());
        let mut decoder = Decoder::new(format).unwrap();
        let (mut sent, mut shown, mut best, mut first_key) = (Vec::new(), 0, 0.0f64, None);
        for n in 0..12 {
            let original = scene(640, 360, n);
            sent.push(scene(640, 360, n));
            for p in encoder.encode(&original, false).unwrap() {
                first_key.get_or_insert(p.key);
                for picture in decoder.decode(&p.data) {
                    shown += 1;
                    best = best.max(sent.iter().map(|o| psnr(o, &picture)).fold(0.0, f64::max));
                }
            }
        }
        assert_eq!(first_key, Some(true), "{format:?}");
        assert!(shown >= 6 && best >= 26.0, "{format:?}: {shown} pictures, best {best:.1} dB");
    }
}

#[test]
fn what_works_lists_every_format_on_both_engines_and_the_processor_does_three_of_them() {
    let all = encode::what_works();
    assert_eq!(all.len(), 8);
    assert!(all.iter().all(|(f, e, ok)| !(*f == VideoFormat::Mjpeg && *e == Engine::Hardware && *ok)), "no card encodes Motion JPEG");
    let works = |f, e| all.iter().find(|(a, b, _)| *a == f && *b == e).is_some_and(|(_, _, ok)| *ok);
    assert!(works(VideoFormat::H264, Engine::Software) && works(VideoFormat::Av1, Engine::Software) && works(VideoFormat::Mjpeg, Engine::Software));
    assert!(!works(VideoFormat::Hevc, Engine::Software));
}

#[test]
fn colour_survives_a_trip_through_yuv_and_back() {
    let (w, h) = (16u32, 8u32);
    let mut rgb = Vec::new();
    for _row in 0..h {
        for col in 0..w {
            rgb.extend_from_slice(if col < 8 { &[200, 40, 40] } else { &[30, 60, 220] });
        }
    }
    let back = yuv_to_picture(&rgb_to_yuv(w, h, &rgb).unwrap());
    for (px, want) in back.rgba.chunks_exact(4).zip(rgb.chunks_exact(3)) {
        for (got, want) in px.iter().zip(want) {
            assert!(got.abs_diff(*want) <= 6, "{got} vs {want}");
        }
        assert_eq!(px.last(), Some(&255));
    }
    assert!(rgb_to_yuv(15, 8, &rgb).is_none() && rgb_to_yuv(16, 8, &rgb[..10]).is_none(), "odd sizes and short data are refused");
}

#[test]
fn what_cameras_give_becomes_planar_yuv() {
    // YUYV: a pair of pixels is luma, blue, luma, red.
    let yuyv: Vec<u8> = (0..4).flat_map(|_| [100u8, 90, 110, 160]).collect();
    let f = yuyv_to_yuv(4, 2, &yuyv).unwrap();
    assert_eq!((f.planes().0.len(), f.planes().1.len(), f.planes().2.len()), (8, 2, 2));
    assert_eq!((f.planes().0.get(..2), f.planes().1.first(), f.planes().2.first()), (Some(&[100u8, 110][..]), Some(&90u8), Some(&160u8)));
    // NV12: all the luma, then blue and red alternating.
    let mut nv12 = vec![50u8; 8];
    nv12.extend_from_slice(&[70, 80, 71, 81]);
    let f = nv12_to_yuv(4, 2, &nv12).unwrap();
    assert_eq!((f.planes().1.to_vec(), f.planes().2.to_vec()), (vec![70, 71], vec![80, 81]));
    assert!(nv12_to_yuv(4, 2, &nv12[..9]).is_none() && yuyv_to_yuv(4, 2, &yuyv[..3]).is_none());
}

#[test]
fn a_jpeg_from_a_camera_decodes_and_a_bad_one_is_just_skipped() {
    let original = scene(64, 48, 0);
    let mut jpeg = Vec::new();
    let picture = yuv_to_picture(&original);
    jpeg_encoder::Encoder::new(&mut jpeg, 90).encode(&picture.rgba, 64, 48, jpeg_encoder::ColorType::Rgba).unwrap();
    let decoded = jpeg_to_yuv(&jpeg).unwrap();
    assert_eq!((decoded.width(), decoded.height()), (64, 48));
    assert!(psnr(&original, &decoded) > 30.0);
    assert!(jpeg_to_yuv(&jpeg[..40]).is_none() && jpeg_to_yuv(b"not a jpeg").is_none());
}

#[test]
fn pictures_are_scaled_to_a_size_that_keeps_their_shape_and_a_picture_can_be_mirrored() {
    assert_eq!(fit(1920, 1080, 480), (852, 480));
    assert_eq!(fit(640, 480, 720), (640, 480), "never larger than the camera made it");
    assert_eq!(fit(0, 0, 480), (0, 0));
    let f = scale(&scene(640, 480, 0), 320, 240).unwrap();
    assert_eq!((f.width(), f.height(), f.planes().0.len(), f.planes().1.len()), (320, 240, 320 * 240, 160 * 120));
    assert!(scale(&f, 321, 240).is_none());
    let p = Picture::new(2, 1, vec![1, 1, 1, 255, 2, 2, 2, 255]);
    assert_eq!(p.mirrored().rgba.to_vec(), vec![2, 2, 2, 255, 1, 1, 1, 255]);
}

/// Which sizes the graphics card's encoders take. Prints; checks nothing (a computer without such a card has nothing to say).
#[test]
#[ignore = "looks at the graphics card"]
fn which_sizes_the_graphics_card_encoders_take() {
    for format in [VideoFormat::H264, VideoFormat::Hevc, VideoFormat::Av1] {
        for (w, h) in [(160, 120), (320, 240), (384, 128), (640, 360), (854, 480), (1280, 720), (1920, 1080), (2560, 1440)] {
            let r = encode::open_one(format, Engine::Hardware, &Settings { width: w, height: h, fps: 30, kbps: 2000 });
            eprintln!("{format:?} {w}x{h}: {}", r.as_ref().map_or_else(|e| e.to_string(), |_| "ok".to_owned()));
        }
    }
}
