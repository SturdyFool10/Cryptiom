//! A tool for checking the detector against another engine.
//!
//! * `raw MODEL.onnx picture.png` prints every detection and what a person would be asked to hide.
//! * `raw MODEL.onnx picture.png --scores` prints the best score of each class that matters, however faint, for the picture whole and for
//!   views of it (mirrored, in 60% crops): to see whether the model saw something faintly or not at all.
//! * `raw MODEL.onnx picture.png --letterbox out.f32` writes how this program prepares the picture (3*320*320 little-endian f32).
//! * `raw MODEL.onnx input.f32 output.f32` runs the model on such an input and writes its raw output.
use std::path::Path;

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let (Some(model), Some(input)) = (args.get(1), args.get(2)) else { return Err("usage: raw MODEL.onnx INPUT [OUTPUT | --letterbox OUTPUT]".into()) };
    // A model with 640 in its name is the large one.
    let side = if model.contains("640") { cryptiom_detect::infer::LARGE_SIDE } else { cryptiom_detect::infer::SIDE };
    let detector = cryptiom_detect::Detector::load_sized(Path::new(model), side).map_err(|e| e.to_string())?;
    let bytes = std::fs::read(input).map_err(|e| e.to_string())?;
    let write = |path: Option<&String>, floats: &[f32]| -> Result<(), String> {
        std::fs::write(path.ok_or("an output file is needed")?, floats.iter().flat_map(|f| f.to_le_bytes()).collect::<Vec<u8>>()).map_err(|e| e.to_string())
    };
    if args.get(3).map(String::as_str) == Some("--letterbox") {
        let rgb = image::load_from_memory(&bytes).map_err(|e| e.to_string())?.to_rgb8();
        return write(args.get(4), &cryptiom_detect::infer::letterbox_to(&rgb, side));
    }
    if args.get(3).is_some_and(|a| a != "--scores") {
        let floats: Vec<f32> = bytes.chunks_exact(4).map(|c| f32::from_le_bytes([c.first().copied().unwrap_or(0), c.get(1).copied().unwrap_or(0), c.get(2).copied().unwrap_or(0), c.get(3).copied().unwrap_or(0)])).collect();
        return write(args.get(3), &detector.raw_output(floats).map_err(|e| e.to_string())?);
    }
    if args.get(3).map(String::as_str) == Some("--scores") {
        return scores(&detector, &bytes);
    }
    for d in detector.detections(&bytes).map_err(|e| e.to_string())? {
        println!("{:<28} {:.3} {:?}", cryptiom_detect::classes::LABELS.get(d.class).copied().unwrap_or("?"), d.score, d.bbox);
    }
    println!("features: {:?}", detector.look(&bytes).map_err(|e| e.to_string())?);
    Ok(())
}

/// The best score of the classes that matter, anywhere in the picture however faint, for the picture whole and for views of it the model
/// might see better: turned the other way, and its four corners and center at 60% of the size (a small thing is bigger in a crop).
fn scores(detector: &cryptiom_detect::Detector, bytes: &[u8]) -> Result<(), String> {
    use cryptiom_detect::classes::LABELS;
    let whole = image::load_from_memory(bytes).map_err(|e| e.to_string())?.to_rgb8();
    let (w, h) = whole.dimensions();
    let (cw, ch) = ((w as f32 * 0.6) as u32, (h as f32 * 0.6) as u32);
    let crop = |x: u32, y: u32| image::imageops::crop_imm(&whole, x, y, cw.max(1), ch.max(1)).to_image();
    let views = [
        ("whole picture", whole.clone()),
        ("mirrored", image::imageops::flip_horizontal(&whole)),
        ("top left 60%", crop(0, 0)),
        ("top right 60%", crop(w - cw.min(w), 0)),
        ("bottom left 60%", crop(0, h - ch.min(h))),
        ("bottom right 60%", crop(w - cw.min(w), h - ch.min(h))),
        ("center 60%", crop((w - cw.min(w)) / 2, (h - ch.min(h)) / 2)),
    ];
    let matter = ["MALE_GENITALIA_EXPOSED", "FEMALE_GENITALIA_EXPOSED", "FEMALE_BREAST_EXPOSED", "BUTTOCKS_EXPOSED", "ANUS_EXPOSED"];
    println!("{w}x{h} picture. Best score of each class anywhere in the view (the picture is hidden at 0.25 for male genitals, 0.45 for the others):");
    println!("{:<18} {}", "view", matter.iter().map(|m| format!("{:>14}", m.trim_end_matches("_EXPOSED"))).collect::<Vec<_>>().join(" "));
    for (name, view) in views {
        let best = detector.best_scores(&view).map_err(|e| e.to_string())?;
        let cell = |label: &str| best.iter().find(|(c, _, _)| LABELS.get(*c) == Some(&label)).map_or("?".to_owned(), |(_, s, _)| format!("{s:>14.3}"));
        println!("{name:<18} {}", matter.iter().map(|m| cell(m)).collect::<Vec<_>>().join(" "));
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
