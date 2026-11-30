//! Writes a QR code PNG so its look can be checked: `cargo run -p cryptiom-client-qr --example preview -- <text> <out.png>`.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (Some(text), Some(out)) = (args.get(1), args.get(2)) else {
        eprintln!("usage: preview <text> <out.png>");
        std::process::exit(2);
    };
    let result = cryptiom_client_qr::render_png(text, cryptiom_client_qr::Palette::default()).map_err(|e| e.to_string()).and_then(|png| std::fs::write(out, png).map_err(|e| format!("writing {out}: {e}")));
    if let Err(e) = result {
        eprintln!("could not make the QR code: {e}");
        std::process::exit(1);
    }
}
