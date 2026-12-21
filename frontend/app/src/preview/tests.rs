use super::*;
use std::io::Write;
use std::net::TcpListener;

#[test]
fn a_page_is_read_for_its_title_description_and_site() {
    let page = r#"<html><head><title>Plain title</title>
        <meta property="og:title" content="Fish &amp; Chips: the &#x27;best&#39;">
        <meta property='og:description' content="  Crispy
          and golden ">
        <meta property="og:site_name" content="Food Blog"></head><body>ignored</body></html>"#;
    let p = parse(page).unwrap();
    assert_eq!(p.title, "Fish & Chips: the 'best'");
    assert_eq!(p.description, "Crispy and golden");
    assert_eq!(p.site, "Food Blog");
    // With no social tags, the page's own title and description are used.
    let bare = parse("<head><TITLE> Just a page </TITLE><meta name=\"description\" content=\"About it\"></head>").unwrap();
    assert_eq!((bare.title.as_str(), bare.description.as_str()), ("Just a page", "About it"));
    assert!(parse("<head></head><body>no title</body>").is_none());
    // Markup in a title is text, not markup.
    assert_eq!(parse("<title>&lt;b&gt;bold&lt;/b&gt;</title>").unwrap().title, "<b>bold</b>");
}

#[test]
fn the_tags_are_read_the_way_discord_reads_them() {
    // Open Graph wins over Twitter wherever each is on the page; a Twitter tag fills what Open Graph leaves out.
    let page = r##"<head><meta name="twitter:title" content="Twitter title"><meta property="og:title" content="OG title">
        <meta name="twitter:description" content="Twitter text"><meta name="twitter:card" content="summary_large_image">
        <meta name="theme-color" content="#1DB954"><meta property="og:image:alt" content="A cat">
        <meta name="twitter:image" content="/t.png"><meta property="og:image" content="/o.png"></head>"##;
    let p = parse(page).unwrap();
    assert_eq!((p.title.as_str(), p.description.as_str()), ("OG title", "Twitter text"));
    assert!(p.large_image);
    assert_eq!((p.color, p.image_alt.as_str()), (Some(0x1db954), "A cat"));
    assert_eq!(image_of(page), Some("/o.png".into()));
    // No card, no color: a small picture, and the accent.
    let plain = parse(r#"<head><title>T</title></head>"#).unwrap();
    assert!(!plain.large_image && plain.color.is_none());
    assert_eq!(hex_color("#abc"), Some(0xaabbcc));
    assert_eq!(hex_color("#12345"), None);
    assert_eq!(hex_color("red"), None);
    assert_eq!(hex_color("#gggggg"), None);
}

#[test]
fn oembed_is_found_read_and_folded_in() {
    let page = r#"<head><title>Cat video</title>
        <link rel="alternate" type="application/json+oembed" href="https://www.youtube.com/oembed?url=x&amp;format=json" title="Cat video">
        <link rel="alternate" type="text/xml+oembed" href="https://www.youtube.com/oembed?url=x&amp;format=xml">
        <meta itemprop="duration" content="PT1H2M3S"></head>"#;
    assert_eq!(oembed_link(page), Some("https://www.youtube.com/oembed?url=x&format=json".into()), "the JSON one, with its entities decoded");
    assert_eq!(oembed_link(r#"<head><link rel="stylesheet" href="a.css"></head>"#), None);
    assert_eq!(parse(page).unwrap().duration_secs, 3723);
    let o = parse_oembed(r#"{"type":"video","title":"Cat video","author_name":"Cat  Channel","provider_name":"YouTube","thumbnail_url":"https://i.ytimg.com/vi/x/hq.jpg","html":"<iframe></iframe>","width":480}"#).unwrap();
    assert_eq!((o.kind.as_str(), o.author.as_str(), o.provider.as_str()), ("video", "Cat Channel", "YouTube"));
    assert!(parse_oembed(r#"{"title":"no type"}"#).is_none());
    assert!(parse_oembed("not json").is_none());
    assert!(parse_oembed(r#"{"type":"photo","url":"javascript:alert(1)"}"#).unwrap().url.is_none(), "only web addresses are kept");
    // The page's own words stay; what it left out is filled in.
    let mut snap = parse("<head><title>Mine</title></head>").unwrap();
    let mut image = None;
    apply_oembed(&mut snap, &mut image, &o);
    assert_eq!((snap.title.as_str(), snap.site.as_str(), snap.kind.as_str(), snap.author.as_str()), ("Mine", "YouTube", "video", "Cat Channel"));
    assert_eq!(image.as_deref(), Some("https://i.ytimg.com/vi/x/hq.jpg"));
}

#[test]
fn youtube_gets_a_browsers_name_and_the_rest_the_programs_own() {
    assert!(user_agent_for("https://www.youtube.com/watch?v=x").contains("Chrome/") && user_agent_for("https://youtu.be/x").contains("Windows NT 10.0"));
    assert!(user_agent_for("https://i.ytimg.com/vi/x/hq.jpg").contains("Chrome/") && user_agent_for("https://rr1---sn.googlevideo.com/videoplayback").contains("Chrome/"));
    assert_eq!(user_agent_for("https://example.com/"), "Cryptiom-LinkPreview");
    assert_eq!(user_agent_for("https://notyoutube.com/"), "Cryptiom-LinkPreview");
}

#[test]
fn a_pages_preview_sound_is_found() {
    let page = r#"<head><meta property="og:audio" content="https://p.scdn.co/mp3-preview/abc?cid=1"><meta property="og:audio:type" content="audio/mpeg"></head>"#;
    assert_eq!(audio_of(page).as_deref(), Some("https://p.scdn.co/mp3-preview/abc?cid=1"));
    assert_eq!(audio_of(r#"<head><meta property="og:audio" content="https://x/player.html"></head>"#), None, "a web page is no sound");
    assert_eq!(audio_of("<head></head>"), None);
}

#[test]
fn well_known_sites_have_their_oembed_endpoint() {
    assert_eq!(known_oembed("https://www.youtube.com/watch?v=abc&t=1").as_deref(), Some("https://www.youtube.com/oembed?format=json&url=https%3A%2F%2Fwww.youtube.com%2Fwatch%3Fv%3Dabc%26t%3D1"));
    assert!(known_oembed("https://youtu.be/abc").is_some());
    assert!(known_oembed("https://example.com/").is_none());
    assert!(known_oembed("https://notyoutube.com/x").is_none());
}

#[test]
fn durations_and_video_files_are_read() {
    assert_eq!((duration_secs("212"), duration_secs("PT3M32S"), duration_secs("PT45S"), duration_secs("PT2H"), duration_secs("nonsense"), duration_secs("PT3X")), (212, 212, 45, 7200, 0, 0));
    let file = r#"<head><meta property="og:video" content="https://cdn.example/clip.mp4"><meta property="og:video:type" content="video/mp4"></head>"#;
    assert_eq!(video_of(file), Some("https://cdn.example/clip.mp4".into()));
    let player = r#"<head><meta property="og:video" content="https://www.example.com/embed/abc"><meta property="og:video:type" content="text/html"></head>"#;
    assert_eq!(video_of(player), None, "an embed player is a web page, not a file");
    assert_eq!(video_of(r#"<head><meta property="og:video:url" content="/a/b.webm?x=1"></head>"#), Some("/a/b.webm?x=1".into()));
}

#[test]
fn a_link_cannot_reach_this_computer_or_its_network() {
    for ip in ["127.0.0.1", "10.1.2.3", "192.168.0.9", "172.16.5.5", "169.254.1.1", "0.0.0.0", "100.64.0.1", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "224.0.0.1"] {
        assert!(is_private(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["93.184.216.34", "1.1.1.1", "2606:4700::1111"] {
        assert!(!is_private(ip.parse().unwrap()), "{ip}");
    }
    assert!(check("http://127.0.0.1/", false).is_err());
    assert!(check("http://[::1]:8080/x", false).is_err());
    assert!(check("http://user:pw@example.com/", false).is_err());
    assert!(check("ftp://example.com/", false).is_err());
    assert!(fetch("http://localhost:9/").is_err());
}

#[test]
fn a_pages_picture_is_found_made_absolute_and_fetched_only_if_it_is_a_small_picture() {
    assert_eq!(image_of(r#"<head><meta property="og:image" content="https://cdn.example/a.png"></head>"#), Some("https://cdn.example/a.png".into()));
    assert_eq!(image_of(r#"<head><meta name="twitter:image" content="/b.jpg"><title>x</title></head>"#), Some("/b.jpg".into()));
    assert_eq!(image_of("<head><title>none</title></head>"), None);
    assert_eq!(absolute("https://site.example/post/1", "/b.jpg"), "https://site.example/b.jpg");
    assert_eq!(absolute("https://site.example/post/1", "b.jpg"), "https://site.example/b.jpg");
    let png = b"\x89PNG\r\n\x1a\nrest".to_vec();
    let ok = format!("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", png.len()).into_bytes();
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let body = [ok, png.clone()].concat();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&body);
            }
        });
        port
    };
    assert_eq!(fetch_image_with(&format!("http://127.0.0.1:{port}/a.png"), true, MAX_IMAGE_BYTES, false).unwrap(), png);
    let html = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx".to_owned();
    assert!(fetch_image_with(&format!("http://127.0.0.1:{}/", serve(vec![html])), true, MAX_IMAGE_BYTES, false).is_err(), "not a picture");
    assert!(fetch_image("http://127.0.0.1:1/x.png").is_err(), "never from this computer's own network");
}

/// A tiny local web server that answers each connection with one canned response.
fn serve(responses: Vec<String>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for response in responses {
            let Ok((mut stream, _)) = listener.accept() else { return };
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(response.as_bytes());
        }
    });
    port
}

#[test]
fn a_page_is_fetched_redirects_are_followed_and_odd_answers_are_refused() {
    let html = "<html><head><title>Hello</title><meta property=\"og:description\" content=\"A page\"></head></html>";
    let ok = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}", html.len());
    let port = serve(vec![ok.clone()]);
    let p = fetch_with(&format!("http://127.0.0.1:{port}/"), true).unwrap().snap;
    assert_eq!((p.title.as_str(), p.description.as_str()), ("Hello", "A page"));

    let port = serve(vec![ok.clone()]);
    let redirect_port = serve(vec![format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")]);
    assert_eq!(fetch_with(&format!("http://127.0.0.1:{redirect_port}/"), true).unwrap().snap.title, "Hello");

    let image = "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc".to_owned();
    assert!(fetch_with(&format!("http://127.0.0.1:{}/", serve(vec![image])), true).is_err(), "not a page");
    let missing = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
    assert!(fetch_with(&format!("http://127.0.0.1:{}/", serve(vec![missing])), true).is_err());
    // The public-address check applies to where a redirect goes.
    let hop = serve(vec![format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")]);
    assert!(fetch(&format!("http://127.0.0.1:{hop}/")).is_err());
}
