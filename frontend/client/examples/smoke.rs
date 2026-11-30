//! Two accounts talk through a real, running server: `cargo run -p cryptiom-client --example smoke -- <identity link> <guild link> <setup code of a brand-new server, or a realm invite code>`.
//! A quick check that a deployment works end to end. Uses throw-away profiles in the temp directory.
//! Every failure says which step failed and why, so an operator can act on it; the exit code is 1.

use cryptiom_client::Client;

/// Adds the step that failed to an error.
trait Step<T> {
    fn step(self, what: &str) -> Result<T, String>;
}

impl<T, E: std::fmt::Display> Step<T> for Result<T, E> {
    fn step(self, what: &str) -> Result<T, String> {
        self.map_err(|e| format!("{what}: {e}"))
    }
}

fn check(ok: bool, what: String) -> Result<(), String> {
    if ok { Ok(()) } else { Err(what) }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (Some(identity), Some(guild), Some(code)) = (args.get(1), args.get(2), args.get(3)) else {
        eprintln!("usage: smoke <identity enroll link> <guild enroll link> <realm invite code> [voice]");
        std::process::exit(2);
    };
    let dir = std::env::temp_dir().join(format!("cryptiom-smoke-{}", std::process::id()));
    let result = run(&dir, identity, guild, code, args.get(4).map(String::as_str) == Some("voice"));
    let _ = std::fs::remove_dir_all(&dir);
    match result {
        Ok(()) => println!("smoke test passed"),
        Err(e) => {
            eprintln!("smoke test FAILED at: {e}");
            std::process::exit(1);
        }
    }
}

fn run(dir: &std::path::Path, identity: &str, guild: &str, code: &str, voice: bool) -> Result<(), String> {
    std::fs::create_dir_all(dir).step(&format!("creating the temporary folder {}", dir.display()))?;
    let ok = |what: &str| println!("ok  {what}");

    let (mut alice, _) = Client::create_account(&dir.join("alice"), "pw-a", identity, "alice", "test-password", Some(code)).step("alice registering with the identity server")?;
    ok("alice registered");
    let gid = alice.create_guild(guild, "Smoke Test").step("alice creating a guild on the guild server")?;
    let channel = alice.guilds().first().and_then(|g| g.channels.first()).map(|c| c.id).ok_or("alice's new guild has no #general channel")?;
    ok("alice created a guild with #general");
    let invite = alice.invite(&gid).step("alice making an invite link")?;
    // On a brand-new server alice is its admin and the setup code is spent, so she makes the code bob uses; on an older one, `code` still works.
    let bob_code = match alice.team_make_code(1, 1) {
        Ok(()) => alice.team().and_then(|t| t.code.clone()).unwrap_or_else(|| code.to_owned()),
        Err(_) => code.to_owned(),
    };
    let (mut bob, _) = Client::create_account(&dir.join("bob"), "pw-b", identity, "bob", "test-password", Some(&bob_code)).step("bob registering (is the realm invite code still unused?)")?;
    bob.join(&invite).step("bob joining from the invite link")?;
    ok("bob joined from the invite link");
    bob.send(&gid, &channel, "hello alice").step("bob sending a message")?;
    let got = alice.poll().step("alice polling for messages")?;
    let text = got.first().and_then(|u| u.messages.first()).map(|m| m.text.clone());
    check(text.as_deref() == Some("hello alice"), format!("alice receiving bob's message (got {text:?})"))?;
    ok("alice received bob's message");
    alice.send(&gid, &channel, "hello bob").step("alice sending a message")?;
    let got = bob.poll().step("bob polling for messages")?;
    let text = got.first().and_then(|u| u.messages.first()).map(|m| m.text.clone());
    check(text.as_deref() == Some("hello bob"), format!("bob receiving alice's message (got {text:?})"))?;
    ok("bob received alice's message");

    // Voice, if the deployment has a relay (a fourth argument of "voice" asks for it).
    if voice {
        use cryptiom_client::audio::SyntheticAudio;
        let lounge = alice.add_voice_channel(&gid, "lounge").step("alice making a voice channel")?;
        bob.poll().step("bob seeing the voice channel")?;
        let (mic, _) = SyntheticAudio::new(Some(440.0));
        let (ears, heard) = SyntheticAudio::new(None);
        alice.join_call_with(&gid, &lounge, move |_| Ok(Box::new(mic))).step("alice joining the call (does the guild server have a voice relay configured?)")?;
        bob.join_call_with(&gid, &lounge, move |_| Ok(Box::new(ears))).step("bob joining the call")?;
        // Call keys are exchanged as each side polls; a few rounds is what the app does in its first seconds.
        for _ in 0..4 {
            alice.poll().step("alice polling during the call")?;
            bob.poll().step("bob polling during the call")?;
        }
        std::thread::sleep(std::time::Duration::from_millis(1200));
        let loud = heard.lock().map_or(0, |h| h.iter().filter(|(_, p)| cryptiom_client::media::level(p) > 0.1).count());
        check(loud >= 15, format!("bob hearing alice through the relay (heard {loud} loud frames, need 15; is UDP reachable between the clients and the relay?)"))?;
        let _ = alice.leave_call();
        let _ = bob.leave_call();
        ok("voice works through the relay");
    }
    Ok(())
}
